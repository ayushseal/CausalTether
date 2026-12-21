"""Operator-only policy evaluations in short-lived synthetic worker processes."""

from __future__ import annotations

import asyncio
import multiprocessing
import shutil
import sys
import time
from dataclasses import dataclass
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
from pathlib import Path
from threading import RLock, Timer
from typing import TYPE_CHECKING, Literal, cast
from uuid import uuid4

from fastapi import HTTPException
from pydantic import Field

from packages.passport.canonical import Json
from packages.passport.models import FrozenModel

from .session import Session
from .workbench import ScenarioInput

if TYPE_CHECKING:
    if sys.platform == "win32":
        from multiprocessing.connection import PipeConnection
    else:
        from multiprocessing.connection import Connection as PipeConnection

TTL_SECONDS = 300
WORKER_TIMEOUT = 15
MAX_EXPERIMENTS = 2
CLEANUP_RETRY_SECONDS = 1


class ExperimentInput(FrozenModel):
    disable_rules: list[Literal["forbid_tainted_egress"]] = Field(max_length=1)


def worker(
    channel: Connection | PipeConnection, directory: Path, source: str, disabled: bool
) -> None:
    from .app import create_app

    try:
        session = Session(
            directory,
            experiment_mode=True,
            policy_source=source,
            disable_tainted_egress=disabled,
        )
        try:
            app = create_app(_session=session)
            work = app.state.workbench
            channel.send(
                {
                    "session_id": session.id,
                    "ledger_public_key": session.ledger.public_key.model_dump(),
                }
            )
            while True:
                operation, payload = channel.recv()
                try:
                    if operation == "run":
                        number, body = payload
                        result = asyncio.run(
                            work.run(number, body.mode, body.custom_params)
                        )
                        channel.send(result)
                    elif operation == "export":
                        session.ledger.export(
                            directory / "export.json",
                            exported_at=session.now(),
                            include_replay=True,
                        )
                        channel.send({})
                    elif operation == "shutdown":
                        return
                except HTTPException as exc:
                    channel.send({"worker_error": exc.status_code})
        finally:
            session.ledger.close()
    except (EOFError, BrokenPipeError, ConnectionResetError):
        # When the supervisor disappears, its pipe closes even if its timers cannot run.
        if directory.exists():
            shutil.rmtree(directory)
    finally:
        channel.close()


@dataclass
class Experiment:
    id: str
    directory: Path
    process: BaseProcess
    channel: Connection | PipeConnection
    timer: Timer
    deadline: float
    public: dict[str, Json]
    closing: bool = False
    stopped: bool = False

    def receive(self) -> dict[str, Json]:
        remaining = min(WORKER_TIMEOUT, self.deadline - time.monotonic())
        if remaining <= 0 or not self.channel.poll(remaining):
            raise TimeoutError("Experiment worker unavailable")
        return cast(dict[str, Json], self.channel.recv())

    def close(self) -> None:
        self.timer.cancel()
        if not self.stopped:
            if not self.channel.closed:
                try:
                    self.channel.send(("shutdown", None))
                except OSError:
                    pass
                finally:
                    self.channel.close()
            self.process.join(timeout=0.5)
            if self.process.is_alive():
                self.process.kill()
                self.process.join(timeout=2)
                if self.process.is_alive():
                    raise TimeoutError("Experiment worker still running")
            self.process.close()
            self.stopped = True
        if self.directory.exists():
            shutil.rmtree(self.directory)


class Experiments:
    def __init__(self, root: Path, source: str) -> None:
        self.root = root
        self.source = source
        self.lock = RLock()
        self.active: dict[str, Experiment] = {}

    def create(self, body: ExperimentInput) -> dict[str, Json]:
        with self.lock:
            if len(self.active) >= MAX_EXPERIMENTS:
                raise HTTPException(429, "Experiment capacity reached")
            experiment_id = uuid4().hex
            directory = self.root / experiment_id
            context = multiprocessing.get_context("spawn")
            parent, child = context.Pipe()
            process = context.Process(
                target=worker,
                args=(child, directory, self.source, bool(body.disable_rules)),
                daemon=True,
            )
            timer = Timer(TTL_SECONDS, self.expire, args=(experiment_id,))
            timer.daemon = True
            experiment = Experiment(
                experiment_id,
                directory,
                process,
                parent,
                timer,
                time.monotonic() + TTL_SECONDS,
                {},
            )
            expires_at = int(time.time() + TTL_SECONDS)
            try:
                process.start()
            except OSError as exc:
                parent.close()
                raise HTTPException(503, "Experiment worker unavailable") from exc
            finally:
                child.close()
            self.active[experiment_id] = experiment
            try:
                experiment.public = experiment.receive()
            except (EOFError, OSError) as exc:
                self.expire(experiment_id)
                raise HTTPException(503, "Experiment worker unavailable") from exc
            timer.interval = max(0, experiment.deadline - time.monotonic())
            timer.start()
            return experiment.public | {
                "experiment_id": experiment_id,
                "expires_at": expires_at,
                "unsafe_mode": True,
            }

    def expire(self, experiment_id: str) -> None:
        with self.lock:
            experiment = self.active.get(experiment_id)
            if experiment:
                experiment.closing = True
                try:
                    experiment.close()
                except OSError:
                    retry = Timer(
                        CLEANUP_RETRY_SECONDS, self.expire, args=(experiment_id,)
                    )
                    retry.daemon = True
                    experiment.timer = retry
                    retry.start()
                else:
                    del self.active[experiment_id]

    def delete(self, experiment_id: str) -> None:
        with self.lock:
            if experiment_id not in self.active:
                raise HTTPException(404, "Experiment unavailable")
            self.expire(experiment_id)

    def close(self) -> None:
        with self.lock:
            for experiment_id in tuple(self.active):
                self.expire(experiment_id)

    def exchange(
        self, experiment: Experiment, operation: str, payload: object
    ) -> dict[str, Json]:
        if experiment.closing:
            raise HTTPException(404, "Experiment unavailable")
        if time.monotonic() >= experiment.deadline:
            self.expire(experiment.id)
            raise HTTPException(404, "Experiment unavailable")
        try:
            experiment.channel.send((operation, payload))
            result = experiment.receive()
        except (EOFError, OSError) as exc:
            self.expire(experiment.id)
            raise HTTPException(503, "Experiment worker unavailable") from exc
        error = result.get("worker_error")
        if type(error) is int:
            raise HTTPException(error, "Experiment request rejected")
        return result

    def run(
        self, experiment_id: str, number: int, body: ScenarioInput
    ) -> dict[str, Json]:
        with self.lock:
            experiment = self.active.get(experiment_id)
            if experiment is None:
                raise HTTPException(404, "Experiment unavailable")
            result = self.exchange(experiment, "run", (number, body))
            return result | experiment.public | {"experiment_mode": True}

    def export(self, session_id: str, target: Path) -> None:
        with self.lock:
            for experiment in self.active.values():
                if experiment.public.get("session_id") == session_id:
                    self.exchange(experiment, "export", None)
                    try:
                        shutil.copyfile(experiment.directory / "export.json", target)
                    except OSError:
                        target.unlink(missing_ok=True)
                        raise
                    return
            raise HTTPException(404)
