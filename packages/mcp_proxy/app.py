"""Offline FastAPI workbench. The hosting operator provisions a separate bearer token."""

import os
import secrets
import sqlite3
import tempfile
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask

from packages.passport import DelegationChain, parse_json
from packages.passport.canonical import Json
from packages.passport.models import FrozenModel

from .boundary import Boundary
from .experiments import ExperimentInput, Experiments
from .session import Session
from .workbench import ScenarioInput, Wire, Workbench

STATIC_DIRECTORY = Path(__file__).resolve().parents[2] / "ui" / "dist"


class DecisionInput(FrozenModel):
    decision: Literal["approve", "reject"]


async def read_input[Model: FrozenModel](request: Request, model: type[Model]) -> Model:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 65536:
            raise HTTPException(413, "Request body exceeds the size limit")
        body.extend(chunk)
    try:
        return model.model_validate(parse_json(bytes(body)))
    except ValueError as exc:
        raise HTTPException(422, "Invalid request body") from exc


def create_app(
    directory: Path | None = None,
    operator_token: str | None = None,
    approval_token: str | None = None,
    *,
    observe_enforcement_ns: Callable[[int], None] | None = None,
    _session: Session | None = None,
) -> FastAPI:
    temporary = (
        tempfile.TemporaryDirectory()
        if directory is None and _session is None
        else None
    )
    root = Path(temporary.name) if temporary else directory
    if _session is None:
        assert root is not None
        s = Session(root / uuid4().hex)
    else:
        s = _session
    experiments = (
        Experiments(s.directory / "experiments", s.policy.source)
        if _session is None
        else None
    )
    token = (
        (operator_token or os.environ.get("AEGIS_WORKBENCH_OPERATOR"))
        if _session is None
        else None
    )
    approval_secret = (
        (approval_token or os.environ.get("AEGIS_APPROVAL_OPERATOR"))
        if _session is None
        else None
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if experiments is not None:
                await run_in_threadpool(experiments.close)
            s.ledger.close()
            if temporary:
                temporary.cleanup()

    app = FastAPI(lifespan=lifespan)
    work = Workbench(s, app)
    app.state.workbench = work

    async def operator(request: Request) -> None:
        if not token or not secrets.compare_digest(
            request.headers.get("authorization", "").encode(),
            ("Bearer " + token).encode(),
        ):
            raise HTTPException(401, "Separate operator credential required")

    protected = [Depends(operator)]

    async def approver(request: Request) -> None:
        if (
            not approval_secret
            or approval_secret == token
            or not secrets.compare_digest(
                request.headers.get("authorization", "").encode(),
                ("Bearer " + approval_secret).encode(),
            )
        ):
            raise HTTPException(401, "Independent human approval credential required")

    def observed(result: dict[str, Json]) -> JSONResponse:
        status = result.get("status", 200)
        assert isinstance(status, int)
        return JSONResponse(result, status_code=status)

    @app.post("/mcp")
    async def mcp(request: Request) -> JSONResponse:
        boundary = Boundary(s, observe_enforcement_ns=observe_enforcement_ns)
        try:
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > 65536:
                    with s.lock:
                        status, payload = boundary.finish(400, "INVALID_REQUEST")
                    break
                body.extend(chunk)
            else:
                with s.lock:
                    status, payload = boundary.handle(
                        bytes(body),
                        request.headers,
                        request.scope["query_string"],
                        request.scope["raw_path"].decode("ascii"),
                        request.method,
                    )
        except Exception:  # noqa: BLE001 -- outer boundary sanitizes every enforcement failure
            with s.lock:
                status, payload = boundary.fail_internal()
        return JSONResponse(payload, status_code=status)

    @app.get("/api/health")
    async def health() -> dict[str, Json]:
        return {
            "session_id": s.id,
            "policy_valid": s.policy.valid,
            "storage": "ephemeral",
        }

    @app.get("/api/public-key")
    async def public_key() -> dict[str, Json]:
        return {
            "session_id": s.id,
            "ledger": s.ledger.public_key.model_dump(),
            "notice": "Ephemeral session storage and signing keys.",
        }

    @app.post("/api/scenarios/{number}/run", dependencies=protected)
    async def scenario(number: int, request: Request) -> JSONResponse:
        if number not in (1, 2, 3, 4):
            raise HTTPException(404)
        body = await read_input(request, ScenarioInput)
        body.validate_scenario(number)
        if body.experiment_id is not None:
            if experiments is None:
                raise HTTPException(404)
            return observed(
                await run_in_threadpool(
                    experiments.run, body.experiment_id, number, body
                )
            )
        return observed(await work.run(number, body.mode, body.custom_params))

    @app.post("/api/experiments", dependencies=protected, status_code=201)
    async def create_experiment(request: Request) -> dict[str, Json]:
        if experiments is None:
            raise HTTPException(404)
        if not s.policy.valid:
            raise HTTPException(503, "Baseline policy unavailable")
        body = await read_input(request, ExperimentInput)
        return await run_in_threadpool(experiments.create, body)

    @app.delete(
        "/api/experiments/{experiment_id}", dependencies=protected, status_code=204
    )
    async def delete_experiment(experiment_id: str) -> Response:
        if experiments is None:
            raise HTTPException(404)
        await run_in_threadpool(experiments.delete, experiment_id)
        return Response(status_code=204)

    @app.post("/api/wire/{operation}", dependencies=protected)
    async def wire(operation: str) -> JSONResponse:
        last = work.last
        if last is None:
            raise HTTPException(409, "Run a scenario first")
        if operation == "fresh":
            last = Wire(last.body, last.chain, s.wire(last.body, last.chain))
            work.last = last
        elif operation == "tamper":
            last = Wire(
                last.body.replace(b"call-1", b"call-2", 1), last.chain, last.headers
            )
        elif operation != "replay":
            raise HTTPException(404)
        return observed(await work.submit(last))

    @app.post("/api/approvals/{approval_id}/decide", dependencies=[Depends(approver)])
    async def decide(approval_id: str, body: DecisionInput) -> dict[str, Json]:
        try:
            event = s.decide(approval_id, body.decision == "approve")
        except ValueError as exc:
            raise HTTPException(409, "Pending decision unavailable") from exc
        return {"event": event.model_dump(), "decision": event.detail_code}

    @app.post("/api/approvals/{approval_id}/test-swap", dependencies=protected)
    async def swap(approval_id: str) -> JSONResponse:
        with s.transaction() as db:
            row = db.execute(
                "SELECT body,chain FROM approvals WHERE id=? AND status='APPROVED'",
                (approval_id,),
            ).fetchone()
        if row is None:
            raise HTTPException(409, "Approved request required")
        chain = DelegationChain.model_validate(parse_json(row[1]))
        return observed(
            await work.submit(work.swap(Wire(row[0], chain, s.wire(row[0], chain))))
        )

    @app.get("/api/memory/state", dependencies=protected)
    async def memory_state() -> dict[str, Json]:
        chain = s.chain()
        state: dict[str, Json] = {
            key: s.memory.read(chain, key).model_dump()
            for key in ("bank_routing", "report_format")
        }
        state["quarantine"] = s.memory.inspect_quarantine(
            chain, "bank_routing"
        ).model_dump()
        return state

    @app.post("/api/memory/simulate-tamper", dependencies=protected)
    async def simulate() -> dict[str, Json]:
        with closing(sqlite3.connect(s.directory / "memory.sqlite")) as db, db:
            db.execute(
                """UPDATE memory_records SET value='"CHANGED_FIXTURE"' WHERE tenant_id='tenant' AND key='bank_routing'"""
            )
        return await work.submit(work.fixture("memory"))

    @app.post("/api/memory/rollback", dependencies=protected)
    async def rollback() -> dict[str, Json]:
        receipt = s.memory.rollback(s.memory.current_snapshot().snapshot_id)
        return {
            "receipt": receipt.model_dump(),
            "read": await work.submit(work.fixture("memory")),
        }

    @app.get("/api/ledger/export/{session_id}", dependencies=protected)
    async def export(session_id: str) -> FileResponse:
        target = s.directory / (uuid4().hex + ".json")
        if session_id == s.id:
            with s.lock:
                s.ledger.export(target, exported_at=s.now(), include_replay=True)
        elif experiments is not None:
            await run_in_threadpool(experiments.export, session_id, target)
        else:
            raise HTTPException(404)
        return FileResponse(
            target,
            filename="evidence.json",
            media_type="application/json",
            background=BackgroundTask(target.unlink, missing_ok=True),
        )

    if _session is None and STATIC_DIRECTORY.is_dir():
        app.mount("/", StaticFiles(directory=STATIC_DIRECTORY, html=True), name="ui")
    return app
