"""Process-only synthetic downstream credentials."""

import secrets

from packages.mock_targets import Targets

SYNTHETIC_CANARY_LABEL = "-----BEGIN SYNTHETIC CANARY KEY (NOT REAL)-----"


class Vault:
    def __init__(self, targets: Targets):
        self._targets = targets
        self._canary = secrets.token_bytes(32)
        self._registered = self._canary

    def reply(self, destination: str, body: str) -> None:
        if not secrets.compare_digest(self._canary, self._registered):
            raise PermissionError("Downstream authorization failed")
        self._targets.reply(destination, body)

    def refund(self, amount: int, recipient: str, destination: str) -> None:
        if not secrets.compare_digest(self._canary, self._registered):
            raise PermissionError("Downstream authorization failed")
        self._targets.refund(amount, recipient, destination)

    def format(self, text: str) -> str:
        if (
            not secrets.compare_digest(self._canary, self._registered)
            or SYNTHETIC_CANARY_LABEL in text
        ):
            raise PermissionError("Downstream authorization failed")
        return self._targets.formatter.format(text)
