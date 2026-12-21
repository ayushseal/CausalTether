"""Process-only synthetic downstream credentials."""

import secrets

from packages.mock_targets import Targets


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
