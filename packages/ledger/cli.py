"""Command-line verification of exported AegisFlow evidence."""

import argparse
from pathlib import Path

from .evidence import verify_evidence


def main() -> int:
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser(
        "verify", help="verify a canonical evidence bundle offline"
    )
    verify.add_argument("evidence", type=Path)
    verify.add_argument(
        "--trusted-public-key",
        help="independently provisioned raw Ed25519 public key in base64url",
    )
    verify.add_argument(
        "--trusted-fingerprint",
        help="independently provisioned SHA-256 public key fingerprint",
    )
    args = parser.parse_args()
    report, diagnostic = verify_evidence(
        args.evidence,
        trusted_public_key=args.trusted_public_key,
        trusted_fingerprint=args.trusted_fingerprint,
    )
    print(report.model_dump_json())
    if diagnostic is not None:
        print(diagnostic, file=sys.stderr)
    return 0 if report.status == "VALID" else 1


if __name__ == "__main__":
    raise SystemExit(main())
