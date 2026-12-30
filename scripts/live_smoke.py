"""Optional live smoke: run one verify-site session against real RPC endpoints.

This script is opt-in. It is never executed by CI or the test suite, and
the automated tests always inject fake transports.
"""
from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from typing import NoReturn

# Defaults for the BSC mainnet resolution (chainId 56).
DEFAULT_CONTAINER = "0x86ddaef00401e3f10418398d67d7189fc458ea95"
DEFAULT_PATH = "index.html"
DEFAULT_TOKEN_ID = 4246
DEFAULT_PROCESSOR_NUMBER = 0


class _UsageError(Exception):
    """Raised by the parser instead of argparse's default exit(2)."""


class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose usage errors return exit code 1, like the CLI."""

    def error(self, message: str) -> NoReturn:
        raise _UsageError(f"{self.format_usage()}{self.prog}: error: {message}")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="live_smoke", description=__doc__)
    parser.add_argument("--chain", type=int, default=56, choices=(56, 8453, 196))
    parser.add_argument("--rpc", action="append", required=True, metavar="NAME=URL")
    parser.add_argument("--proof-rpc", action="append", default=[])
    parser.add_argument("--policy", choices=("required", "opportunistic"), default="required")
    parser.add_argument("--agreement", choices=("default", "strict"), default="strict")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--save-capture", metavar="FILE")
    parser.add_argument("--container", default=DEFAULT_CONTAINER)
    parser.add_argument("--path", default=DEFAULT_PATH)
    parser.add_argument("--token-id", type=int, default=DEFAULT_TOKEN_ID)
    parser.add_argument("--processor-number", type=int, default=DEFAULT_PROCESSOR_NUMBER)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except _UsageError as exc:
        text = str(exc)
        sys.stderr.write(text if text.endswith("\n") else text + "\n")
        return 1
    argv_list = [
        "verify-site",
        "--chain",
        str(args.chain),
        "--container",
        args.container,
        "--path",
        args.path,
        "--token-id",
        str(args.token_id),
        "--processor-number",
        str(args.processor_number),
    ]
    for rpc in args.rpc:
        argv_list.extend(["--rpc", rpc])
    for url in args.proof_rpc:
        argv_list.extend(["--proof-rpc", url])
    argv_list.extend(
        [
            "--policy",
            args.policy,
            "--agreement",
            args.agreement,
        ]
    )
    if args.json:
        argv_list.append("--json")
    if args.save_capture is not None:
        argv_list.extend(["--save-capture", args.save_capture])

    from tap21_verify.cli import main as cli_main

    return cli_main(argv_list)


if __name__ == "__main__":
    sys.exit(main())
