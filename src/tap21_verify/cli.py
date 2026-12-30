"""Command-line interface for ``tap21-verify`` (exit codes 0/1/2/3 as in TAP-21 §8.2).

Usage errors, configuration errors, I/O failures and usage mistakes exit 1;
outcome-producing commands exit 0 when every covered read is ``proven``, 2
when any read is ``proof-unavailable`` and none is ``proof-mismatch``, and 3
when any read is ``proof-mismatch``.  ``check-vectors`` exits 0 or 1 only.
"""
from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, NoReturn, TextIO

from . import __version__
from .chains import get_chain
from .decode import (
    FileCheck,
    Inputs,
    capture_to_dict,
    evaluate_capture,
    load_capture_file,
    verify_file_bytes,
)
from .errors import CaptureError, ConfigurationError, Reject, Tap21Error
from .hex import normalize_address
from .layouts import compute_slots
from .outcomes import POLICIES
from .report import dump_json, format_report_text, report_exit_code
from .rpc import StdlibTransport, Transport
from .session import AGREEMENT_MODES, SessionConfig, parse_proof_urls, parse_rpc_endpoints, run_session
from .vectors import format_vector_report, run_vectors

Handler = Callable[["argparse.Namespace", TextIO, TextIO, "Transport | None", "Callable[[], float] | None"], int]


class UsageError(Exception):
    """Raised by the parser instead of argparse's default exit(2)."""


class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose usage errors are reported by :func:`main` with exit code 1."""

    def error(self, message: str) -> NoReturn:
        raise UsageError(f"{self.format_usage()}{self.prog}: error: {message}")


def _non_negative_int(text: str) -> int:
    if not (text.isascii() and text.isdigit()):
        raise argparse.ArgumentTypeError(f"expected a non-negative integer, got {text!r}")
    return int(text)


def _emit_report(report: dict[str, Any], as_json: bool, out: TextIO) -> None:
    if as_json:
        out.write(dump_json(report))
    else:
        out.write(format_report_text(report) + "\n")


def _format_file_check_text(check: FileCheck) -> str:
    status = "OK" if check.ok else "FAILED"
    proven_size = "(unavailable)" if check.proven_size is None else str(check.proven_size)
    proven_sha = "(unavailable)" if check.proven_sha256 is None else check.proven_sha256
    lines = [
        f"file {check.path}  {status}",
        f"  length  local {check.local_size}  proven {proven_size}",
        f"  sha256  local {check.local_sha256}  proven {proven_sha}",
        f"  reason  {check.reason}",
        f"  exit    {check.exit_code}",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------


def _cmd_check_vectors(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    transport: Transport | None,
    clock: Callable[[], float] | None,
) -> int:
    report = run_vectors(args.directory)
    if args.json:
        out.write(dump_json(report.to_dict()))
    else:
        out.write(format_vector_report(report) + "\n")
    return 0 if report.ok else 1


def _cmd_slots(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    transport: Transport | None,
    clock: Callable[[], float] | None,
) -> int:
    chain = get_chain(args.chain)
    try:
        slots = compute_slots(
            args.chain,
            args.container,
            args.path,
            token_id=args.token_id,
            processor=args.processor,
            processor_number=args.processor_number,
        )
        container = normalize_address(args.container)
        processor = normalize_address(args.processor) if args.processor is not None else None
    except Reject as exc:
        raise ConfigurationError(str(exc)) from exc
    document: dict[str, Any] = {
        "schema": "slots-v1",
        "chainId": args.chain,
        "container": container,
        "path": args.path,
        "slots": slots.to_dict(),
    }
    if args.token_id is not None:
        document["tokenId"] = args.token_id
    if processor is not None:
        document["processor"] = processor
    if args.processor_number is not None:
        document["processorNumber"] = args.processor_number
    if args.json:
        out.write(dump_json(document))
    else:
        out.write(f"chain {args.chain} ({chain.name})\n")
        for name, value in slots.to_dict().items():
            out.write(f"{name:<16} {value}\n")
    return 0


def _cmd_decode(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    transport: Transport | None,
    clock: Callable[[], float] | None,
) -> int:
    capture = load_capture_file(args.capture, chain_id=args.chain, policy=args.policy)
    report = evaluate_capture(capture)
    _emit_report(report, args.json, out)
    return report_exit_code(report)


def _cmd_verify_file(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    transport: Transport | None,
    clock: Callable[[], float] | None,
) -> int:
    capture = load_capture_file(args.capture, chain_id=args.chain, policy=args.policy)
    report = evaluate_capture(capture)
    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        raise ConfigurationError(f"cannot read local file {args.file}: {exc}") from exc
    check = verify_file_bytes(report, args.path, data)
    if args.json:
        out.write(dump_json(check.to_dict()))
    else:
        out.write(_format_file_check_text(check))
    return check.exit_code


def _cmd_verify_site(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    transport: Transport | None,
    clock: Callable[[], float] | None,
) -> int:
    inputs = Inputs.create(args.container, args.path, args.token_id, args.processor_number)
    endpoints = parse_rpc_endpoints(args.rpc)
    proof_urls = parse_proof_urls(args.proof_rpc or [])
    config = SessionConfig(
        chain_id=args.chain,
        inputs=inputs,
        endpoints=endpoints,
        proof_urls=proof_urls,
        policy=args.policy,
        agreement=args.agreement,
    )
    effective_transport = transport if transport is not None else StdlibTransport()
    effective_clock = clock if clock is not None else time.monotonic
    result = run_session(config, effective_transport, effective_clock)
    if args.save_capture:
        if result.capture is None:
            err.write(
                f"tap21-verify: note: no capture written to {args.save_capture}: "
                "state root not adopted (TAP-21 §3.4)\n"
            )
        else:
            try:
                Path(args.save_capture).write_text(
                    dump_json(capture_to_dict(result.capture)), encoding="utf-8", newline="\n"
                )
            except OSError as exc:
                raise CaptureError(f"cannot write capture {args.save_capture}: {exc}") from exc
    _emit_report(result.report, args.json, out)
    return report_exit_code(result.report)


# ---------------------------------------------------------------------------
# Parser and entry point
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser (all usage errors become :class:`UsageError`)."""
    parser = _Parser(
        prog="tap21-verify",
        description="Independent, zero-dependency TAP-21 Proof-Verified Reads verifier and offline conformance CLI.",
    )
    parser.add_argument("--version", action="version", version=f"tap21-verify {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    p = sub.add_parser("check-vectors", help="run the pinned official TAP-21 vectors (offline)")
    p.add_argument("directory", nargs="?", help="vector directory (default: bundled vectors/tap-21)")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.set_defaults(handler=_cmd_check_vectors)

    p = sub.add_parser("slots", help="compute TAP-21 §7 storage slots (offline)")
    p.add_argument("--chain", type=int, required=True, metavar="ID", help="chain id: 56, 8453 or 196")
    p.add_argument("--container", required=True, metavar="ADDRESS", help="circuit container address")
    p.add_argument("--path", required=True, metavar="PATH", help="site file path")
    p.add_argument("--token-id", type=_non_negative_int, metavar="T", help="ERC-721 token id")
    p.add_argument("--processor", metavar="ADDRESS", help="processor contract address")
    p.add_argument("--processor-number", type=_non_negative_int, metavar="N", help="processor number")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.set_defaults(handler=_cmd_slots)

    p = sub.add_parser("decode", help="verify a capture-v1 or legacy vector record offline")
    p.add_argument("--chain", type=int, required=True, metavar="ID", help="chain id: 56, 8453 or 196")
    p.add_argument("--capture", required=True, metavar="FILE", help="capture-v1 or legacy JSON file")
    p.add_argument("--policy", choices=POLICIES, default=None, help="override the capture's policy")
    p.add_argument("--json", action="store_true", help="emit report-v1 JSON")
    p.set_defaults(handler=_cmd_decode)

    p = sub.add_parser("verify-file", help="check local bytes' length and sha256 against a proven fileInfo")
    p.add_argument("--chain", type=int, required=True, metavar="ID", help="chain id: 56, 8453 or 196")
    p.add_argument("--capture", required=True, metavar="FILE", help="capture-v1 or legacy JSON file")
    p.add_argument("--path", required=True, metavar="PATH", help="site file path the capture is for")
    p.add_argument("--file", required=True, metavar="LOCAL", help="local file with the file's bytes")
    p.add_argument("--policy", choices=POLICIES, default=None, help="override the capture's policy")
    p.add_argument("--json", action="store_true", help="emit file-check JSON")
    p.set_defaults(handler=_cmd_verify_file)

    p = sub.add_parser("verify-site", help="live opt-in: pin, adopt state root, fetch proofs, classify reads")
    p.add_argument("--chain", type=int, required=True, metavar="ID", help="chain id: 56, 8453 or 196")
    p.add_argument("--container", required=True, metavar="ADDRESS", help="circuit container address")
    p.add_argument("--path", required=True, metavar="PATH", help="site file path")
    p.add_argument("--token-id", type=_non_negative_int, required=True, metavar="T", help="ERC-721 token id")
    p.add_argument("--processor-number", type=_non_negative_int, required=True, metavar="N", help="processor number")
    p.add_argument(
        "--rpc",
        action="append",
        required=True,
        metavar="NAME=URL",
        help="operator-labeled JSON-RPC endpoint (repeatable; same NAME = one operator)",
    )
    p.add_argument(
        "--proof-rpc",
        action="append",
        default=[],
        metavar="URL",
        help="extra proof provider URL (repeatable; defaults to all --rpc URLs)",
    )
    p.add_argument("--policy", choices=POLICIES, default="required", help="proof-unavailable policy")
    p.add_argument(
        "--agreement",
        choices=AGREEMENT_MODES,
        default="strict",
        help="TAP-10 §5.2 agreement for reads (default: strict)",
    )
    p.add_argument("--json", action="store_true", help="emit report-v1 JSON")
    p.add_argument("--save-capture", metavar="FILE", help="write a capture-v1 bundle for offline replay")
    p.set_defaults(handler=_cmd_verify_site)

    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: Transport | None = None,
    clock: Callable[[], float] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the CLI and return its process exit code (0, 1, 2 or 3).

    ``transport`` and ``clock`` are injectable for offline tests of
    ``verify-site``; by default the stdlib transport and ``time.monotonic``
    are used, and only ``verify-site`` ever touches the network.
    """
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    parser = build_parser()
    try:
        args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    except UsageError as exc:
        text = str(exc)
        err.write(text if text.endswith("\n") else text + "\n")
        return 1
    except SystemExit as exc:  # --help / --version
        code = exc.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 1
    handler: Handler = args.handler
    try:
        return handler(args, out, err, transport, clock)
    except (Tap21Error, OSError) as exc:
        err.write(f"tap21-verify: error: {exc}\n")
        return 1


def entrypoint() -> None:
    """Console-script entry point: ``raise SystemExit(main())``."""
    raise SystemExit(main())


__all__ = ["UsageError", "build_parser", "entrypoint", "main"]
