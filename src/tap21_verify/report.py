"""Deterministic report serialization and human-readable summaries (``report-v1``)."""
from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .chains import get_chain
from .errors import ConfigurationError
from .outcomes import exit_code_for_summary

REPORT_SCHEMA = "report-v1"
CAPTURE_SCHEMA = "capture-v1"


def dump_json(document: Mapping[str, Any] | Any) -> str:
    """Serialize a JSON document deterministically (sorted keys, trailing newline)."""
    return json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def report_exit_code(report: Mapping[str, Any]) -> int:
    """CLI exit code for a report: 0 proven, 2 unavailable, 3 mismatch."""
    return exit_code_for_summary(report["summary"])


def _abbrev(value: Any, limit: int = 96) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def format_report_text(report: Mapping[str, Any]) -> str:
    """Multi-line human summary of a ``report-v1`` dictionary."""
    chain_id = report["chainId"]
    try:
        chain_name = get_chain(chain_id).name
    except (ConfigurationError, TypeError):
        chain_name = str(chain_id)
    block = report["block"]
    header = f"chain {chain_id} ({chain_name})  policy {report['policy']}  state root: {report['stateRootReason']}"
    block_line = (
        f"block {block['number'] if block['number'] is not None else '-'}  "
        f"hash {block['hash'] or '-'}  stateRoot {block['stateRoot'] or '-'}"
    )
    if "pinLag" in block:
        block_line += f"  pinLag {block['pinLag']}"
    gates = report["gates"]
    gate_line = "gates: " + "  ".join(f"{name}={'hold' if gate['holds'] else 'FAIL'}" for name, gate in gates.items())
    lines = [header, block_line, gate_line, "reads:"]
    for entry in report["reads"]:
        line = f"  {entry['outcome']:<16} {entry['read']:<20}"
        if entry["reason"] is not None:
            line += f" [{entry['reason']}]"
        line += f"  adopted={_abbrev(entry['adopted'])}  proven={_abbrev(entry['proven'])}"
        if entry["outcome"] != "proven":
            tags = []
            if entry["proofVerified"]:
                tags.append("proofVerified")
            if entry["accepted"]:
                tags.append("accepted")
            if tags:
                line += f"  ({', '.join(tags)})"
        lines.append(line)
    not_covered = report["notCovered"]
    if not_covered:
        lines.append("not covered by TAP-21 §8.1 (never proof-verified): " + ", ".join(not_covered))
    summary = report["summary"]
    exit_code = report_exit_code(report)
    lines.append(
        f"summary: proven={summary['proven']} proof-unavailable={summary['proofUnavailable']} "
        f"proof-mismatch={summary['proofMismatch']} not-covered={summary['notCovered']}  exit={exit_code}"
    )
    return "\n".join(lines)
