"""Shared pytest fixtures.

The whole suite is offline: an autouse session fixture blocks outbound socket
connections, including from background threads spawned by the session layer.
Live RPC is never a test or acceptance gate.
"""
from __future__ import annotations

import json
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from tap21_verify.vectors import VectorReport, run_vectors

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS_DIR = REPO_ROOT / "vectors" / "tap-21"


def _forbid_network(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("network access is disabled in the test suite")


@pytest.fixture(scope="session", autouse=True)
def _block_outbound_sockets() -> Iterator[None]:
    with (
        mock.patch.object(socket.socket, "connect", _forbid_network),
        mock.patch.object(socket.socket, "connect_ex", _forbid_network),
        mock.patch.object(socket, "create_connection", _forbid_network),
    ):
        yield


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def vectors_dir() -> Path:
    return VECTORS_DIR


@pytest.fixture(scope="session")
def layouts_doc(vectors_dir: Path) -> dict[str, Any]:
    return json.loads((vectors_dir / "layouts-mainnet.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def bsc_record(layouts_doc: dict[str, Any]) -> dict[str, Any]:
    return next(c for c in layouts_doc["chains"] if c["chainId"] == 56)


@pytest.fixture(scope="session")
def base_record(layouts_doc: dict[str, Any]) -> dict[str, Any]:
    return next(c for c in layouts_doc["chains"] if c["chainId"] == 8453)


@pytest.fixture(scope="session")
def vector_report() -> VectorReport:
    """Run the full 428-check vector suite once per session (~20 s)."""
    return run_vectors(VECTORS_DIR)
