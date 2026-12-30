"""Offline tests for the opt-in live smoke script's argument handling."""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest


def _load_live_smoke() -> ModuleType:
    path = Path(__file__).resolve().parents[1] / "scripts" / "live_smoke.py"
    spec = importlib.util.spec_from_file_location("live_smoke", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_smoke_missing_rpc_exits_one(capsys: pytest.CaptureFixture[str]) -> None:
    live_smoke = _load_live_smoke()
    assert live_smoke.main(["--chain", "56"]) == 1
    err = capsys.readouterr().err
    assert "usage: live_smoke" in err
    assert "the following arguments are required: --rpc" in err


def test_live_smoke_bad_choice_exits_one(capsys: pytest.CaptureFixture[str]) -> None:
    live_smoke = _load_live_smoke()
    assert live_smoke.main(["--chain", "999", "--rpc", "a=http://a.rpc"]) == 1
    err = capsys.readouterr().err
    assert "invalid choice:" in err
    assert "999" in err
