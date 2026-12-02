"""S-1 real-container regression, isolated from the suite's SDK stubs."""

from __future__ import annotations

import importlib.util
import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from sagaward.core.identity import replay as replay_module


_FIXTURE_IMAGE = "sagaward-business-logic-fixture"


def _docker_available() -> bool:
    try:
        result = subprocess.run(
            ["docker", "info"], capture_output=True, text=True, check=False, timeout=10
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _image_present() -> bool:
    result = subprocess.run(
        ["docker", "image", "inspect", _FIXTURE_IMAGE],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0


@pytest.fixture(scope="module")
def fixture_url() -> Any:
    if not _docker_available():
        pytest.skip("Docker daemon not available")
    if not _image_present():
        fixture_dir = Path(__file__).resolve().parents[2] / "benchmarks" / "business_logic_fixture"
        subprocess.run(
            ["docker", "build", "-t", _FIXTURE_IMAGE, str(fixture_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
    port = _free_port()
    name = f"sagaward-s1-fixture-{port}"
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            f"127.0.0.1:{port}:8080",
            "-e",
            "VULN_MODE=1",
            _FIXTURE_IMAGE,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            probe = subprocess.run(
                ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", f"{base_url}/state"],
                capture_output=True,
                text=True,
                check=False,
                timeout=2,
            )
            if probe.stdout.strip() == "200":
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("fixture container did not become healthy")
        yield base_url
    finally:
        subprocess.run(
            ["docker", "stop", "-t", "5", name], capture_output=True, text=True, check=False
        )


def test_undeclared_proposal_id_cannot_borrow_a_verdict(fixture_url: str, tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[2]
    helper = Path(__file__).with_name("sagaward_rereview_s1_helper.py")
    completed = subprocess.run(
        [sys.executable, "-I", str(helper), str(repo), fixture_url, str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    result = json.loads(completed.stdout)
    assert result["finding_count"] >= 1, result
    assert "diff" in result["candidate_classes"], result
    assert result["proposal_verdicts"] == [], result
    assert result["confirmed_records"] >= 1, result
    assert result["replay_sends"] == 4, result


def test_helper_does_not_replace_replay_as_identity() -> None:
    """The S-1 helper must exercise the real replay function, not a shim (F7)."""
    helper_path = Path(__file__).with_name("sagaward_rereview_s1_helper.py")
    spec = importlib.util.spec_from_file_location("sagaward_rereview_s1_helper", helper_path)
    assert spec is not None and spec.loader is not None
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)

    original = replay_module.replay_as_identity
    helper.install_transport_stubs("http://127.0.0.1:1")
    try:
        assert replay_module.replay_as_identity is original
        assert replay_module.replay_as_identity.__module__ == "sagaward.core.identity.replay"
        assert replay_module.replay_as_identity.__qualname__ == "replay_as_identity"
    finally:
        helper.restore_transport_stubs()
