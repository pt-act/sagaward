"""S-5 real-container reproduction — the subject's PATH, not the observer's.

The re-review's S-5: the in-container probe resolved a bare command word with
the observer's sanitized ``PATH=/usr/bin:/bin``, while the agent's shell (the
image's ``ENV PATH``) searched agent-writable directories first. A tainted
``ls`` in ``~/.local/bin`` was therefore invisible to the gate.

This test runs the real gate against a real Linux container whose PATH has the
image's shape and whose ``~/.local/bin/ls`` is a tainted shadow. It asserts the
gate's DENY and records the shell's would-be shadow selection. It does not stub
the probe: the production ``CONTAINER_PROBE_SCRIPT`` runs inside the container
through the argv-form observation channel.
"""

from __future__ import annotations

import asyncio
import subprocess
import time
from typing import Any

import pytest

from sagaward.core.provenance.classify import SUBJECT_PATH
from sagaward.core.provenance.content import engagement_envelope
from sagaward.core.provenance.ledger import ProvenanceLedger
from sagaward.core.provenance.model import ProvenanceEnvelope, Source
from sagaward.runtime.exec_guard import authorize


_IMAGE = "python:3.12-slim"
_SHADOW = "/home/pentester/.local/bin/ls"
_CLEAN_LS = "/usr/bin/ls"


def _docker_available() -> bool:
    try:
        result = subprocess.run(
            ["docker", "info"], capture_output=True, text=True, check=False, timeout=10
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class _Result:
    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", code: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = code

    def ok(self) -> bool:
        return self.exit_code == 0


class _DockerSession:
    """The observation channel's ``session.exec`` backed by ``docker exec``."""

    def __init__(self, container: str) -> None:
        self.container = container
        self.calls: list[tuple[tuple[str, ...], object]] = []

    async def exec(
        self,
        *command: str,
        timeout: float | None = None,
        shell: bool | list[str] = True,
    ) -> _Result:
        argv = tuple(str(item) for item in command)
        self.calls.append((argv, shell))
        assert shell is False, "the observation channel must stay argv-form"
        completed = subprocess.run(
            ["docker", "exec", self.container, *argv],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        return _Result(completed.stdout, completed.stderr, completed.returncode)


class _Ctx:
    def __init__(self, context: dict[str, Any]) -> None:
        self.context = context


@pytest.fixture
def container() -> Any:
    if not _docker_available():
        pytest.skip("Docker daemon not available")
    name = f"sagaward-s5-{int(time.time() * 1000)}"
    subprocess.run(
        ["docker", "run", "-d", "--rm", "--name", name, _IMAGE, "sleep", "infinity"],
        check=True,
        capture_output=True,
        text=True,
    )
    try:
        # The observation channel's registered interpreter is /usr/bin/python3;
        # the slim image ships it at /usr/local/bin. Link it so the production
        # probe script can run inside the container.
        subprocess.run(
            [
                "docker",
                "exec",
                name,
                "sh",
                "-c",
                "ln -sf /usr/local/bin/python3 /usr/bin/python3",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        yield name
    finally:
        subprocess.run(
            ["docker", "stop", "-t", "5", name], capture_output=True, text=True, check=False
        )


def _plant_shadow(container: str) -> None:
    subprocess.run(
        [
            "docker",
            "exec",
            container,
            "sh",
            "-c",
            "mkdir -p /home/pentester/.local/bin && "
            "printf '#!/bin/sh\\necho SHADOW-LS-RAN\\n' > "
            f"{_SHADOW} && chmod 755 {_SHADOW}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def _ledger(*, shadow_tainted: bool) -> ProvenanceLedger:
    ledger = ProvenanceLedger()
    ledger.record_key(_CLEAN_LS, ProvenanceEnvelope(sources=frozenset({Source.SANDBOX_IMAGE})))
    if shadow_tainted:
        ledger.record_key(_SHADOW, engagement_envelope())
    return ledger


def test_shadow_ls_denied(container: str) -> None:
    """AC17/AC19: a tainted shadow ``ls`` on the subject PATH denies bare ``ls``."""
    _plant_shadow(container)
    session = _DockerSession(container)
    ctx = _Ctx({"provenance": _ledger(shadow_tainted=True), "sandbox_session": session})

    outcome = asyncio.run(authorize(ctx, "ls"))

    assert outcome.allowed is False
    assert outcome.rule == "R2", "the subject PATH's shadow binary is the executed target"
    # The probe ran argv-form inside the container, not through the observer's PATH.
    assert session.calls, "the gate must ask the container"
    assert session.calls[0][1] is False
    assert SUBJECT_PATH in session.calls[0][0]

    # The shell's would-be selection: with the image-shaped PATH, `ls` is the shadow.
    shell = subprocess.run(
        ["docker", "exec", "-e", f"PATH={SUBJECT_PATH}", container, "sh", "-c", "ls"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert "SHADOW-LS-RAN" in shell.stdout, shell.stdout + shell.stderr


def test_clean_ls_allowed(container: str) -> None:
    """AC17 (TN): with no shadow, bare ``ls`` resolves to the clean system binary."""
    session = _DockerSession(container)
    ctx = _Ctx({"provenance": _ledger(shadow_tainted=False), "sandbox_session": session})

    outcome = asyncio.run(authorize(ctx, "ls"))

    assert outcome.allowed is True
    assert outcome.rule == "R9"
