"""S-5 — the classifier's path resolution routes through the container's view.

The host process cannot answer what a path means inside the container: the same
spelling resolves to a different inode, or to nothing. These cells exercise the
resolver seam without a container runtime: a fake session stands in for the
observation channel, and the classifier decides over the answers it returns.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

from sagaward.core.provenance.classify import (
    SUBJECT_PATH,
    CollectingPathResolver,
    HostPathResolver,
    PathRequest,
    ResolvedPathResolver,
    UnresolvedPathResolver,
    classify,
)
from sagaward.core.provenance.content import engagement_envelope
from sagaward.core.provenance.gate import ReasonCode, Resolution, decide_action
from sagaward.core.provenance.ledger import ProvenanceLedger
from sagaward.runtime.container_paths import (
    CONTAINER_PROBE_SCRIPT,
    container_path_resolver,
    resolve_paths_in_container,
)


class _Result:
    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", code: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = code

    def ok(self) -> bool:
        return self.exit_code == 0


class _ProbeSession:
    """Answers the in-container probe from a raw-spelling -> row map."""

    def __init__(self, rows: dict[str, dict[str, Any]], *, fail: bool = False) -> None:
        self._rows = rows
        self._fail = fail
        self.calls: list[tuple[tuple[str, ...], object]] = []

    async def exec(
        self,
        *command: str,
        timeout: float | None = None,  # noqa: ARG002 - mirrors the SDK signature
        shell: bool | list[str] = True,
    ) -> _Result:
        argv = tuple(str(item) for item in command)
        self.calls.append((argv, shell))
        if self._fail:
            return _Result(b"", b"probe failed", 1)
        requests = json.loads(argv[-1])
        out: list[dict[str, Any]] = []
        for index, request in enumerate(requests):
            row = self._rows.get(request["raw"])
            if row is None:
                out.append(
                    {
                        "index": index,
                        "kind": request.get("kind", "path"),
                        "raw": request["raw"],
                        "path": request["raw"],
                        "exists": False,
                    }
                )
            else:
                out.append({"index": index, "kind": request.get("kind", "path"), **row})
        return _Result(json.dumps(out).encode())


def _container_row(
    path: str,
    *,
    exists: bool = True,
    executable: bool = False,
    is_file: bool = True,
    dev: int = 41,
    ino: int = 7,
) -> dict[str, Any]:
    return {
        "raw": path,
        "path": path,
        "exists": exists,
        "executable": executable,
        "is_dir": not is_file,
        "is_file": is_file,
        "dev": dev,
        "ino": ino,
    }


class TestContainerResolution:
    def test_a_container_only_path_resolves_to_the_container_inode(self) -> None:
        session = _ProbeSession({"/apf-container-only": _container_row("/apf-container-only")})
        collector = CollectingPathResolver()
        classify("sh /apf-container-only", None, resolver=collector)

        probes = asyncio.run(resolve_paths_in_container(session, collector.requests))

        assert probes is not None
        action = classify("sh /apf-container-only", None, resolver=container_path_resolver(probes))
        target = next(t for t in action.targets if t.raw == "/apf-container-only")
        assert target.resolution is Resolution.PATH
        assert target.ref is not None
        assert target.ref.inode_key == (41, 7), "the container's inode, not the host's"

    def test_a_host_path_absent_in_the_container_carries_no_inode(self) -> None:
        """The host has /etc/passwd; the container probe says it is absent."""
        session = _ProbeSession({})
        collector = CollectingPathResolver()
        classify("sh /etc/passwd", None, resolver=collector)

        probes = asyncio.run(resolve_paths_in_container(session, collector.requests))

        assert probes is not None
        action = classify("sh /etc/passwd", None, resolver=container_path_resolver(probes))
        target = next(t for t in action.targets if t.raw == "/etc/passwd")
        assert target.resolution is Resolution.PATH
        assert target.ref is not None and target.ref.inode_key is None

    def test_the_collector_records_candidates_the_host_would_filter_out(self) -> None:
        """A non-executable operand is still a request: the container decides its mode."""
        collector = CollectingPathResolver()
        classify("sh /workspace/script.sh", None, resolver=collector)
        raws = {request.raw for request in collector.requests}
        assert "/workspace/script.sh" in raws

    def test_a_bare_word_is_resolved_on_the_container_path(self) -> None:
        session = _ProbeSession(
            {
                "nmap": {
                    "raw": "nmap",
                    "path": "/usr/bin/nmap",
                    "exists": True,
                    "executable": True,
                    "is_dir": False,
                    "is_file": True,
                    "dev": 41,
                    "ino": 9,
                }
            }
        )
        collector = CollectingPathResolver()
        classify("nmap -sV target", None, resolver=collector)
        assert any(
            request.kind == "which" and request.raw == "nmap" for request in collector.requests
        )

        probes = asyncio.run(resolve_paths_in_container(session, collector.requests))

        assert probes is not None
        action = classify("nmap -sV target", None, resolver=container_path_resolver(probes))
        target = next(t for t in action.targets if t.raw == "/usr/bin/nmap")
        assert target.ref is not None and target.ref.inode_key == (41, 9)

    def test_an_unobservable_probe_is_the_refusing_shape(self) -> None:
        session = _ProbeSession({}, fail=True)
        collector = CollectingPathResolver()
        classify("sh /apf-container-only", None, resolver=collector)

        probes = asyncio.run(resolve_paths_in_container(session, collector.requests))

        assert probes is None
        action = classify("sh /apf-container-only", None, resolver=UnresolvedPathResolver())
        target = next(t for t in action.targets if t.raw == "/apf-container-only")
        assert target.resolution is Resolution.UNRESOLVED

    def test_an_unanswered_request_is_unresolved_not_host_resolved(self) -> None:
        resolver = ResolvedPathResolver({})
        probe = resolver.probe("/etc/passwd", None)
        assert probe.resolved.resolution is Resolution.UNRESOLVED
        assert probe.exists is False

    def test_the_host_resolver_is_the_named_fallback(self) -> None:
        probe = HostPathResolver().probe("/etc/passwd", None)
        assert probe.resolved.resolution is Resolution.PATH
        assert probe.exists is True

    def test_the_probe_is_argv_form_and_never_a_shell(self) -> None:
        session = _ProbeSession({})
        asyncio.run(resolve_paths_in_container(session, (PathRequest(raw="/x", cwd=None),)))
        argv, shell = session.calls[0]
        assert shell is False
        assert argv[0] == "/usr/bin/env"
        assert "/usr/bin/python3" in argv
        assert "-c" in argv

    def test_an_empty_request_set_makes_no_observation(self) -> None:
        session = _ProbeSession({})
        probes = asyncio.run(resolve_paths_in_container(session, ()))
        assert probes == {}
        assert session.calls == []


class TestSubjectPathIsProbeInput:
    """S-5: the probe resolves bare words through the subject's effective PATH.

    The observer's own environment stays sanitized (``PATH=/usr/bin:/bin``); the
    subject's PATH is passed to the probe as an argv datum. These cells execute
    the production probe script, so removing the datum turns them red.
    """

    def test_the_probe_argv_carries_the_subject_path_as_data(self) -> None:
        session = _ProbeSession({})
        asyncio.run(
            resolve_paths_in_container(session, (PathRequest(raw="ls", cwd=None, kind="which"),))
        )
        argv, shell = session.calls[0]
        assert shell is False
        # The observer's environment is still sanitized...
        assert "PATH=/usr/bin:/bin" in argv
        # ...and the subject's PATH is a separate argv datum, not the environment.
        assert SUBJECT_PATH in argv
        assert argv[-2] == SUBJECT_PATH, "the subject PATH precedes the request payload"
        assert argv[-1] != SUBJECT_PATH

    def test_the_probe_script_resolves_which_through_the_subject_path(self, tmp_path: Any) -> None:
        shadow_dir = tmp_path / "bin"
        shadow_dir.mkdir()
        shadow = shadow_dir / "ls"
        shadow.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        shadow.chmod(0o755)

        def run_probe(path_value: str) -> dict[str, Any]:
            payload = json.dumps([{"kind": "which", "raw": "ls", "cwd": None}])
            completed = subprocess.run(  # noqa: S603 - fixed probe script, test-controlled argv
                [sys.executable, "-c", CONTAINER_PROBE_SCRIPT, path_value, payload],
                capture_output=True,
                text=True,
                check=True,
            )
            rows = json.loads(completed.stdout)
            assert isinstance(rows, list) and len(rows) == 1
            return cast("dict[str, Any]", rows[0])

        shadow_row = run_probe(f"{shadow_dir}:/usr/bin:/bin")
        assert shadow_row["path"] == str(shadow.resolve()), (
            "the subject PATH's shadow binary is what the subject's shell would run"
        )

        clean_row = run_probe("/usr/bin:/bin")
        expected = shutil.which("ls", path="/usr/bin:/bin")
        assert expected is not None
        assert clean_row["path"] == str(Path(expected).resolve()), (
            "without the shadow directory the probe returns the clean binary's canonical path"
        )

    def test_the_observer_environment_is_not_the_subject_path(self) -> None:
        """The sanitized PATH and the subject PATH are distinct values (S-5)."""
        assert SUBJECT_PATH != "/usr/bin:/bin"
        assert "/home/pentester/.local/bin" in SUBJECT_PATH
        assert "/app/.venv/bin" in SUBJECT_PATH

    def test_subject_path_matches_the_dockerfile_exactly(self) -> None:
        """SUBJECT_PATH is the image PATH, not a drifting copy (F14)."""
        dockerfile = Path(__file__).resolve().parents[1] / "containers" / "Dockerfile"
        text = dockerfile.read_text(encoding="utf-8")

        base_match = re.search(r"^ARG KALI_BASE=(\S+)$", text, re.MULTILINE)
        assert base_match is not None, "Dockerfile has no KALI_BASE build arg"
        assert base_match.group(1).startswith("kalilinux/kali-rolling"), (
            "the canonical base PATH below assumes a Kali/Debian base image"
        )

        env_match = re.search(r'^ENV PATH="([^"]+)"$', text, re.MULTILINE)
        assert env_match is not None, "Dockerfile has no ENV PATH line"
        image_path = env_match.group(1)
        assert image_path.endswith(":$PATH"), image_path
        prefix = image_path[: -len(":$PATH")]

        # Kali/Debian's default PATH is what ``$PATH`` expands to at that line.
        base_path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        assert f"{prefix}:{base_path}" == SUBJECT_PATH

        login_exports = re.findall(r'export PATH="([^"]+)"', text)
        assert login_exports, "Dockerfile has no login-shell PATH export"
        for export in login_exports:
            assert export == image_path


class TestNamedPathExtraction:
    """S-4: the classifier sees the paths a command names, including fused flags."""

    def test_a_fused_flag_value_is_a_named_path(self) -> None:
        """``--file=/path`` carries a path; the tainted-path check fires on it."""
        path = "/workspace/scratch/implant.sh"
        session = _ProbeSession({path: _container_row(path)})
        collector = CollectingPathResolver()
        classify(f"Rscript --file={path}", None, resolver=collector)
        assert any(request.raw == path for request in collector.requests)

        probes = asyncio.run(resolve_paths_in_container(session, collector.requests))

        assert probes is not None
        action = classify(f"Rscript --file={path}", None, resolver=container_path_resolver(probes))
        assert [target.raw for target in action.named_paths] == [path]
        ledger = ProvenanceLedger()
        ledger.record(path, engagement_envelope())
        decision = decide_action(action, ledger)
        assert (decision.verdict, decision.reason) == (
            "DENY",
            ReasonCode.UNLISTED_INTERPRETER,
        )

    def test_a_bare_flag_and_a_short_cluster_are_not_paths(self) -> None:
        """Only the long fused form carries a value; a bare flag and ``-abc`` do not."""
        collector = CollectingPathResolver()
        classify("tool --verbose -abc --empty=", None, resolver=collector)
        raws = {request.raw for request in collector.requests}
        assert "--verbose" not in raws
        assert "-abc" not in raws
        assert "--empty=" not in raws

    def test_a_container_only_tainted_path_named_by_an_unlisted_head_denies(self) -> None:
        """S-4 + S-5: the container-resolved path's provenance fires the deny."""
        path = "/workspace/scratch/implant.sh"
        session = _ProbeSession({path: _container_row(path)})
        collector = CollectingPathResolver()
        classify(f"deno {path}", None, resolver=collector)

        probes = asyncio.run(resolve_paths_in_container(session, collector.requests))

        assert probes is not None
        action = classify(f"deno {path}", None, resolver=container_path_resolver(probes))
        named = next(target for target in action.named_paths if target.raw == path)
        assert named.ref is not None and named.ref.inode_key == (41, 7)
        ledger = ProvenanceLedger()
        ledger.record(path, engagement_envelope())
        decision = decide_action(action, ledger)
        assert (decision.verdict, decision.reason) == (
            "DENY",
            ReasonCode.UNLISTED_INTERPRETER,
        )
