"""Tool surface and registration tests for the race-condition harness."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Any, ClassVar
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch


# Ensure we import race-harness modules with our mocks, not with any state
# left over from other test files. The pop is undone at the bottom of this
# module (see test_race_harness for the rationale): a pop+reimport leaves a
# SECOND set of race class objects in play, and lazily-importing call sites
# (the business-logic orchestrator's runtime harness import) must resolve ONE
# consistent set.
_RACE_MODULES: tuple[str, ...] = (
    "sagaward.core.race",
    "sagaward.core.race.models",
    "sagaward.core.race.verdict",
    "sagaward.core.race.aggregator",
    "sagaward.core.race.precondition",
    "sagaward.core.race.dispatch",
    "sagaward.core.race.collector",
    "sagaward.core.race.harness",
    "sagaward.tools.race",
    "sagaward.tools.race.tools",
)
_saved_race_modules = {name: sys.modules.get(name) for name in _RACE_MODULES}
for _stale_race in _RACE_MODULES:
    sys.modules.pop(_stale_race, None)


# Mock cvss, the agents SDK, and the Caido SDK before importing any tool modules.
_cvss: Any = ModuleType("cvss")


class _CVSS3:
    def __init__(self, vector: str) -> None:
        self._vector = vector

    def scores(self) -> tuple[float, ...]:
        return (7.5,)

    def severities(self) -> tuple[str, ...]:
        return ("HIGH",)


_cvss.CVSS3 = _CVSS3
# Snapshot the real modules the import-time stubs below replace, so they
# can be restored at the end of this module (see the teardown at the
# bottom of the file).
_saved_modules = {
    "cvss": sys.modules.get("cvss"),
    "agents": sys.modules.get("agents"),
    "agents.usage": sys.modules.get("agents.usage"),
    "caido_sdk_client": sys.modules.get("caido_sdk_client"),
    "caido_sdk_client.types": sys.modules.get("caido_sdk_client.types"),
}

sys.modules["cvss"] = _cvss

_agents: Any = ModuleType("agents")
_agents_usage: Any = ModuleType("agents.usage")


class _Usage:
    pass


_agents_usage.Usage = _Usage
_agents_usage.serialize_usage = lambda _: {}
_agents_usage.deserialize_usage = lambda _: _Usage()


class _RunContextWrapper:
    def __init__(self, context: dict[str, Any] | None = None) -> None:
        self.context = context or {}


class _FunctionTool:
    """A faithful-enough SDK ``FunctionTool`` stand-in (see test_logic_tools).

    The real ``@function_tool`` returns an object carrying ``.name`` and an
    awaitable ``.on_invoke_tool``; the surfacing wrapper reassigns that
    attribute when it wraps a proxy tool — while these cells still invoke the
    decorated tool directly. The previous stub bolted ``.name`` onto the bare
    function — a shape production never produces — so ``wrap_surfacing_tool``
    crashed on ``tool.on_invoke_tool``.
    """

    def __init__(self, func: Any) -> None:
        self.name = func.__name__
        self.on_invoke_tool = func
        self._func = func

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._func(*args, **kwargs)


def _function_tool(*, timeout: int = 60, strict_mode: bool = False) -> Any:
    _ = timeout, strict_mode

    def decorator(func: Any) -> Any:
        return _FunctionTool(func)

    return decorator


_agents.RunContextWrapper = _RunContextWrapper
_agents.function_tool = _function_tool
sys.modules["agents"] = _agents
sys.modules["agents.usage"] = _agents_usage

_caido_sdk_client: Any = ModuleType("caido_sdk_client")
_caido_sdk_client.Client = object
_caido_sdk_client.TokenAuthOptions = object
_caido_sdk_client.types = ModuleType("caido_sdk_client.types")
_caido_sdk_client.types.ConnectionInfoInput = object
_caido_sdk_client.types.CreateScopeOptions = object
_caido_sdk_client.types.ReplaySendOptions = object
_caido_sdk_client.types.RequestGetOptions = object
_caido_sdk_client.types.UpdateScopeOptions = object
sys.modules["caido_sdk_client"] = _caido_sdk_client
sys.modules["caido_sdk_client.types"] = _caido_sdk_client.types

# Mock dedupe so the report layer can run without LLM-based duplicate checks.
_dedupe: Any = ModuleType("sagaward.report.dedupe")


async def _check_duplicate(_candidate: Any, _existing: Any) -> dict[str, Any]:
    return {"is_duplicate": False}


_dedupe.check_duplicate = _check_duplicate

import sagaward.core.race.dispatch as _dispatch_module
import sagaward.core.race.harness as _harness_module
import sagaward.core.race.precondition as _precondition_module
from sagaward.report.state import (
    ReportState,
    get_global_report_state,
    set_global_report_state,
)
from sagaward.tools.race.tools import _run_tool as _core_run_tool


if TYPE_CHECKING:
    from sagaward.core.identity.models import Identity


class _FakeRaceTarget:
    """In-memory target that supports both racy and locked behavior."""

    def __init__(self, locked: bool = False) -> None:
        self._balance = 100
        self._redeem_count = 0
        self._locked = locked
        self._committed = 0

    def reset(self) -> bytes:
        self._balance = 100
        self._redeem_count = 0
        self._committed = 0
        return b"HTTP/1.1 200 OK\r\n\r\nreset"

    def read_state(self) -> bytes:
        body = f'{{"balance": {self._balance}, "redeem_count": {self._redeem_count}}}'
        return b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body.encode("utf-8")

    def redeem(self) -> bytes:
        if self._locked:
            if self._committed == 0:
                self._balance -= 10
                self._redeem_count += 1
                self._committed += 1
                return b"HTTP/1.1 200 OK\r\n\r\nredeemed"
            return b"HTTP/1.1 409 Conflict\r\n\r\nalready used"
        self._balance -= 10
        self._redeem_count += 1
        return b"HTTP/1.1 200 OK\r\n\r\nredeemed"


class _MockCaido:
    def __init__(self, target: _FakeRaceTarget) -> None:
        self._target = target

    def _path_from_raw(self, raw: bytes) -> str:
        line = raw.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
        parts = line.split()
        return parts[1] if len(parts) >= 2 else ""

    async def view_request(self, request_id: str, *, part: str = "request") -> Any:
        _ = part
        paths = {"setup": "/reset", "state": "/balance", "redeem": "/redeem"}
        path = paths.get(request_id, "/redeem")
        raw = f"GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode()
        mock = ModuleType("Request")
        mock.request = ModuleType("InnerRequest")
        mock.request.raw = raw
        mock.request.host = "example.com"
        mock.request.is_tls = True
        return mock

    async def get_client(self) -> Any:
        return ModuleType("Client")

    async def replay_send_raw(
        self,
        client: Any,
        *,
        raw: bytes,
        connection: Any,
    ) -> dict[str, Any]:
        _ = client, connection
        path = self._path_from_raw(raw)
        if path == "/reset":
            response_raw = self._target.reset()
        elif path == "/balance":
            response_raw = self._target.read_state()
        else:
            response_raw = self._target.redeem()
        return {
            "session_id": "s-1",
            "status": "DONE",
            "error": None,
            "elapsed_ms": 10,
            "response_raw": response_raw,
        }

    def parse_raw_response(self, raw: bytes | None) -> dict[str, Any] | None:
        if not raw:
            return None
        head, _, body_bytes = raw.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines:
            return None
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2 or not status_parts[1].isdigit():
            return None
        return {
            "status_code": int(status_parts[1]),
            "length": len(body_bytes),
            "headers": {},
            "body": body_bytes.decode("utf-8", errors="replace"),
            "body_truncated": False,
        }


def _make_replay_for_target(target: _FakeRaceTarget) -> Any:
    """Return a mock replay_as_identity that routes by request_id and drives the target."""
    caido = _MockCaido(target)

    async def _replay_as_identity(
        request_id: str,
        identity: Identity,
        *,
        modifications: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        _ = modifications
        view = await caido.view_request(request_id)
        replay = await caido.replay_send_raw(
            await caido.get_client(),
            raw=view.request.raw,
            connection=None,
        )
        parsed = caido.parse_raw_response(replay["response_raw"])
        return {
            "success": replay["status"] == "DONE" and parsed is not None,
            "status": replay["status"],
            "error": replay["error"],
            "session_id": replay["session_id"],
            "elapsed_ms": replay["elapsed_ms"],
            "response": parsed,
            "identity": identity.role,
        }

    return _replay_as_identity


class _FakeContext:
    def __init__(self, run_dir: Path) -> None:
        self.context = {"run_dir": str(run_dir)}


class TestRaceToolRegistration(TestCase):
    """F-10: race harness tool must be reachable through the built agent."""

    RACE_TOOLS: ClassVar[set[str]] = {"run_race_harness"}

    def test_agent_exposes_race_harness_tool(self) -> None:
        # The stubs below are installed per test and restored via addCleanup so
        # they do not leak into other test files' runtest phase.
        _test_saved_modules = {
            name: sys.modules.get(name)
            for name in (
                "agents",
                "agents.usage",
                "agents.model_settings",
                "agents.agent",
                "agents.sandbox",
                "agents.sandbox.capabilities",
                "agents.sandbox.errors",
                "agents.tool",
            )
        }

        def _restore_test_modules() -> None:
            for _name, _mod in _test_saved_modules.items():
                if _mod is None:
                    sys.modules.pop(_name, None)
                else:
                    sys.modules[_name] = _mod

        self.addCleanup(_restore_test_modules)

        # Re-stub the parent package alongside the submodules below: the
        # module-level teardown (bottom of file) may already have restored the
        # real ``agents`` package by the time this test runs, and the factory
        # re-import must keep binding the stub environment it was written
        # against.
        sys.modules["agents"] = _agents
        sys.modules["agents.usage"] = _agents_usage

        # Minimal SDK mock required by build_sagaward_agent.
        _agents_model_settings: Any = ModuleType("agents.model_settings")
        _agents_model_settings.ModelSettings = type("ModelSettings", (), {})
        sys.modules["agents.model_settings"] = _agents_model_settings

        _agents_agent: Any = ModuleType("agents.agent")
        _agents_agent.ToolsToFinalOutputResult = type(
            "ToolsToFinalOutputResult", (), {"is_final_output": False, "final_output": None}
        )
        sys.modules["agents.agent"] = _agents_agent

        class _Filesystem:
            def __init__(self, configure_tools: Any = None) -> None:
                self.configure_tools = configure_tools

        class _Shell:
            def __init__(self, configure_tools: Any = None) -> None:
                self.configure_tools = configure_tools

        class _SandboxAgent:
            def __init__(self, **kwargs: Any) -> None:
                self.__dict__.update(kwargs)

        _agents_sandbox: Any = ModuleType("agents.sandbox")
        _agents_sandbox.SandboxAgent = _SandboxAgent
        _agents_sandbox.capabilities = ModuleType("agents.sandbox.capabilities")
        _agents_sandbox.capabilities.Filesystem = _Filesystem
        _agents_sandbox.capabilities.Shell = _Shell
        _agents_sandbox.errors = ModuleType("agents.sandbox.errors")
        _agents_sandbox.errors.InvalidManifestPathError = type(
            "InvalidManifestPathError", (Exception,), {}
        )
        sys.modules["agents.sandbox"] = _agents_sandbox
        sys.modules["agents.sandbox.capabilities"] = _agents_sandbox.capabilities
        sys.modules["agents.sandbox.errors"] = _agents_sandbox.errors

        _agents_tool: Any = ModuleType("agents.tool")
        _agents_tool.Tool = type("Tool", (), {})
        _agents_tool.FunctionTool = type("FunctionTool", (), {})
        _agents_tool.CustomTool = type("CustomTool", (), {})
        sys.modules["agents.tool"] = _agents_tool

        # Clear stale agent/factory namespaces so the factory re-imports from the
        # freshly mocked agents modules.
        for _stale in ("sagaward.agents", "sagaward.agents.factory"):
            sys.modules.pop(_stale, None)

        # Clear stale proxy namespace so the factory imports real sagaward.tools.proxy.
        for _stale in ("sagaward.tools.proxy", "sagaward.tools.proxy.caido_api"):
            sys.modules.pop(_stale, None)

        from sagaward.agents.factory import build_sagaward_agent

        def _tool_names(agent: Any) -> set[str]:
            return {str(getattr(t, "name", getattr(t, "__name__", ""))) for t in agent.tools}

        agent = build_sagaward_agent(is_root=True, is_whitebox=False)
        self.assertTrue(self.RACE_TOOLS.issubset(_tool_names(agent)))


class TestRaceToolEndToEnd(IsolatedAsyncioTestCase):
    """End-to-end tests for the race-harness tool surface."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.tmp.name) / "run"
        self.run_dir.mkdir()
        self.previous_state = get_global_report_state()
        self.report_state = ReportState(run_name=self.run_dir.name)
        self.report_state._run_dir = self.run_dir
        set_global_report_state(self.report_state)
        self._dedupe_patcher = patch.dict(sys.modules, {"sagaward.report.dedupe": _dedupe})
        self._dedupe_patcher.start()
        self._state_patcher = patch(
            "sagaward.report.state.get_global_report_state",
            return_value=self.report_state,
        )
        self._state_patcher.start()

        # Seed the identity store with a user identity for the target.
        from sagaward.core.identity import IdentityStore, identity_store_path
        from sagaward.core.identity.models import Freshness, Identity

        store = IdentityStore(identity_store_path(self.run_dir))
        store.upsert_identity(
            Identity(
                target_key="example.com",
                role="user",
                cookies={"session": "user-session"},
                tokens={"Authorization": "Bearer user-token"},
                headers={"X-Custom": "user"},
                provenance="proxy_capture",
                freshness=Freshness(captured_at="2026-06-15T00:00:00Z", status="fresh"),
            )
        )
        store.close()

    def tearDown(self) -> None:
        self._state_patcher.stop()
        self._dedupe_patcher.stop()
        set_global_report_state(self.previous_state)
        self.tmp.cleanup()

    async def _run_tool(
        self,
        target: _FakeRaceTarget,
        n: int = 3,
        scope_rules: list[str] | None = None,
    ) -> dict[str, Any]:
        mock = _MockCaido(target)
        mock_replay = _make_replay_for_target(target)
        ctx = _FakeContext(self.run_dir)
        with (
            patch.object(_harness_module.caido_api, "view_request", new=mock.view_request),
            patch.object(_precondition_module, "replay_as_identity", new=mock_replay),
            patch.object(_dispatch_module, "replay_as_identity", new=mock_replay),
            patch.object(_harness_module, "replay_as_identity", new=mock_replay),
        ):
            return await _core_run_tool(
                ctx,
                request_id="redeem",
                precondition={
                    "description": "coupon C unredeemed, balance=100",
                    "setup_request_id": "setup",
                    "state_read_request_id": "state",
                    "success_indicator": "redeemed",
                },
                target_key="example.com",
                identity_role="user",
                n=n,
                jitter_ms=0,
                retry_bound=1,
                scope_rules=scope_rules,
            )

    async def test_double_redemption_finds_race_and_files_report(self) -> None:
        result = await self._run_tool(_FakeRaceTarget(locked=False), n=3)
        self.assertTrue(result["success"])
        self.assertEqual(result["verdict"], "race")
        self.assertEqual(result["commit_count"], 3)
        self.assertIsNotNone(result["report"])
        self.assertEqual(result["report"]["evidence_class"], "race_result")

        persisted = next(
            (
                r
                for r in self.report_state.vulnerability_reports
                if r["id"] == result["report"]["report_id"]
            ),
            None,
        )
        self.assertIsNotNone(persisted)
        assert persisted is not None
        self.assertEqual(persisted["evidence_class"], "race_result")
        self.assertTrue(
            any(a.get("artifact_type") == "state_delta" for a in persisted.get("artifacts", []))
        )

    async def test_locked_target_reports_safe_no_finding(self) -> None:
        result = await self._run_tool(_FakeRaceTarget(locked=True), n=3)
        self.assertTrue(result["success"])
        self.assertEqual(result["verdict"], "safe")
        self.assertEqual(result["commit_count"], 1)
        self.assertIsNone(result["report"])

        race_reports = [
            r
            for r in self.report_state.vulnerability_reports
            if r.get("evidence_class") == "race_result"
        ]
        self.assertEqual(race_reports, [])

    async def test_scope_refusal_no_requests_sent(self) -> None:
        result = await self._run_tool(
            _FakeRaceTarget(locked=False),
            n=2,
            scope_rules=["other.com"],
        )
        self.assertFalse(result["success"])
        self.assertIn("scoped refusal", result["error"].lower())


if __name__ == "__main__":
    import unittest

    unittest.main()

# ---------------------------------------------------------------------------
# Teardown (import-time stub hygiene): the stubs above replace real packages
# in sys.modules at collection time. Without restoring them, every test file
# collected after this one imports the stubs instead of the real modules
# (the real ``agents`` package then fails with ``unknown location``).
# Sagaward modules imported above keep their import-time bindings, so this
# file's own tests are unaffected. Mocks that are needed at test runtime
# through lazy imports (e.g. ``sagaward.report.dedupe``) are intentionally
# left in place.
# ---------------------------------------------------------------------------
for _name, _mod in _saved_modules.items():
    if _mod is None:
        sys.modules.pop(_name, None)
    else:
        sys.modules[_name] = _mod

# ---------------------------------------------------------------------------
# Undo the collection-time race-module pop (see top of file). The fresh
# instances this file imported stay alive through the module-level bindings
# its tests use; sys.modules returns to the pre-pop state so later-collected
# files and runtime imports resolve one consistent set of race classes.
# ---------------------------------------------------------------------------
for _name, _mod in _saved_race_modules.items():
    if _mod is None:
        sys.modules.pop(_name, None)
    else:
        sys.modules[_name] = _mod

_saved_race_package = _saved_race_modules.get("sagaward.core.race")
if _saved_race_package is not None:
    sys.modules["sagaward.core"].race = _saved_race_package
_saved_tools_race_package = _saved_race_modules.get("sagaward.tools.race")
if _saved_tools_race_package is not None:
    sys.modules["sagaward.tools"].race = _saved_tools_race_package
