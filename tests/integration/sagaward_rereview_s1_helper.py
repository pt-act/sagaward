"""Clean-process helper for the S-1 real-container regression.

This helper exercises the **real** ``sagaward.core.identity.replay.replay_as_identity``
implementation. It never assigns to or replaces that function.

Only the lowest-level Caido transport is stubbed, because no live Caido service is
available in the test environment:

* ``caido_api.view_request`` — supplies the captured request (the fixture's
  ``GET /state``) instead of fetching it from Caido's request store.
* ``caido_api.get_client`` — returns an inert sentinel instead of logging in to
  Caido and opening a gql transport.
* ``caido_api.replay_send_raw`` — performs the HTTP exchange with the fixture
  container and returns the raw response bytes in Caido's replay-result shape.

Everything above that boundary is the production code path: the auth-header
strip, the identity overlay, ``parse_raw_request``, ``full_url_from_components``,
``apply_modifications``, ``build_raw_request``, ``parse_raw_response``, and the
``replay_as_identity`` return contract.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlparse


# Captured before any stubbing so the helper can prove it did not replace the
# real replay function.
_STATE: dict[str, Any] = {"real_replay": None}
_SENTINEL = object()
_SEND_CALLS: list[bytes] = []
_ORIGINAL_TRANSPORT: dict[str, Any] = {}


def _captured_request(base_url: str) -> tuple[bytes, str, bool]:
    """Build the raw captured request the transport stub will hand to replay."""
    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    is_tls = parsed.scheme == "https"
    raw = (f"GET /state HTTP/1.1\r\nHost: {parsed.netloc}\r\nConnection: close\r\n\r\n").encode()
    return raw, host, is_tls


def install_transport_stubs(base_url: str) -> None:
    """Stub only the Caido transport; leave ``replay_as_identity`` untouched."""
    from sagaward.core.identity import replay as replay_module
    from sagaward.tools.proxy import caido_api

    _STATE["real_replay"] = replay_module.replay_as_identity
    raw, host, is_tls = _captured_request(base_url)

    async def _view_request(request_id: str, *, part: str = "request") -> Any:
        _ = part
        if request_id != "state-req":
            raise AssertionError(f"unexpected request_id: {request_id}")
        return SimpleNamespace(request=SimpleNamespace(raw=raw, host=host, is_tls=is_tls))

    async def _get_client() -> Any:
        return _SENTINEL

    async def _replay_send_raw(
        client: Any,
        *,
        raw: bytes,
        connection: Any,
    ) -> dict[str, Any]:
        if client is not _SENTINEL:
            raise AssertionError("replay_send_raw received an unexpected client")
        _SEND_CALLS.append(raw)
        started = time.time()
        with socket.create_connection((connection.host, connection.port), timeout=10) as sock:
            sock.sendall(raw)
            chunks: list[bytes] = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        return {
            "session_id": "s1-transport-stub",
            "status": "DONE",
            "error": None,
            "elapsed_ms": int((time.time() - started) * 1000),
            "response_raw": b"".join(chunks),
        }

    if not _ORIGINAL_TRANSPORT:
        _ORIGINAL_TRANSPORT.update(
            view_request=caido_api.view_request,
            get_client=caido_api.get_client,
            replay_send_raw=caido_api.replay_send_raw,
        )
    caido_api.view_request = _view_request
    caido_api.get_client = _get_client
    caido_api.replay_send_raw = _replay_send_raw


def restore_transport_stubs() -> None:
    """Undo :func:`install_transport_stubs` (used by the in-process unit cell)."""
    from sagaward.tools.proxy import caido_api

    for name, original in _ORIGINAL_TRANSPORT.items():
        setattr(caido_api, name, original)
    _ORIGINAL_TRANSPORT.clear()


def assert_real_replay_path() -> None:
    """Fail if the helper replaced ``replay_as_identity`` or bypassed its rebuild."""
    from sagaward.core.identity import replay as replay_module

    if replay_module.replay_as_identity is not _STATE["real_replay"]:
        raise SystemExit("helper replaced replay_as_identity")
    if replay_module.replay_as_identity.__module__ != "sagaward.core.identity.replay":
        raise SystemExit("replay_as_identity is not the production implementation")
    if replay_module.replay_as_identity.__qualname__ != "replay_as_identity":
        raise SystemExit("replay_as_identity is not the production implementation")
    if len(_SEND_CALLS) != 4:
        raise SystemExit(
            f"expected 4 real replay sends (one per ladder identity), got {len(_SEND_CALLS)}"
        )
    # ``build_raw_request`` is the real rebuild step; it adds this header when the
    # captured request does not already carry one.
    if not all(b"User-Agent: sagaward" in sent for sent in _SEND_CALLS):
        raise SystemExit("replay did not run the real request-rebuild path")


def main() -> None:
    repo = Path(sys.argv[1])
    base_url = sys.argv[2]
    run_dir = Path(sys.argv[3])
    sys.path.insert(0, str(repo))

    from agents.tool_context import ToolContext

    from sagaward.agents import factory
    from sagaward.report.state import (
        ReportState,
        get_global_report_state,
        set_global_report_state,
    )

    install_transport_stubs(base_url)

    previous = get_global_report_state()
    state = ReportState(run_name="s1-rereview")
    state._run_dir = run_dir
    set_global_report_state(state)
    try:
        endpoint_b = "POST https://target.example/api/admin/transfer"
        proposal_b = state.funnel_log.start_proposal(
            engagement_id=state.run_id,
            endpoint_key=endpoint_b,
            harnesses_selected=[],
        ).proposal_id
        args = json.dumps(
            {
                "request_id": "state-req",
                "target_key": "127.0.0.1",
                "proposal_id": proposal_b,
            }
        )
        ctx = ToolContext(
            context={"run_dir": str(run_dir)},
            tool_name="auth_matrix",
            tool_call_id="s1-call",
            tool_arguments=args,
        )
        raw = asyncio.run(factory._auth_matrix.on_invoke_tool(ctx, args))
        result = json.loads(raw)
        record = state.funnel_log.get(proposal_b)
        confirmed_records = sum(
            1
            for item in state.funnel_log.list_records()
            if any(verdict.verdict == "confirmed" for verdict in item.verdicts)
        )
        assert_real_replay_path()
        sys.stdout.write(
            json.dumps(
                {
                    "finding_count": result["finding_count"],
                    "candidate_classes": [
                        candidate.get("evidence_class") for candidate in result["candidates"]
                    ],
                    "proposal_verdicts": [
                        {"harness": verdict.harness_name, "verdict": verdict.verdict}
                        for verdict in (record.verdicts if record else [])
                    ],
                    "confirmed_records": confirmed_records,
                    "replay_sends": len(_SEND_CALLS),
                }
            )
            + "\n"
        )
        if result["finding_count"] < 1:
            raise SystemExit("real harness did not confirm")
        if record is not None and record.verdicts:
            raise SystemExit("undeclared proposal_id borrowed a verdict")
        if confirmed_records < 1:
            raise SystemExit("real harness verdict was not recorded")
    finally:
        set_global_report_state(previous)


if __name__ == "__main__":
    main()
