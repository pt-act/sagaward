"""Centralized funnel emit-wrapper for the propose-dispose harness tools.

Spec B harness wiring (operator-approved, 2026-06-18): the funnel records **every**
harness run (confirmed *and* unconfirmed) from a single recording point — this wrapper —
while the report path (``ReportState._link_disposer_verdict_to_funnel``) is demoted to
attaching only the ``report_id``.

The wrapper is behavior-identical by construction: it calls the wrapped tool's
``on_invoke_tool`` and returns its output **unchanged**. Its only side effect is one
``record_harness_run`` per invocation, which is itself emit-only (creates no report,
changes no verdict / ``evidence_class``, never raises). Gate-neutrality (``C ⊆ P``) and the
disposer's disposition are therefore preserved.

Byte-identity of the *confirmed* end-state: when a harness confirms, it has already filed
its report via ``_do_create`` (whose return embeds the true ``evidence_class``). The wrapper
reads that exact class from ``result["report"]["evidence_class"]`` and records
``verdict="confirmed"`` with ``harness_name = _EVIDENCE_TO_HARNESS[ec]`` — exactly the
``HarnessVerdict`` the old report path used to write — so the proposal's final
``{verdict, report_id}`` end-state is unchanged. Unconfirmed runs (no report) now also emit,
with ``verdict="unconfirmed"`` / ``evidence_class="none"``.
"""

from __future__ import annotations

import copy
import json
import logging
from typing import TYPE_CHECKING, Any, cast

from sagaward.report.state import _EVIDENCE_TO_HARNESS, get_global_report_state


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from agents import FunctionTool


logger = logging.getLogger(__name__)

# The join's precision (residual 2): only an endpoint-key-shaped argument can equal a
# proposal's ``endpoint_key``. Hosts (``target``/``target_key``), captured request ids
# (``request_id``) and target ids are *not* keys — correlating on them was the best-effort
# join that could attach a verdict to the wrong proposal. Explicit ``proposal_id`` (when
# threaded) always wins inside ``record_harness_run``; this is the fallback.
_ENDPOINT_ARG_KEYS: tuple[str, ...] = ("endpoint_key", "endpoint")


def _coerce_dict(value: Any) -> dict[str, Any] | None:
    """Parse a tool result or args payload (JSON string or dict) into a dict, else None."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _extract_endpoint_key(args: dict[str, Any]) -> str | None:
    """Return the harness argument that is an endpoint key, if it passed one."""
    for key in _ENDPOINT_ARG_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def declared_arguments(tool: Any) -> frozenset[str] | None:
    """The argument names the tool's own schema declares (S-1).

    The raw tool-call JSON is model input: an agent can add any key to it. Only
    the keys the tool's ``params_json_schema`` declares are a trusted channel for
    the funnel's binding. ``None`` means the tool exposes no schema — a test
    double, never a production ``@function_tool`` — and the caller keeps the
    legacy trust-all behaviour.
    """
    schema = getattr(tool, "params_json_schema", None)
    if not isinstance(schema, dict):
        return None
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return None
    return frozenset(str(name) for name in properties)


def emit_harness_run(
    default_harness: str,
    result: Any,
    args_json: str,
    *,
    declared: frozenset[str] | None = None,
) -> None:
    """Derive ``(verdict, evidence_class, endpoint)`` from a harness return and emit one run.

    Confirmed iff the return embeds a ``report`` carrying a real (non-``none``) evidence class;
    in that case the recorded ``harness_name``/``evidence_class``/``verdict`` reproduce the
    pre-refactor report-path verdict byte-for-byte. Otherwise an ``unconfirmed`` run is emitted.

    ``declared`` is the tool schema's argument set (S-1). When it is supplied, an
    argument the schema does not declare is dropped before the binding reads it:
    adding ``proposal_id`` to a call whose tool never declared it cannot attach a
    verdict to that proposal.
    """
    result_dict = _coerce_dict(result)
    args = _coerce_dict(args_json) or {}
    if declared is not None:
        args = {key: value for key, value in args.items() if key in declared}

    evidence_class = "none"
    verdict = "unconfirmed"
    # Two harness return shapes carry a confirmed verdict:
    #   * single-report disposers embed ``report`` (dict) with an evidence_class.
    #   * auth_matrix files per-candidate and returns ``reports`` (list) plus
    #     ``candidates``/``finding_count``. Detect a confirmed evidence_class
    #     from any of these so the funnel records the confirmed run (without
    #     this, an auth_matrix IDOR is filed to vulnerabilities.json but the
    #     funnel stays empty because ``report`` (singular) is absent).
    candidate_reports: list[Any] = []
    if result_dict:
        single = result_dict.get("report")
        if isinstance(single, dict):
            candidate_reports.append(single)
        multi = result_dict.get("reports")
        if isinstance(multi, list):
            candidate_reports.extend(r for r in multi if isinstance(r, dict))
        candidates = result_dict.get("candidates")
        if isinstance(candidates, list):
            candidate_reports.extend(c for c in candidates if isinstance(c, dict))
    for rep in candidate_reports:
        reported_class = rep.get("evidence_class")
        if isinstance(reported_class, str) and reported_class in _EVIDENCE_TO_HARNESS:
            evidence_class = reported_class
            verdict = "confirmed"
            break

    harness_name = (
        _EVIDENCE_TO_HARNESS[evidence_class] if evidence_class != "none" else default_harness
    )
    endpoint = _extract_endpoint_key(args)
    proposal_id = args.get("proposal_id")
    if isinstance(proposal_id, str) and endpoint is None:
        # S-1 fail-closed: a cited proposal id with no endpoint cannot be checked
        # for agreement, so it must not corroborate the cited proposal. The run is
        # still recorded (a confirmed run auto-registers as observability-only),
        # but it is not attached to the proposal the model named.
        proposal_id = None

    state = get_global_report_state()
    if state is None:
        return

    state.record_harness_run(
        harness_name=harness_name,
        verdict=verdict,
        evidence_class=evidence_class,  # type: ignore[arg-type]
        endpoint=endpoint,
        proposal_id=proposal_id if isinstance(proposal_id, str) else None,
    )


def wrap_harness_tool(tool: FunctionTool, *, default_harness: str) -> FunctionTool:
    """Return a behavior-identical clone of ``tool`` that emits one funnel run per call.

    The wrapped ``on_invoke_tool`` delegates to the original, emits from its return value, and
    returns that value unchanged. Emission failures are swallowed (observability must never
    perturb the disposer).

    If ``tool`` is not a ``FunctionTool`` (e.g., the agents SDK is mocked to a raw function in
    a unit test), it has no ``on_invoke_tool`` and is returned unchanged — the wrapper is a
    production seam, exercised directly in ``tests/test_funnel_wrapper.py``.
    """
    original = getattr(tool, "on_invoke_tool", None)
    if not callable(original):
        return tool
    invoke = cast("Callable[[Any, str], Awaitable[Any]]", original)
    # S-1: the schema is read once, at wrap time, from the tool the factory
    # registered. The raw call JSON is model input; only declared keys bind.
    declared = declared_arguments(tool)
    if declared is None:
        # S-1 fail-closed: a tool with an invoke seam but no declared-properties
        # schema has no trusted argument channel. Bind nothing rather than
        # trusting every raw key the model supplied.
        declared = frozenset()

    async def _on_invoke(ctx: Any, args_json: str) -> Any:
        result = await invoke(ctx, args_json)
        try:
            emit_harness_run(default_harness, result, args_json, declared=declared)
        except Exception:
            logger.exception("funnel emit-wrapper failed (non-fatal; observability only)")
        return result

    wrapped = copy.copy(tool)
    wrapped.on_invoke_tool = _on_invoke
    return wrapped
