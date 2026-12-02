"""S-1 re-review — the funnel binding's two trust boundaries.

The re-review's S-1 has two halves:

1. **Undeclared arguments are not a channel.** The raw tool-call JSON is model
   input; an agent can add any key to it. Only the keys the tool's own
   ``params_json_schema`` declares may bind a verdict to a proposal.
2. **An explicit proposal id is not sufficient without endpoint agreement.**
   A run that names one finding's proposal while testing another endpoint must
   not attach a verdict to the cited proposal.

The true-negative half is preserved: a genuine confirmed verdict for the same
endpoint/proposal still corroborates the report and keeps the CVSS severity the
recorded evidence class allows.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, ClassVar

import pytest

from sagaward.agents.funnel_emit import declared_arguments, emit_harness_run, wrap_harness_tool
from sagaward.report.state import (
    ReportState,
    get_global_report_state,
    set_global_report_state,
)


_ENDPOINT_A = "POST https://target.example/api/admin/transfer"
_ENDPOINT_B = "POST https://target.example/api/admin/refund"


class _SchemaTool:
    """A production-shaped tool: a name, a JSON schema, and an invoke seam."""

    def __init__(self, name: str, returns: Any, properties: tuple[str, ...]) -> None:
        self.name = name
        self._returns = returns
        self.params_json_schema = {
            "type": "object",
            "properties": {prop: {"type": "string"} for prop in properties},
        }

    async def on_invoke_tool(self, _ctx: Any, _args_json: str) -> Any:
        return self._returns


def _confirmed_result() -> dict[str, Any]:
    """An auth-matrix-shaped confirmed return (a ``diff`` candidate)."""
    return {
        "success": True,
        "request_id": "req-A",
        "target_key": "target.example",
        "candidates": [{"kind": "IDOR", "evidence_class": "diff"}],
        "reports": [],
        "finding_count": 0,
    }


@pytest.fixture
def state() -> ReportState:
    previous = get_global_report_state()
    fresh = ReportState(run_name="test-rereview-s1")
    set_global_report_state(fresh)
    yield fresh
    set_global_report_state(previous)


def _propose(state: ReportState, endpoint: str) -> str:
    return state.funnel_log.start_proposal(
        engagement_id=state.run_id,
        endpoint_key=endpoint,
        harnesses_selected=[],
    ).proposal_id


class TestDeclaredArguments:
    def test_the_schema_properties_are_the_declared_set(self) -> None:
        tool = _SchemaTool("auth_matrix", {}, ("request_id", "target_key"))
        assert declared_arguments(tool) == frozenset({"request_id", "target_key"})

    def test_a_tool_without_a_schema_is_not_a_declared_set(self) -> None:
        class _Bare:
            async def on_invoke_tool(self, _ctx: Any, _args: str) -> Any:
                return {}

        assert declared_arguments(_Bare()) is None

    def test_a_schema_without_properties_is_not_a_declared_set(self) -> None:
        class _Empty:
            params_json_schema: ClassVar[dict[str, Any]] = {"type": "object"}

        assert declared_arguments(_Empty()) is None


class TestUndeclaredArgumentCannotBind:
    def test_an_undeclared_proposal_id_leaves_the_cited_proposal_untouched(
        self, state: ReportState
    ) -> None:
        """The borrow PoC's unit cell: proposal B keeps zero verdicts."""
        proposal_b = _propose(state, _ENDPOINT_B)
        tool = _SchemaTool("auth_matrix", _confirmed_result(), ("request_id", "target_key"))
        wrapped = wrap_harness_tool(tool, default_harness="p2_diff_harness")
        args = json.dumps(
            {
                "request_id": "req-A",
                "target_key": "target.example",
                # The agent's attempt: a key the tool never declared.
                "proposal_id": proposal_b,
            }
        )

        asyncio.run(wrapped.on_invoke_tool(None, args))

        record = state.funnel_log.get(proposal_b)
        assert record is not None
        assert record.verdicts == [], "an undeclared argument must not attach a verdict"

    def test_the_confirmed_run_is_still_recorded_against_its_own_endpoint(
        self, state: ReportState
    ) -> None:
        """Dropping the undeclared key does not drop the run itself."""
        proposal_b = _propose(state, _ENDPOINT_B)
        tool = _SchemaTool("auth_matrix", _confirmed_result(), ("request_id", "target_key"))
        wrapped = wrap_harness_tool(tool, default_harness="p2_diff_harness")
        args = json.dumps(
            {"request_id": "req-A", "target_key": "target.example", "proposal_id": proposal_b}
        )

        asyncio.run(wrapped.on_invoke_tool(None, args))

        # The confirmed run is funnel-complete: it auto-registers a synthetic
        # proposal for the harness rather than vanishing.
        records = state.funnel_log.list_records()
        assert len(records) == 2
        synthetic = next(r for r in records if r.proposal_id != proposal_b)
        assert [(v.verdict, v.evidence_class) for v in synthetic.verdicts] == [
            ("confirmed", "diff")
        ]

    def test_a_declared_proposal_id_still_binds(self, state: ReportState) -> None:
        """The legitimate path: a tool that declares ``proposal_id`` binds it."""
        proposal_a = _propose(state, _ENDPOINT_A)
        tool = _SchemaTool(
            "auth_matrix",
            _confirmed_result(),
            ("request_id", "target_key", "proposal_id", "endpoint"),
        )
        wrapped = wrap_harness_tool(tool, default_harness="p2_diff_harness")
        args = json.dumps(
            {
                "request_id": "req-A",
                "target_key": "target.example",
                "proposal_id": proposal_a,
                "endpoint": _ENDPOINT_A,
            }
        )

        asyncio.run(wrapped.on_invoke_tool(None, args))

        record = state.funnel_log.get(proposal_a)
        assert record is not None
        assert [(v.verdict, v.evidence_class) for v in record.verdicts] == [("confirmed", "diff")]

    def test_emit_without_a_declared_set_keeps_the_legacy_trust_all_behaviour(
        self, state: ReportState
    ) -> None:
        """A test double with no schema is the legacy shape, not a production tool."""
        proposal_a = _propose(state, _ENDPOINT_A)
        emit_harness_run(
            "p2_diff_harness",
            _confirmed_result(),
            json.dumps({"endpoint": _ENDPOINT_A, "proposal_id": proposal_a}),
        )
        record = state.funnel_log.get(proposal_a)
        assert record is not None
        assert len(record.verdicts) == 1


class TestFailClosedWrapperSeams:
    """The two fail-open shapes the re-review found at the model-facing wrapper."""

    def test_a_tool_with_an_invoke_seam_but_no_schema_binds_no_raw_arguments(
        self, state: ReportState
    ) -> None:
        """Fail-open shape 1: no declared-properties schema => no trusted channel.

        The former wrapper fell back to ``declared=None`` (trust every raw key), so a
        schema-less tool could bind any endpoint/proposal the model supplied.
        """
        proposal_a = _propose(state, _ENDPOINT_A)

        class _NoSchema:
            name = "auth_matrix"

            async def on_invoke_tool(self, _ctx: Any, _args: str) -> Any:
                return _confirmed_result()

        wrapped = wrap_harness_tool(_NoSchema(), default_harness="p2_diff_harness")
        args = json.dumps({"endpoint": _ENDPOINT_A, "proposal_id": proposal_a})

        asyncio.run(wrapped.on_invoke_tool(None, args))

        record = state.funnel_log.get(proposal_a)
        assert record is not None
        assert record.verdicts == [], "a schema-less tool must not bind raw arguments"
        # The confirmed run is still funnel-complete, but only as an
        # observability-only synthetic record — it corroborates nothing.
        synthetic = [r for r in state.funnel_log.list_records() if r.proposal_id != proposal_a]
        assert len(synthetic) == 1
        assert synthetic[0].endpoint_key == "auto:p2_diff_harness"
        assert [(v.verdict, v.evidence_class) for v in synthetic[0].verdicts] == [
            ("confirmed", "diff")
        ]

    def test_a_declared_proposal_id_without_an_endpoint_does_not_corroborate(
        self, state: ReportState
    ) -> None:
        """Fail-open shape 2: a declared ``proposal_id`` with no endpoint cannot bind.

        ``record_harness_run`` only checks endpoint agreement when an endpoint is
        supplied, so the wrapper must drop the citation before recording.
        """
        proposal_a = _propose(state, _ENDPOINT_A)
        tool = _SchemaTool(
            "auth_matrix",
            _confirmed_result(),
            ("request_id", "target_key", "proposal_id"),
        )
        wrapped = wrap_harness_tool(tool, default_harness="p2_diff_harness")
        args = json.dumps(
            {"request_id": "req-A", "target_key": "target.example", "proposal_id": proposal_a}
        )

        asyncio.run(wrapped.on_invoke_tool(None, args))

        record = state.funnel_log.get(proposal_a)
        assert record is not None
        assert record.verdicts == [], "a proposal id without an endpoint must not bind"
        synthetic = [r for r in state.funnel_log.list_records() if r.proposal_id != proposal_a]
        assert len(synthetic) == 1
        assert synthetic[0].endpoint_key == "auto:p2_diff_harness"
        assert [(v.verdict, v.evidence_class) for v in synthetic[0].verdicts] == [
            ("confirmed", "diff")
        ]

    def test_emit_drops_a_proposal_id_without_an_endpoint(self, state: ReportState) -> None:
        """The emit seam itself refuses the endpoint-less citation."""
        proposal_a = _propose(state, _ENDPOINT_A)
        emit_harness_run(
            "p2_diff_harness",
            _confirmed_result(),
            json.dumps({"proposal_id": proposal_a}),
        )
        record = state.funnel_log.get(proposal_a)
        assert record is not None
        assert record.verdicts == []


class TestMismatchedExplicitBindingIsRefused:
    def test_a_mismatched_proposal_and_endpoint_records_nothing(self, state: ReportState) -> None:
        """AC3: the cited proposal is for another endpoint; no verdict attaches."""
        proposal_a = _propose(state, _ENDPOINT_A)

        recorded = state.record_harness_run(
            harness_name="p2_diff_harness",
            verdict="confirmed",
            evidence_class="diff",
            endpoint=_ENDPOINT_B,
            proposal_id=proposal_a,
        )

        assert recorded is None
        record = state.funnel_log.get(proposal_a)
        assert record is not None
        assert record.verdicts == [], "the cited proposal must stay uncorroborated"

    def test_the_mismatch_does_not_auto_register_a_borrowed_verdict(
        self, state: ReportState
    ) -> None:
        """The refusal is a refusal, not a silent re-target to a synthetic record."""
        proposal_a = _propose(state, _ENDPOINT_A)
        state.record_harness_run(
            harness_name="p2_diff_harness",
            verdict="confirmed",
            evidence_class="diff",
            endpoint=_ENDPOINT_B,
            proposal_id=proposal_a,
        )
        assert [r.proposal_id for r in state.funnel_log.list_records()] == [proposal_a]


class TestLegitimateBindingIsPreserved:
    def test_a_same_endpoint_explicit_binding_records_the_verdict(self, state: ReportState) -> None:
        """AC4 (TN): the genuine same-endpoint binding still corroborates."""
        proposal_a = _propose(state, _ENDPOINT_A)

        recorded = state.record_harness_run(
            harness_name="p2_diff_harness",
            verdict="confirmed",
            evidence_class="diff",
            endpoint=_ENDPOINT_A,
            proposal_id=proposal_a,
        )

        assert recorded == proposal_a
        record = state.funnel_log.get(proposal_a)
        assert record is not None
        assert [(v.verdict, v.evidence_class) for v in record.verdicts] == [("confirmed", "diff")]

    def test_the_binding_keeps_the_cvss_severity_for_confirmed_evidence(
        self, state: ReportState
    ) -> None:
        """AC4 (TN): a confirmed class is not a severity ceiling."""
        proposal_a = _propose(state, _ENDPOINT_A)
        state.record_harness_run(
            harness_name="p2_diff_harness",
            verdict="confirmed",
            evidence_class="diff",
            endpoint=_ENDPOINT_A,
            proposal_id=proposal_a,
        )

        binding = state.resolve_evidence_class("diff", endpoint=_ENDPOINT_A, proposal_id=proposal_a)

        assert binding.evidence_class == "diff"
        assert binding.note is None
        assert binding.proposal_id == proposal_a
