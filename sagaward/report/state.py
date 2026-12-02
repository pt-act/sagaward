from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

from sagaward.core.paths import run_dir_for
from sagaward.report.proposals import FunnelLog
from sagaward.report.usage import LLMUsageLedger
from sagaward.report.writer import (
    read_run_record,
    write_executive_report,
    write_run_record,
    write_vulnerabilities,
)


if TYPE_CHECKING:
    from agents.usage import Usage

    from sagaward.core.proposals.models import ProposalRecord


logger = logging.getLogger(__name__)

EvidenceClass = Literal["diff", "callback", "reachability", "race_result", "none"]
_VALID_EVIDENCE_CLASSES: frozenset[str] = frozenset(
    {"diff", "callback", "reachability", "race_result", "none"}
)

# Maps a disposer (harness) evidence_class to the harness that produced it, used only
# to label the funnel verdict. ``"none"`` carries no harness verdict and is omitted.
_EVIDENCE_TO_HARNESS: dict[str, str] = {
    "diff": "p2_diff_harness",
    "callback": "p3_oob_harness",
    "reachability": "p3_reachability",
    "race_result": "p4_race_harness",
}

# The endpoint match's boundary (residual 3): a prefix is only a match when the longer key
# continues on a path/query/fragment boundary (or the method/path space). This keeps
# ``/api/user`` from matching ``/api/users`` while still matching a sub-path of the key.
_ENDPOINT_SEPARATORS: frozenset[str] = frozenset({"/", "?", "#", " "})


def _endpoint_matches(proposal_key: str, endpoint: str) -> bool:
    """Tightened endpoint match: exact, or a prefix ending on a separator boundary.

    Replaces the loose substring test (``needle in key or key in needle``) that let
    ``/api/user`` match ``/api/users`` and a host match every path on it.
    """
    key = proposal_key.strip()
    needle = endpoint.strip()
    if not key or not needle:
        return False
    if key == needle:
        return True
    if key.startswith(needle):
        return key[len(needle)] in _ENDPOINT_SEPARATORS
    if needle.startswith(key):
        return needle[len(key)] in _ENDPOINT_SEPARATORS
    return False


@dataclass(frozen=True)
class EvidenceBinding:
    """The binding's resolution: the effective class, its note, and the matched proposal.

    ``proposal_id`` is the funnel record the binding actually consulted (``None`` when no
    record matched). It is recorded on the report so the binding is inspectable after the
    fact — the agent's cited id is not trusted, the matched one is.
    """

    evidence_class: EvidenceClass
    note: str | None
    proposal_id: str | None


def _apply_impact_gate(
    severity: str,
    evidence_class: EvidenceClass,
) -> tuple[str, str, str]:
    """Return (final_severity, gate_decision, original_severity).

    Evidence-less findings are down-graded to ``info`` so they remain visible
    but do not crowd out evidence-backed findings. The original CVSS-derived
    severity is preserved for inspection.
    """
    original_severity = severity.lower().strip()
    if evidence_class == "none":
        return "info", "downgraded_to_unconfirmed", original_severity
    return original_severity, "kept_from_cvss", original_severity


_global_report_state: ReportState | None = None


def get_global_report_state() -> ReportState | None:
    return _global_report_state


def set_global_report_state(report_state: ReportState | None) -> None:
    global _global_report_state  # noqa: PLW0603
    _global_report_state = report_state


class ReportState:
    """Per-scan product artifact state plus artifact writer.

    The Agents SDK owns model/tool execution, tracing, and conversation
    persistence. This store keeps only Sagaward-owned scan artifacts and
    report metadata. Live UI projections belong to the interface layer.

    It does not consume SDK tracing processors.
    """

    def __init__(self, run_name: str | None = None):
        self.run_name = run_name
        self.run_id = run_name or f"run-{uuid4().hex[:8]}"
        self.start_time = datetime.now(UTC).isoformat()
        self.end_time: str | None = None

        self.vulnerability_reports: list[dict[str, Any]] = []
        self.final_scan_result: str | None = None
        self.funnel_log: FunnelLog = FunnelLog()

        self.scan_results: dict[str, Any] | None = None
        self.scan_config: dict[str, Any] | None = None
        self._llm_usage = LLMUsageLedger()
        self.run_record: dict[str, Any] = {
            "run_id": self.run_id,
            "run_name": self.run_name,
            "start_time": self.start_time,
            "end_time": None,
            "status": "running",
            "targets_info": [],
            "llm_usage": self._build_llm_usage_record(),
        }
        self._run_dir: Path | None = None
        self._saved_vuln_ids: set[str] = set()

        self.caido_url: str | None = None
        self.vulnerability_found_callback: Callable[[dict[str, Any]], None] | None = None

    def get_run_dir(self) -> Path:
        if self._run_dir is None:
            run_dir_name = self.run_name if self.run_name else self.run_id
            self._run_dir = run_dir_for(run_dir_name)
            self._run_dir.mkdir(parents=True, exist_ok=True)

        return self._run_dir

    def hydrate_from_run_dir(self) -> None:
        """Reload prior-scan state from ``{run_dir}/`` for resume.

        Restores:

        - ``vulnerability_reports`` from ``vulnerabilities.json`` so
          :meth:`add_vulnerability_report` doesn't allocate a colliding
          ``vuln-0001`` and overwrite the prior on-disk MD.
        - ``run_record`` from ``run.json`` so timestamps, run inputs,
          status, and final report state have one public source of truth.

        Idempotent on missing files (fresh runs land here too via the
        same code path). **Raises on corruption** — silently swallowing
        a corrupt ``vulnerabilities.json`` would let the next vuln
        allocate ``vuln-0001`` and overwrite the prior MD on disk
        (data loss). Caller is expected to fail the run loud and let
        the user inspect ``{run_dir}`` or pick a fresh ``--run-name``.
        """
        run_dir = self.get_run_dir()

        data = read_run_record(run_dir)
        if data:
            self.run_record.update(data)
            if isinstance(data.get("start_time"), str):
                self.start_time = data["start_time"]
            if isinstance(data.get("end_time"), str):
                self.end_time = data["end_time"]
            scan_results = data.get("scan_results")
            if isinstance(scan_results, dict):
                self.scan_results = scan_results
                self.final_scan_result = self._format_final_scan_result(scan_results)
            self._hydrate_llm_usage(data.get("llm_usage"))
            logger.info("report state hydrated run.json from %s", run_dir)

        json_path = run_dir / "vulnerabilities.json"
        if json_path.exists():
            try:
                data = json.loads(json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(
                    f"vulnerabilities.json at {json_path} is corrupt ({exc}); "
                    f"refusing to start fresh — that would overwrite prior "
                    f"vulnerability MDs on disk. Inspect or delete the run dir.",
                ) from exc
            if not isinstance(data, list):
                raise RuntimeError(
                    f"vulnerabilities.json at {json_path} is not a list",
                )
            self.vulnerability_reports = [r for r in data if isinstance(r, dict)]
            for r in self.vulnerability_reports:
                rid = r.get("id")
                if isinstance(rid, str):
                    self._saved_vuln_ids.add(rid)
            logger.info(
                "report state hydrated %d vulnerability report(s)",
                len(self.vulnerability_reports),
            )

        funnel_path = run_dir / "funnel.json"
        if funnel_path.exists():
            try:
                self.funnel_log = FunnelLog.load(funnel_path)
                logger.info(
                    "report state hydrated %d funnel record(s)",
                    len(self.funnel_log.list_records()),
                )
            except (OSError, RuntimeError) as exc:
                logger.warning("failed to hydrate funnel log: %s", exc)

    def add_vulnerability_report(
        self,
        title: str,
        severity: str,
        description: str | None = None,
        impact: str | None = None,
        target: str | None = None,
        technical_analysis: str | None = None,
        poc_description: str | None = None,
        poc_script_code: str | None = None,
        remediation_steps: str | None = None,
        cvss: float | None = None,
        cvss_breakdown: dict[str, str] | None = None,
        endpoint: str | None = None,
        method: str | None = None,
        cve: str | None = None,
        cwe: str | None = None,
        code_locations: list[dict[str, Any]] | None = None,
        agent_id: str | None = None,
        agent_name: str | None = None,
        evidence_class: EvidenceClass = "none",
        artifacts: list[dict[str, Any]] | None = None,
        proposal_id: str | None = None,
    ) -> str:
        if evidence_class not in _VALID_EVIDENCE_CLASSES:
            raise ValueError(
                f"Invalid evidence_class '{evidence_class}'; "
                f"must be one of: {sorted(_VALID_EVIDENCE_CLASSES)}"
            )

        final_severity, gate_decision, original_severity = _apply_impact_gate(
            severity, evidence_class
        )
        report_id = f"vuln-{len(self.vulnerability_reports) + 1:04d}"

        report: dict[str, Any] = {
            "id": report_id,
            "title": title.strip(),
            "severity": final_severity,
            "original_severity": original_severity,
            "evidence_class": evidence_class,
            "impact_gate_decision": gate_decision,
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

        if description:
            report["description"] = description.strip()
        if impact:
            report["impact"] = impact.strip()
        if target:
            report["target"] = target.strip()
        if technical_analysis:
            report["technical_analysis"] = technical_analysis.strip()
        if poc_description:
            report["poc_description"] = poc_description.strip()
        if poc_script_code:
            report["poc_script_code"] = poc_script_code.strip()
        if remediation_steps:
            report["remediation_steps"] = remediation_steps.strip()
        if cvss is not None:
            report["cvss"] = cvss
        if cvss_breakdown:
            report["cvss_breakdown"] = cvss_breakdown
        if endpoint:
            report["endpoint"] = endpoint.strip()
        if method:
            report["method"] = method.strip()
        if cve:
            report["cve"] = cve.strip()
        if cwe:
            report["cwe"] = cwe.strip()
        if code_locations:
            report["code_locations"] = code_locations
        if agent_id:
            report["agent_id"] = agent_id
        if agent_name:
            report["agent_name"] = agent_name
        if artifacts:
            report["artifacts"] = artifacts
        if proposal_id:
            # Residual 1: the binding's matched proposal is recorded on the report, so the
            # binding is inspectable after the fact (the agent's cited id is not trusted).
            report["proposal_id"] = proposal_id

        self.vulnerability_reports.append(report)
        logger.info(f"Added vulnerability report: {report_id} - {title}")

        if self.vulnerability_found_callback:
            self.vulnerability_found_callback(report)

        linked_proposal_id = self._link_disposer_verdict_to_funnel(
            report_id=report_id,
            endpoint=endpoint,
            evidence_class=evidence_class,
            proposal_id=proposal_id,
        )
        if linked_proposal_id is not None:
            report["proposal_id"] = linked_proposal_id

        self.save_run_data()
        return report_id

    def _link_disposer_verdict_to_funnel(
        self,
        *,
        report_id: str,
        endpoint: str | None,
        evidence_class: EvidenceClass,
        proposal_id: str | None,
    ) -> str | None:
        """Link-only: attach the final ``report_id`` onto its matching proposal record.

        Glass-box instrumentation only. As of the Spec B harness wiring, the *verdict* is
        recorded from the single emit point (``record_harness_run``, driven by the factory
        emit-wrapper at every harness exit); this path no longer records a verdict, it only
        links the report id. It never alters the report dict, the impact gate, or
        ``vulnerability_reports``. Evidence-less (``"none"``) findings carry no harness
        verdict and are not linked. If no proposal can be unambiguously matched, this is a
        no-op — so engagements that never used the propose tool are unaffected.

        Returns the linked ``proposal_id`` (or ``None``) so the report can record it.
        """
        harness_name = _EVIDENCE_TO_HARNESS.get(evidence_class)
        if harness_name is None:
            return None  # "none" / unknown — not a disposer-confirmed report.

        record: ProposalRecord | None = None
        if proposal_id is not None:
            record = self.funnel_log.get(proposal_id)
        if record is None:
            record = self._match_open_proposal(endpoint)
        if record is None:
            return None

        self.funnel_log.record_report(record.proposal_id, report_id)
        return record.proposal_id

    def record_harness_run(
        self,
        *,
        harness_name: str,
        verdict: str = "unconfirmed",
        evidence_class: EvidenceClass = "none",
        endpoint: str | None = None,
        proposal_id: str | None = None,
        cost_ms: float = 0.0,
    ) -> str | None:
        """Emit-only observability hook: append one harness run to its proposal record.

        This is the Spec B Step-0 funnel-completeness hook. Spec A's report path records
        **confirmed** runs only; this lets the funnel capture **every** harness run (confirmed
        or unconfirmed) so ``Prec_gate`` / ``funnel_efficiency`` are unbiased.

        **Funnel-completeness (structural auto-registration, 2026-07-24):** when a disposer
        fires without a prior ``propose_vulnerability_investigation`` call (direct-filing
        disposers such as ``auth_matrix``), no ``ProposalRecord`` exists to link against.
        Rather than silently dropping the run (which yields an empty funnel and makes E1
        metrics unmeasurable), we auto-register a synthetic ``ProposalRecord`` so every
        harness run is funnel-complete by construction.  Gate neutrality is preserved: the
        auto-record carries no ``evidence_class``, no disposition, and no report; it is
        observability-only (same contract as a normal propose→dispose path).  The record is
        tagged ``harnesses_selected=[harness_name]`` to distinguish it from operator-proposed
        records in post-hoc analysis.  Explicit ``proposal_id`` always wins; endpoint-matched
        and ambiguous-match fallbacks are tried before auto-registration.

        Strictly observability: it creates no report, changes no harness verdict or
        ``evidence_class``, mutates nothing outside ``funnel_log``, and **never raises** — so a
        harness's disposition is byte-identical with or without it. Returns the ``proposal_id``
        it recorded against, or ``None`` if no proposal matched (or on any internal error).
        """
        try:
            ec: EvidenceClass = (
                evidence_class if evidence_class in _VALID_EVIDENCE_CLASSES else "none"
            )
            record: ProposalRecord | None = None
            if proposal_id is not None:
                cited = self.funnel_log.get(proposal_id)
                if (
                    cited is not None
                    and endpoint is not None
                    and cited.endpoint_key.strip() != endpoint.strip()
                ):
                    # S-1: an explicit proposal id is not sufficient without
                    # endpoint agreement. A run that names one finding's proposal
                    # while testing another endpoint must not attach a verdict to
                    # the cited proposal.
                    logger.warning(
                        "funnel emit-hook refused a mismatched binding: proposal %s is for "
                        "endpoint %r, not %r",
                        proposal_id,
                        cited.endpoint_key,
                        endpoint,
                    )
                    return None
                record = cited
            if record is None:
                record = self._match_recordable_proposal(endpoint)
            if record is None:
                # Structural auto-registration (2026-07-24): direct-filing disposers (e.g.
                # auth_matrix) may bypass ``propose_vulnerability_investigation``, leaving no
                # ProposalRecord to link against.  Silently dropping a *confirmed* run makes
                # E1 metrics unmeasurable (Prec_gate denominator = 0).  For confirmed runs we
                # auto-register a synthetic ProposalRecord so the funnel is complete by
                # construction.  Unconfirmed probes with no match remain as no-ops to avoid
                # flooding the funnel with uninformative synthetic records.
                # Gate neutrality: the auto-record carries no evidence_class, no disposition,
                # no report; it is observability-only (same contract as a normal propose→dispose
                # path).  Tagged harnesses_selected=[harness_name] for post-hoc analysis.
                if ec == "none":
                    return None  # unconfirmed + no match → no-op (old behaviour preserved)
                record = self.funnel_log.start_proposal(
                    engagement_id=self.run_id,
                    endpoint_key=endpoint or f"auto:{harness_name}",
                    harnesses_selected=[harness_name],
                )
                logger.debug(
                    "funnel auto-registered synthetic proposal for direct-filing disposer "
                    "(harness=%s endpoint=%s proposal_id=%s)",
                    harness_name,
                    endpoint,
                    record.proposal_id,
                )
            self.funnel_log.record_harness_verdict(
                record.proposal_id, harness_name, verdict, ec, cost_ms=cost_ms
            )
        except Exception:
            # Observability must never perturb the disposer: swallow everything.
            logger.exception("funnel emit-hook failed (non-fatal; observability only)")
            return None
        else:
            return record.proposal_id

    def resolve_evidence_class(
        self,
        claimed: EvidenceClass,
        *,
        endpoint: str | None = None,
        proposal_id: str | None = None,
    ) -> EvidenceBinding:
        """Bind a claimed evidence class to the recorded harness verdicts (S-1).

        The report tool's ``evidence_class`` is a *claim*, not a fact. The effective
        class is the evidence class of the most recent **confirmed** harness verdict
        recorded against the matching proposal; a claim with no corroborating verdict
        resolves to ``"none"`` (the impact gate then down-grades the finding to
        ``info``). Naming evidence therefore cannot forge it: only a harness that
        actually ran and recorded a confirmed verdict can raise the class.

        The match key is verified, not trusted (residual 1): a cited ``proposal_id``
        only counts when that proposal's ``endpoint_key`` equals the report's
        ``endpoint``, and the endpoint fallback requires the same equality. A report
        can therefore not borrow another finding's confirmed class. The matched
        proposal's id is returned so the report can record it.

        Returns an :class:`EvidenceBinding`; ``note`` is ``None`` when the claim was
        corroborated, otherwise a short explanation for the tool's return payload.
        """
        record: ProposalRecord | None = None
        mismatch_note: str | None = None
        if proposal_id is not None:
            cited = self.funnel_log.get(proposal_id)
            if cited is not None:
                if endpoint is not None and cited.endpoint_key.strip() == endpoint.strip():
                    record = cited
                else:
                    mismatch_note = (
                        f"the cited proposal '{proposal_id}' is for endpoint "
                        f"'{cited.endpoint_key}', not this finding's endpoint; "
                        "a confirmed class cannot be borrowed across findings"
                    )
        if record is None:
            record = self._match_recordable_proposal(endpoint, exact=True)
        if record is None:
            return EvidenceBinding(
                "none",
                mismatch_note or "no recorded harness verdict matches this finding",
                None,
            )
        for verdict in reversed(record.verdicts):
            if verdict.verdict == "confirmed" and verdict.evidence_class != "none":
                if claimed != verdict.evidence_class:
                    return EvidenceBinding(
                        verdict.evidence_class,
                        f"claimed evidence_class '{claimed}' is not backed by the recorded "
                        f"verdict; using the recorded '{verdict.evidence_class}'",
                        record.proposal_id,
                    )
                return EvidenceBinding(verdict.evidence_class, None, record.proposal_id)
        return EvidenceBinding(
            "none",
            "no confirmed harness verdict is recorded for this finding",
            record.proposal_id,
        )

    def _match_recordable_proposal(
        self, endpoint: str | None, *, exact: bool = False
    ) -> ProposalRecord | None:
        """Best-effort single match for the emit-hook: a proposal for this endpoint.

        Unlike ``_match_open_proposal``, both prior verdicts *and* a linked report are allowed
        so that (a) successive runs of the same proposal accumulate, and (b) a confirmed run —
        whose ``report_id`` was attached by the link-only report path *before* the emit-wrapper
        fires on the tool's return — still records its verdict against that proposal. Still
        requires an unambiguous single endpoint match; explicit ``proposal_id`` is preferred.

        The match is the tightened endpoint match (exact, or a prefix on a separator
        boundary). ``exact=True`` is the binding's stricter rule: the report must cite the
        proposal's ``endpoint_key`` verbatim.
        """
        if not endpoint:
            return None
        needle = endpoint.strip()
        if not needle:
            return None

        def _matches(key: str) -> bool:
            return key.strip() == needle if exact else _endpoint_matches(key, needle)

        matches = [
            r for r in self.funnel_log.list_records() if r.endpoint_key and _matches(r.endpoint_key)
        ]
        return matches[0] if len(matches) == 1 else None

    def _match_open_proposal(self, endpoint: str | None) -> ProposalRecord | None:
        """Best-effort: the single open (verdict-less, unreported) proposal for an endpoint.

        Conservative by design — returns a record only on an unambiguous single match so a
        harness-filed report is never linked to the wrong proposal. Explicit ``proposal_id``
        is always preferred over this fallback.
        """
        if not endpoint:
            return None
        needle = endpoint.strip()
        if not needle:
            return None
        matches = [
            r
            for r in self.funnel_log.list_records()
            if not r.verdicts
            and r.report_id is None
            and r.endpoint_key
            and _endpoint_matches(r.endpoint_key, needle)
        ]
        return matches[0] if len(matches) == 1 else None

    def get_existing_vulnerabilities(self) -> list[dict[str, Any]]:
        return list(self.vulnerability_reports)

    def record_sdk_usage(
        self,
        *,
        agent_id: str,
        usage: Usage | None,
        agent_name: str | None = None,
        model: str | None = None,
    ) -> None:
        """Record SDK-native token usage for one completed model run/cycle."""
        if self._llm_usage.record(
            agent_id=agent_id,
            agent_name=agent_name,
            model=model,
            usage=usage,
        ):
            self.save_run_data()

    def record_observed_llm_cost(self, cost: float) -> None:
        self._llm_usage.record_observed_cost(cost)

    def get_total_llm_usage(self) -> dict[str, Any]:
        return dict(self.run_record.get("llm_usage") or self._build_llm_usage_record())

    def update_scan_final_fields(
        self,
        executive_summary: str,
        methodology: str,
        technical_analysis: str,
        recommendations: str,
    ) -> None:
        self.scan_results = {
            "scan_completed": True,
            "executive_summary": executive_summary.strip(),
            "methodology": methodology.strip(),
            "technical_analysis": technical_analysis.strip(),
            "recommendations": recommendations.strip(),
            "success": True,
        }

        self.final_scan_result = self._format_final_scan_result(self.scan_results)
        self.run_record["scan_results"] = self.scan_results

        logger.info("Updated scan final fields")
        self.save_run_data(mark_complete=True)

    def set_scan_config(self, config: dict[str, Any]) -> None:
        self.scan_config = config
        self.run_record["status"] = "running"
        self.run_record["end_time"] = None
        self.run_record.pop("scan_results", None)
        self.end_time = None
        self.scan_results = None
        self.final_scan_result = None
        self.run_record.update(
            {
                "targets_info": config.get("targets", []),
                "instruction": config.get("user_instructions", ""),
                "scan_mode": config.get("scan_mode", "deep"),
                "diff_scope": config.get("diff_scope", {"active": False}),
                "non_interactive": bool(config.get("non_interactive", False)),
                "local_sources": config.get("local_sources", []),
                "scope_mode": config.get("scope_mode", "auto"),
                "diff_base": config.get("diff_base"),
            }
        )

    def save_run_data(self, mark_complete: bool = False, status: str | None = None) -> None:
        if mark_complete:
            self.end_time = datetime.now(UTC).isoformat()
            self.run_record["end_time"] = self.end_time
            self.run_record["status"] = "completed"
        elif status and self.run_record.get("status") != "completed":
            current_status = self.run_record.get("status")
            if status == "stopped" and current_status in {"failed", "interrupted"}:
                status = str(current_status)
            if self.end_time is None:
                self.end_time = datetime.now(UTC).isoformat()
            self.run_record["end_time"] = self.end_time
            self.run_record["status"] = status

        self._sync_llm_usage_record()
        self._save_artifacts()

    def cleanup(self, status: str = "stopped") -> None:
        self.save_run_data(status=status)

    def _format_final_scan_result(self, scan_results: dict[str, Any]) -> str:
        return f"""# Executive Summary

{str(scan_results.get("executive_summary", "")).strip()}

# Methodology

{str(scan_results.get("methodology", "")).strip()}

# Technical Analysis

{str(scan_results.get("technical_analysis", "")).strip()}

# Recommendations

{str(scan_results.get("recommendations", "")).strip()}
"""

    def _save_artifacts(self) -> None:
        """Write scan artifacts under ``run_dir``."""
        run_dir = self.get_run_dir()
        try:
            run_dir.mkdir(parents=True, exist_ok=True)

            if self.final_scan_result:
                write_executive_report(run_dir, self.final_scan_result)

            if self.vulnerability_reports:
                write_vulnerabilities(run_dir, self.vulnerability_reports, self._saved_vuln_ids)

            self.funnel_log.save(run_dir / "funnel.json")

            write_run_record(run_dir, self.run_record)

            logger.info("Essential scan data saved to: %s", run_dir)
        except (OSError, RuntimeError):
            logger.exception("Failed to save scan data")

    def _sync_llm_usage_record(self) -> None:
        self.run_record["llm_usage"] = self._build_llm_usage_record()

    def _build_llm_usage_record(self) -> dict[str, Any]:
        return self._llm_usage.to_record()

    def _hydrate_llm_usage(self, raw_usage: Any) -> None:
        self._llm_usage.hydrate(raw_usage)
        self._sync_llm_usage_record()


def litellm_cost_callback(
    kwargs: Any,
    completion_response: Any,
    _start_time: Any = None,
    _end_time: Any = None,
) -> None:
    """LiteLLM ``success_callback`` adapter; forwards observed cost to the active scan."""
    cost: float | None = None
    raw = kwargs.get("response_cost") if isinstance(kwargs, dict) else None
    if isinstance(raw, int | float) and raw > 0:
        cost = float(raw)

    if cost is None:
        hidden = getattr(completion_response, "_hidden_params", None) or {}
        candidate = hidden.get("response_cost") if isinstance(hidden, dict) else None
        if isinstance(candidate, int | float) and candidate > 0:
            cost = float(candidate)
        else:
            headers = hidden.get("additional_headers") or {} if isinstance(hidden, dict) else {}
            raw = (
                headers.get("llm_provider-x-litellm-response-cost")
                if isinstance(headers, dict)
                else None
            )
            try:
                value = float(raw) if raw is not None else None
            except (TypeError, ValueError):
                value = None
            if value is not None and value > 0:
                cost = value

    if cost is None or cost <= 0:
        return
    report_state = get_global_report_state()
    if report_state is None:
        return
    try:
        report_state.record_observed_llm_cost(cost)
    except Exception:
        logger.exception("Failed to record observed LiteLLM cost")
