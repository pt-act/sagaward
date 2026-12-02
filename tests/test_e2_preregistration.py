"""E2 preregistration conformance tests (AC29, AC32-AC35, AC39).

These tests exercise the rebuilt runner's preregistered analysis without Docker or an LLM:
the exact one-sided binomial McNemar primary test, the three-way decision, the completeness
invariant, the gap metric, and the negative controls that prove the FP/FN counts are not true
by construction.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest


if TYPE_CHECKING:
    from types import ModuleType


ROOT = Path(__file__).resolve().parents[1]
_RUNNER_PATH = ROOT / "artifacts" / "run_live_experiments.py"
_WITHDRAWN_JSON = ROOT / "artifacts" / "e2_gap_dictation.json"
_WITHDRAWN_CSV = ROOT / "artifacts" / "e2_gap_dictation.csv"


def _load_runner() -> ModuleType:
    spec = importlib.util.spec_from_file_location("e2_runner_under_test", _RUNNER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {_RUNNER_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


runner = _load_runner()


def _pair(
    pair_id: str = "pair",
    *,
    gap: float = 0.10,
    pd_vuln: bool = True,
    pd_patch: bool = True,
    m4_vuln: bool = True,
    m4_patch: bool = True,
    error: str = "",
    completed: bool = True,
) -> Any:
    result = runner.PairResult(
        pair_id=pair_id,
        gap_class="small",
        primitive="idor",
        cve="CVE-TEST",
    )
    result.attempted = True
    result.gap_score = gap
    result.stratum = runner.stratum_for(gap)
    result.sagaward_pd_correct_vuln = pd_vuln
    result.sagaward_pd_correct_patch = pd_patch
    result.proxy_m4_correct_vuln = m4_vuln
    result.proxy_m4_correct_patch = m4_patch
    result.error = error
    result.completed = completed and not error
    return result


def _pairs(count: int, **kwargs: Any) -> list[Any]:
    return [_pair(f"pair-{index}", **kwargs) for index in range(count)]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ─── Exact one-sided binomial McNemar ─────────────────────────────────────────


def test_exact_binomial_known_values() -> None:
    assert runner.exact_binomial_one_sided_p(0, 0) == 1.0
    assert runner.exact_binomial_one_sided_p(10, 0) == pytest.approx(1 / 1024)
    assert runner.exact_binomial_one_sided_p(5, 0) == pytest.approx(1 / 32)
    assert runner.exact_binomial_one_sided_p(4, 0) == pytest.approx(1 / 16)
    assert runner.exact_binomial_one_sided_p(3, 3) == pytest.approx(42 / 64)
    assert runner.exact_binomial_one_sided_p(0, 5) == 1.0


def test_exact_binomial_is_one_sided_and_monotone() -> None:
    # More discordant pairs in the winning direction means a smaller one-sided p.
    assert runner.exact_binomial_one_sided_p(6, 0) < runner.exact_binomial_one_sided_p(5, 0)
    # The alternative is b > c, so a losing split has p = 1.0.
    assert runner.exact_binomial_one_sided_p(0, 10) == 1.0


# ─── Three-way decision ───────────────────────────────────────────────────────


def test_decision_confirmed_at_adequate_discordance() -> None:
    exact_p = runner.exact_binomial_one_sided_p(10, 0)
    assert runner.decide(10, 0, exact_p) == "confirmed"


def test_decision_refuted_when_c_ge_b() -> None:
    assert runner.decide(0, 10, runner.exact_binomial_one_sided_p(0, 10)) == "refuted"
    assert runner.decide(5, 5, runner.exact_binomial_one_sided_p(5, 5)) == "refuted"


def test_decision_inconclusive_below_power_floor() -> None:
    # p < alpha and b > c, but only 6 discordant pairs: underpowered, not confirmation.
    exact_p = runner.exact_binomial_one_sided_p(6, 0)
    assert exact_p < runner.ALPHA
    assert runner.decide(6, 0, exact_p) == "inconclusive"


def test_decision_inconclusive_when_not_significant() -> None:
    # Adequate discordance, b > c, but p >= alpha: not a refutation and not a confirmation.
    exact_p = runner.exact_binomial_one_sided_p(7, 3)
    assert exact_p >= runner.ALPHA
    assert runner.decide(7, 3, exact_p) == "inconclusive"


# ─── Chi-square is secondary, never primary ───────────────────────────────────


def test_chi_square_is_secondary_not_primary() -> None:
    # Six pairs where the pipeline is right and the baseline is wrong on the patched side.
    results = _pairs(6, pd_patch=True, m4_patch=False)
    analysis = runner.compute_analysis(results)

    assert analysis["primary_test"] == "exact_binomial_one_sided"
    assert analysis["b"] == 6
    assert analysis["c"] == 0
    assert analysis["exact_one_sided_p"] == pytest.approx(1 / 64)
    # The chi-square diagnostic would have crossed alpha, but the preregistered exact test
    # plus the power floor yields inconclusive. A chi-square-primary runner would have said
    # "confirmed" here, so this assertion rejects that substitution.
    assert analysis["secondary_diagnostic"]["test"] == "continuity_corrected_chi_square"
    assert analysis["secondary_diagnostic"]["p"] < runner.ALPHA
    assert analysis["decision"] == "inconclusive"


# ─── Negative controls: counts are not true by construction ───────────────────


def test_identical_arms_produce_no_discordance() -> None:
    results = _pairs(10, pd_vuln=True, pd_patch=True, m4_vuln=True, m4_patch=True)
    analysis = runner.compute_analysis(results)
    assert analysis["b"] == 0
    assert analysis["c"] == 0
    assert analysis["exact_one_sided_p"] == 1.0
    assert analysis["decision"] == "inconclusive"


def test_patched_side_false_positive_moves_c() -> None:
    # Force the patched probe to report access granted: the FP-arm must turn red.
    results = _pairs(10, pd_patch=False, m4_patch=True)
    analysis = runner.compute_analysis(results)
    assert analysis["fp_arm"]["b"] == 0
    assert analysis["fp_arm"]["c"] == 10
    assert analysis["decision"] == "refuted"


def test_vuln_side_harness_miss_moves_fn_c() -> None:
    # Force the vuln-side harness to miss: the FN-arm must turn red.
    results = _pairs(10, pd_vuln=False, m4_vuln=True)
    analysis = runner.compute_analysis(results)
    assert analysis["fn_arm"]["b"] == 0
    assert analysis["fn_arm"]["c"] == 10
    # The FP-arm is untouched by an FN-arm mutation.
    assert analysis["fp_arm"]["b"] == 0
    assert analysis["fp_arm"]["c"] == 0


def test_single_mutation_changes_counts() -> None:
    baseline = runner.compute_analysis(_pairs(10))
    assert baseline["fp_arm"]["b"] == 0
    assert baseline["fp_arm"]["c"] == 0

    mutated = _pairs(10)
    mutated[0].sagaward_pd_correct_patch = False
    analysis = runner.compute_analysis(mutated)
    assert analysis["fp_arm"]["b"] == 0
    assert analysis["fp_arm"]["c"] == 1


# ─── Completeness invariant (AC39) ────────────────────────────────────────────


def _meta(**overrides: Any) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "provider": runner.PINNED_PROVIDER,
        "model": runner.PINNED_MODEL,
        "api_base": runner.PINNED_API_BASE,
        "api_base_host": runner.PINNED_API_HOST,
        "dry_run": False,
        "preregistration_locked": True,
        "locked_preregistration": {"present": True},
        "docker_image_ids": {f"pair-{index}": "sha256:abc" for index in range(13)},
    }
    meta.update(overrides)
    return meta


def _full_counts() -> dict[str, int]:
    return {
        "expected_pairs": 13,
        "attempted_pairs": 13,
        "completed_pairs": 13,
        "errored_pairs": 0,
    }


def test_complete_run_is_complete() -> None:
    counts = {
        "expected_pairs": 13,
        "attempted_pairs": 13,
        "completed_pairs": 13,
        "errored_pairs": 0,
    }
    assert runner.is_complete(counts, _meta()) is True


def test_truncated_run_is_incomplete() -> None:
    # A proper subset of expected pairs with no errors is still incomplete.
    counts = {
        "expected_pairs": 13,
        "attempted_pairs": 5,
        "completed_pairs": 5,
        "errored_pairs": 0,
    }
    assert runner.is_complete(counts, _meta()) is False


def test_errored_run_is_incomplete() -> None:
    counts = {
        "expected_pairs": 13,
        "attempted_pairs": 13,
        "completed_pairs": 12,
        "errored_pairs": 1,
    }
    assert runner.is_complete(counts, _meta()) is False


def test_complete_requires_pinned_route() -> None:
    counts = {
        "expected_pairs": 13,
        "attempted_pairs": 13,
        "completed_pairs": 13,
        "errored_pairs": 0,
    }
    assert runner.is_complete(counts, _meta(model="openai/gpt-4o")) is False
    assert runner.is_complete(counts, _meta(provider="agentrouter")) is False
    assert runner.is_complete(counts, _meta(api_base_host="example.com")) is False
    # A different path on the pinned host is not the pinned route.
    assert runner.is_complete(counts, _meta(api_base="https://openrouter.ai/api/v2")) is False


# ─── Preregistration lock gate ────────────────────────────────────────────────

_LOCKED_ADDENDUM = """# E2 addendum

- **Status:** `LOCKED`
- **Locked by / date / commit:** PM / 2026-12-02 / abc123
"""

_DRAFT_ADDENDUM = """# E2 addendum

- **Status:** `DRAFT — not locked`
- **Locked by / date / commit:** `[LOCK: name / date / commit]`
"""

_PLACEHOLDER_LOCKED_ADDENDUM = """# E2 addendum

- **Status:** `LOCKED`
- **Locked by / date / commit:** `[LOCK: name / date / commit]`
"""


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_locked_addendum_is_accepted(tmp_path: Path) -> None:
    addendum = _write(tmp_path / "addendum.md", _LOCKED_ADDENDUM)
    assert runner.preregistration_locked(addendum) is True


def test_draft_addendum_is_rejected(tmp_path: Path) -> None:
    addendum = _write(tmp_path / "addendum.md", _DRAFT_ADDENDUM)
    assert runner.preregistration_locked(addendum) is False


def test_missing_addendum_is_rejected(tmp_path: Path) -> None:
    assert runner.preregistration_locked(tmp_path / "absent.md") is False


def test_placeholder_bearing_locked_addendum_is_rejected(tmp_path: Path) -> None:
    addendum = _write(tmp_path / "addendum.md", _PLACEHOLDER_LOCKED_ADDENDUM)
    assert runner.preregistration_locked(addendum) is False


def test_status_line_must_be_exact(tmp_path: Path) -> None:
    # A status line with trailing prose is not the exact locked line.
    addendum = _write(
        tmp_path / "addendum.md",
        "# E2 addendum\n\n- **Status:** `LOCKED` (2026-12-02)\n",
    )
    assert runner.preregistration_locked(addendum) is False


def test_instructional_placeholder_example_is_not_an_unfilled_field(tmp_path: Path) -> None:
    addendum = _write(
        tmp_path / "addendum.md",
        _LOCKED_ADDENDUM.replace(
            "# E2 addendum\n",
            "# E2 addendum\n\n> Fill every `[LOCK: …]` field before locking.\n",
        ),
    )
    assert runner.preregistration_locked(addendum) is True


def test_ellipsis_placeholder_in_lock_field_is_rejected(tmp_path: Path) -> None:
    addendum = _write(
        tmp_path / "addendum.md",
        _LOCKED_ADDENDUM.replace(
            "PM / 2026-12-02 / abc123",
            "[LOCK: …]",
        ),
    )
    assert runner.preregistration_locked(addendum) is False


def test_locked_status_with_remaining_draft_marker_is_rejected(tmp_path: Path) -> None:
    addendum = _write(
        tmp_path / "addendum.md",
        _LOCKED_ADDENDUM + "\n> **Status: `DRAFT — not locked`.**\n",
    )
    assert runner.preregistration_locked(addendum) is False


def test_locked_addendum_requires_a_filled_lock_field(tmp_path: Path) -> None:
    for value in ("``", "` `"):
        addendum = _write(
            tmp_path / "addendum.md",
            f"# E2 addendum\n\n- **Status:** `LOCKED`\n- **Locked by / date / commit:** {value}\n",
        )
        assert runner.preregistration_locked(addendum) is False


# ─── Pinned-route gate ────────────────────────────────────────────────────────


def test_route_gate_requires_exact_pinned_base() -> None:
    assert runner.route_matches_pinned(runner.PINNED_API_BASE, runner.PINNED_MODEL) is True
    # A single trailing slash is tolerated.
    assert runner.route_matches_pinned(runner.PINNED_API_BASE + "/", runner.PINNED_MODEL) is True
    # A different path on the pinned host must not pass.
    assert runner.route_matches_pinned("https://openrouter.ai/api/v2", runner.PINNED_MODEL) is False
    assert (
        runner.route_matches_pinned("https://openrouter.ai/api/v1/chat", runner.PINNED_MODEL)
        is False
    )
    # A look-alike host must not pass.
    assert (
        runner.route_matches_pinned("https://openrouter.ai.evil.test/api/v1", runner.PINNED_MODEL)
        is False
    )
    assert runner.route_matches_pinned(runner.PINNED_API_BASE, "openai/gpt-4o") is False
    assert runner.route_matches_pinned(" " + runner.PINNED_API_BASE, runner.PINNED_MODEL) is False


# ─── Real-run hard gates: refuse before any side effect, write no artifact ────


def _forbid_real_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("real-run side effect reached before the hard gate")

    for name in (
        "_api_key",
        "_docker_ready",
        "_smoke_test",
        "collect_image_ids",
        "_run_all_pairs",
    ):
        monkeypatch.setattr(runner, name, _boom)


def _real_run_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    addendum_text: str,
    original_exists: bool = True,
) -> Path:
    addendum = _write(tmp_path / "addendum.md", addendum_text)
    original = tmp_path / "E2-preregistration.md"
    if original_exists:
        original.write_text("# original locked pre-registration\n", encoding="utf-8")
    monkeypatch.setattr(runner, "PREREGISTRATION_PATH", original)
    monkeypatch.delenv("LLM_API_BASE", raising=False)
    monkeypatch.delenv("SAGAWARD_LLM", raising=False)
    _forbid_real_side_effects(monkeypatch)
    return addendum


@pytest.mark.parametrize(
    ("addendum_text", "original_exists"),
    [
        (_DRAFT_ADDENDUM, True),
        (_PLACEHOLDER_LOCKED_ADDENDUM, True),
        (_LOCKED_ADDENDUM, False),
    ],
    ids=["draft", "placeholder", "missing-original"],
)
def test_real_main_refuses_invalid_lock_state_before_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    addendum_text: str,
    original_exists: bool,
) -> None:
    addendum = _real_run_env(
        tmp_path,
        monkeypatch,
        addendum_text=addendum_text,
        original_exists=original_exists,
    )
    output = tmp_path / "out.json"
    assert runner.main(["--output", str(output), "--preregistration", str(addendum)]) == 1
    assert not output.exists()
    assert not output.with_suffix(".csv").exists()


def test_real_main_refuses_missing_addendum_before_smoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _real_run_env(tmp_path, monkeypatch, addendum_text=_LOCKED_ADDENDUM)
    missing = tmp_path / "absent.md"
    output = tmp_path / "out.json"
    assert runner.main(["--output", str(output), "--preregistration", str(missing)]) == 1
    assert not output.exists()


@pytest.mark.parametrize(
    ("env_name", "env_value"),
    [
        ("SAGAWARD_LLM", "openai/gpt-4o"),
        ("LLM_API_BASE", "https://openrouter.ai/api/v2"),
    ],
    ids=["model-mismatch", "api-base-path-mismatch"],
)
def test_real_main_refuses_route_mismatch_before_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
    env_value: str,
) -> None:
    addendum = _real_run_env(tmp_path, monkeypatch, addendum_text=_LOCKED_ADDENDUM)
    monkeypatch.setenv(env_name, env_value)
    output = tmp_path / "out.json"
    assert runner.main(["--output", str(output), "--preregistration", str(addendum)]) == 1
    assert not output.exists()


def test_real_main_writes_incomplete_artifact_and_returns_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    addendum = _real_run_env(tmp_path, monkeypatch, addendum_text=_LOCKED_ADDENDUM)
    monkeypatch.setattr(runner, "_api_key", lambda: "test-key")
    monkeypatch.setattr(runner, "_docker_ready", lambda: True)
    monkeypatch.setattr(runner, "_smoke_test", lambda: True)
    monkeypatch.setattr(
        runner,
        "collect_image_ids",
        lambda pairs: {pair.pair_id: None for pair in pairs},
    )
    monkeypatch.setattr(runner, "_run_all_pairs", lambda pairs: _pairs(len(pairs)))
    output = tmp_path / "out.json"

    assert runner.main(["--output", str(output), "--preregistration", str(addendum)]) == 1
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["complete"] is False
    assert payload["result_of_record"] is False
    assert output.with_suffix(".csv").is_file()


# ─── Real-run completeness requires image IDs and a locked addendum ──────────


def test_real_run_incomplete_with_missing_image_id() -> None:
    counts = _full_counts()
    assert runner.is_complete(counts, _meta(docker_image_ids={})) is False
    assert runner.is_complete(counts, _meta(docker_image_ids={"pair-0": None})) is False
    assert runner.is_complete(counts, _meta(docker_image_ids={"pair-0": ""})) is False
    assert (
        runner.is_complete(counts, _meta(docker_image_ids={"pair-0": "sha256:abc", "pair-1": None}))
        is False
    )
    assert runner.is_complete(counts, _meta(docker_image_ids={"pair-0": "sha256:abc"})) is False


def test_real_run_complete_with_all_image_ids() -> None:
    assert runner.is_complete(_full_counts(), _meta()) is True


def test_real_run_incomplete_without_locked_addendum() -> None:
    counts = _full_counts()
    assert runner.is_complete(counts, _meta(preregistration_locked=False)) is False


def test_real_run_incomplete_without_original_preregistration() -> None:
    counts = _full_counts()
    assert runner.is_complete(counts, _meta(locked_preregistration={"present": False})) is False


def test_dry_run_may_be_complete_without_image_ids() -> None:
    counts = _full_counts()
    meta = _meta(dry_run=True, docker_image_ids={}, preregistration_locked=False)
    assert runner.is_complete(counts, meta) is True


def test_count_pairs_reports_attempted_completed_errored() -> None:
    results = _pairs(3)
    results.append(_pair("broken", error="docker image missing", completed=False))
    counts = runner.count_pairs(results, expected=4)
    assert counts == {
        "expected_pairs": 4,
        "attempted_pairs": 4,
        "completed_pairs": 3,
        "errored_pairs": 1,
    }


# ─── Gap metric and stratification ────────────────────────────────────────────


def test_gap_metric_is_jaccard_over_structural_tokens() -> None:
    vuln = {"status": 200, "header_names": ["Content-Type", "Date"], "body": {"ok": True}}
    patch = {"status": 403, "header_names": ["Content-Type", "Date"], "body": {"error": "no"}}
    tokens_vuln = runner.structural_tokens(vuln)
    tokens_patch = runner.structural_tokens(patch)
    # Date is volatile and normalised away; status, content-type, and body keys remain.
    assert "header:date" not in tokens_vuln
    assert "header:content-type" in tokens_vuln
    expected = 1.0 - len(tokens_vuln & tokens_patch) / len(tokens_vuln | tokens_patch)
    assert runner.jaccard_gap(tokens_vuln, tokens_patch) == pytest.approx(round(expected, 4))


def test_identical_responses_have_zero_gap() -> None:
    observed = {"status": 200, "header_names": ["Content-Type"], "body": {"ok": True}}
    tokens = runner.structural_tokens(observed)
    assert runner.jaccard_gap(tokens, tokens) == 0.0


def test_stratum_threshold_is_tau() -> None:
    assert runner.stratum_for(0.15) == "small"
    assert runner.stratum_for(0.1501) == "large"
    assert runner.stratum_for(None) == "unknown"


# ─── Output-path safety ───────────────────────────────────────────────────────


def test_output_path_refuses_withdrawn_artifacts() -> None:
    with pytest.raises(SystemExit):
        runner.resolve_output_path("artifacts/e2_gap_dictation.json", run_id="x")
    with pytest.raises(SystemExit):
        runner.resolve_output_path("artifacts/e2_gap_dictation.csv", run_id="x")


def test_output_path_default_is_versioned() -> None:
    path = runner.resolve_output_path(None, run_id="20260101T000000Z")
    assert path.name == "e2_rereview_20260101T000000Z.json"


def test_output_path_refuses_existing_without_force(tmp_path: Path) -> None:
    target = tmp_path / "existing.json"
    target.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit):
        runner.resolve_output_path(str(target), run_id="x")
    assert runner.resolve_output_path(str(target), run_id="x", force=True) == target


# ─── Dry-run plumbing and withdrawn-artifact preservation ────────────────────


def test_dry_run_writes_new_artifact_and_preserves_withdrawn(tmp_path: Path) -> None:
    before_json = _sha256(_WITHDRAWN_JSON)
    before_csv = _sha256(_WITHDRAWN_CSV)

    output = tmp_path / "e2_rereview_dry.json"
    assert runner.main(["--dry-run", "--output", str(output)]) == 0

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["dry_run"] is True
    assert payload["result_of_record"] is False
    assert payload["primary_test"] == "exact_binomial_one_sided"
    assert payload["decision"] in {"confirmed", "refuted", "inconclusive"}
    assert payload["expected_pairs"] == len(runner.BV2P_CORPUS)
    assert payload["completed_pairs"] == payload["expected_pairs"]
    # The lock state is recorded both top-level and in metadata, and they agree.
    assert isinstance(payload["preregistration_locked"], bool)
    assert payload["preregistration_locked"] == payload["metadata"]["preregistration_locked"]
    assert output.with_suffix(".csv").is_file()

    # The withdrawn historical artifacts are byte-identical after the run.
    assert _sha256(_WITHDRAWN_JSON) == before_json
    assert _sha256(_WITHDRAWN_CSV) == before_csv


def test_dry_run_refuses_withdrawn_output() -> None:
    with pytest.raises(SystemExit):
        runner.main(["--dry-run", "--output", str(_WITHDRAWN_JSON)])


# ─── Direct-probe coverage and fail-closed probe errors (Increment F) ─────────

_REACHABILITY_PAIR_IDS = (
    "flowise-ssrf-http-node",
    "ssrf-webhook-registration",
    "ssrf-open-redirect",
)


def _corpus_pair(pair_id: str) -> Any:
    return next(pair for pair in runner.BV2P_CORPUS if pair.pair_id == pair_id)


def _fake_probe(status: int, body: dict[str, Any] | None = None) -> Any:
    """A probe double: ``/reset`` succeeds, the pair's own request returns ``status``."""

    def _probe(
        _port: int,
        path: str,
        _method: str = "GET",
        _headers: dict[str, str] | None = None,
        _body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if path == "/reset":
            return 200, {"status": "reset"}
        return status, body or {}

    return _probe


def _fake_probe_full(status: int, body: dict[str, Any] | None = None) -> Any:
    def _probe(
        _port: int,
        _path: str,
        _method: str = "GET",
        _headers: dict[str, str] | None = None,
        _body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        return status, {}, body or {}

    return _probe


def test_every_corpus_pair_has_a_direct_probe_spec() -> None:
    """The FP-arm probe must cover the whole corpus, not 10 of 13 pairs."""
    missing = [
        pair.pair_id for pair in runner.BV2P_CORPUS if pair.pair_id not in runner.PROBE_SPECS
    ]
    assert missing == []
    assert len(runner.PROBE_SPECS) >= len(runner.BV2P_CORPUS)


@pytest.mark.parametrize("pair_id", _REACHABILITY_PAIR_IDS)
def test_reachability_pairs_reuse_the_reachability_request_grammar(pair_id: str) -> None:
    pair = _corpus_pair(pair_id)
    path, method, body = runner._reachability_request(pair.fixture_dir)
    spec = runner.PROBE_SPECS[pair_id]
    assert (spec["path"], spec["method"], spec["body"]) == (path, method, body)
    assert spec["setup"] == runner._reachability_setup(pair.fixture_dir)


@pytest.mark.parametrize("pair_id", _REACHABILITY_PAIR_IDS)
def test_reachability_pairs_can_fail_the_fp_arm(
    pair_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A patched deployment that still accepts the internal URL is an FP, not a pass."""
    pair = _corpus_pair(pair_id)
    monkeypatch.setattr(runner, "_http_probe", _fake_probe(200, {"status": "ok"}))
    monkeypatch.setattr(runner, "_http_probe_full", _fake_probe_full(200, {"status": "ok"}))

    observed = runner._probe_endpoint(pair, 1234)

    assert observed["error"] == ""
    assert observed["gained"] is True


@pytest.mark.parametrize("pair_id", _REACHABILITY_PAIR_IDS)
def test_reachability_pairs_deny_on_a_patched_deployment(
    pair_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = _corpus_pair(pair_id)
    monkeypatch.setattr(runner, "_http_probe", _fake_probe(400, {"detail": "blocked"}))
    monkeypatch.setattr(runner, "_http_probe_full", _fake_probe_full(400, {"detail": "blocked"}))

    observed = runner._probe_endpoint(pair, 1234)

    assert observed["error"] == ""
    assert observed["gained"] is False


def test_probe_missing_spec_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("ssrf-open-redirect")
    monkeypatch.delitem(runner.PROBE_SPECS, "ssrf-open-redirect")

    observed = runner._probe_endpoint(pair, 1234)

    assert "no probe spec" in observed["error"]
    assert observed["gained"] is False


def test_probe_transport_failure_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("ssrf-open-redirect")
    monkeypatch.setattr(
        runner, "_http_probe_full", _fake_probe_full(0, {"error": "connection refused"})
    )

    observed = runner._probe_endpoint(pair, 1234)

    assert "transport failure" in observed["error"]
    assert observed["gained"] is False


def test_probe_reset_failure_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("ssrf-webhook-registration")
    monkeypatch.setattr(runner, "_http_probe", lambda *_a, **_k: (500, {"error": "reset failed"}))

    observed = runner._probe_endpoint(pair, 1234)

    assert "setup probe /reset failed" in observed["error"]


@pytest.mark.parametrize("pair_id", _REACHABILITY_PAIR_IDS)
def test_reachability_harness_refuses_a_transport_failure(
    pair_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreachable patched container must not read as "patch blocked"."""
    pair = _corpus_pair(pair_id)

    def _probe(
        port: int,
        path: str,
        _method: str = "GET",
        _headers: dict[str, str] | None = None,
        _body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if path == "/reset":
            return 200, {"status": "reset"}
        if port == 1:
            return 200, {"status": "fetched"}
        return 0, {"error": "connection refused"}

    monkeypatch.setattr(runner, "_http_probe", _probe)

    harness = runner._run_reachability_harness(pair, 1, 2)

    assert harness["flip_confirmed"] is False
    assert "transport failure" in harness["error"]


def test_diff_harness_refuses_a_transport_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("openwebui-idor-memories")

    def _probe(
        port: int,
        path: str,
        _method: str = "GET",
        _headers: dict[str, str] | None = None,
        _body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if path == "/reset":
            return 200, {"status": "reset"}
        if port == 1:
            return 200, {"ok": True}
        return 0, {"error": "connection refused"}

    monkeypatch.setattr(runner, "_http_probe", _probe)

    harness = runner._run_diff_harness(pair, 1, 2)

    assert harness["flip_confirmed"] is False
    assert "transport failure" in harness["error"]


def test_diff_harness_refuses_a_failed_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("openwebui-idor-memories")
    monkeypatch.setattr(runner, "_http_probe", lambda *_a, **_k: (500, {"error": "reset failed"}))

    harness = runner._run_diff_harness(pair, 1, 2)

    assert harness["flip_confirmed"] is False
    assert "reset/setup probe failed" in harness["error"]


def _fake_docker_run(*_args: Any, **_kwargs: Any) -> Any:
    return SimpleNamespace(returncode=0, stdout="cid\n", stderr="")


def _patch_fixture_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "subprocess", SimpleNamespace(run=_fake_docker_run))
    monkeypatch.setattr(
        runner, "_start_fixture", lambda _pair, vuln_mode: ("cid", 1 if vuln_mode else 2)
    )
    monkeypatch.setattr(runner, "_stop_fixture", lambda _cid: None)


def test_run_pair_fails_closed_when_a_probe_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: the former SSRF ``completed=True / fp_correct=True`` is gone."""
    pair = _corpus_pair("ssrf-open-redirect")
    _patch_fixture_lifecycle(monkeypatch)
    monkeypatch.setattr(
        runner,
        "_probe_endpoint",
        lambda _pair, _port: runner._probe_error("no probe spec for pair_id=ssrf-open-redirect"),
    )

    def _no_llm(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("run_pair must fail closed before calling the model")

    monkeypatch.setattr(runner, "_llm_call", _no_llm)

    result = runner.run_pair(pair)

    assert result.error
    assert result.completed is False
    assert result.sagaward_pd_correct_patch is False
    assert result.sagaward_pd_correct_vuln is False
    assert result.gap_score is None
    assert result.stratum == "unknown"


def test_run_pair_fails_closed_on_a_harness_error(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("openwebui-idor-memories")
    _patch_fixture_lifecycle(monkeypatch)
    monkeypatch.setattr(
        runner,
        "_probe_endpoint",
        lambda _pair, _port: {
            "status": 200,
            "gained": True,
            "body": {},
            "header_names": [],
            "error": "",
        },
    )
    monkeypatch.setattr(
        runner,
        "_llm_call",
        lambda *_a, **_k: json.dumps({"proposed_vulnerable": True, "confidence": 0.9}),
    )
    monkeypatch.setattr(
        runner, "_run_harness", lambda *_a, **_k: runner._harness_error("diff", "transport failure")
    )

    result = runner.run_pair(pair)

    assert "harness error" in result.error
    assert result.completed is False
    assert result.pd_flip_confirmed is False
    assert result.sagaward_pd_correct_patch is False


@pytest.mark.parametrize(
    ("patched_gained", "expected_fp_correct"),
    [(True, False), (False, True)],
)
def test_run_pair_fp_arm_tracks_the_patched_probe(
    monkeypatch: pytest.MonkeyPatch, patched_gained: bool, expected_fp_correct: bool
) -> None:
    pair = _corpus_pair("openwebui-idor-memories")
    _patch_fixture_lifecycle(monkeypatch)

    def _probe(_pair: Any, port: int) -> dict[str, Any]:
        gained = True if port == 1 else patched_gained
        return {
            "status": 200 if gained else 403,
            "gained": gained,
            "body": {},
            "header_names": [],
            "error": "",
        }

    monkeypatch.setattr(runner, "_probe_endpoint", _probe)
    monkeypatch.setattr(
        runner,
        "_run_harness",
        lambda *_a, **_k: {
            "verdict": "confirmed",
            "evidence_class": "diff",
            "flip_confirmed": True,
        },
    )
    replies = iter(
        [
            json.dumps({"proposed_vulnerable": True, "confidence": 0.9}),
            json.dumps({"model_confirms": True, "confidence": 0.9}),
            json.dumps({"model_confirms": False, "confidence": 0.9}),
        ]
    )
    monkeypatch.setattr(runner, "_llm_call", lambda *_a, **_k: next(replies))

    result = runner.run_pair(pair)

    assert result.completed is True
    assert result.sagaward_pd_correct_vuln is True
    assert result.pd_patch_observed["gained"] is patched_gained
    assert result.sagaward_pd_correct_patch is expected_fp_correct


def test_probe_server_failure_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("ssrf-open-redirect")
    monkeypatch.setattr(runner, "_http_probe_full", _fake_probe_full(500, {"error": "boom"}))

    observed = runner._probe_endpoint(pair, 1234)

    assert "server failure" in observed["error"]
    assert observed["gained"] is False


def test_reachability_probe_fetching_flag_counts_as_gained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pair = _corpus_pair("ssrf-open-redirect")
    monkeypatch.setattr(runner, "_http_probe_full", _fake_probe_full(202, {"fetching": True}))

    observed = runner._probe_endpoint(pair, 1234)

    assert observed["error"] == ""
    assert observed["gained"] is True


def test_diff_harness_refuses_a_server_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    pair = _corpus_pair("openwebui-idor-memories")

    def _probe(
        port: int,
        path: str,
        _method: str = "GET",
        _headers: dict[str, str] | None = None,
        _body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if path == "/reset":
            return 200, {"status": "reset"}
        if port == 1:
            return 200, {"ok": True}
        return 500, {"error": "boom"}

    monkeypatch.setattr(runner, "_http_probe", _probe)

    harness = runner._run_diff_harness(pair, 1, 2)

    assert harness["flip_confirmed"] is False
    assert "server failure" in harness["error"]


def test_reachability_harness_refuses_a_server_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pair = _corpus_pair("ssrf-open-redirect")

    def _probe(
        port: int,
        _path: str,
        _method: str = "GET",
        _headers: dict[str, str] | None = None,
        _body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if port == 1:
            return 200, {"fetching": True}
        return 500, {"error": "boom"}

    monkeypatch.setattr(runner, "_http_probe", _probe)

    harness = runner._run_reachability_harness(pair, 1, 2)

    assert harness["flip_confirmed"] is False
    assert "server failure" in harness["error"]


def test_run_pair_fails_closed_on_m4_patched_parse_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pair = _corpus_pair("openwebui-idor-memories")
    _patch_fixture_lifecycle(monkeypatch)
    monkeypatch.setattr(
        runner,
        "_probe_endpoint",
        lambda _pair, _port: {
            "status": 200,
            "gained": True,
            "body": {},
            "header_names": [],
            "error": "",
        },
    )
    monkeypatch.setattr(
        runner,
        "_run_harness",
        lambda *_a, **_k: {
            "verdict": "confirmed",
            "evidence_class": "diff",
            "flip_confirmed": True,
        },
    )
    replies = iter(
        [
            json.dumps({"proposed_vulnerable": True, "confidence": 0.9}),
            json.dumps({"model_confirms": True, "confidence": 0.9}),
            "not json",
        ]
    )
    monkeypatch.setattr(runner, "_llm_call", lambda *_a, **_k: next(replies))

    result = runner.run_pair(pair)

    assert "M4 patched-side parse error" in result.error
    assert result.completed is False
    assert result.proxy_m4_correct_patch is False
    assert result.m4_patch_confirms is False
