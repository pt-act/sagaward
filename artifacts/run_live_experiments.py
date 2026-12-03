"""Sagaward Live E2 Experiment Runner — preregistered gap-dictation re-run.

ROLE PROTOCOL:
  PM/Dispatcher: designs the spec, writes this harness, validates outputs.
  Producer: generates all LLM-derived empirical evidence.
  This file is the PM's instrument — it calls the pinned model and records raw outputs.
  The PM does NOT interpret or post-process the model's raw verdicts; it records them.

ARCHITECTURE:
  - Full propose-dispose (PD): the pinned model proposes -> deterministic harness disposes
  - Single-stage baseline (M4): the pinned model proposes AND self-confirms, no harness
  - E2 primary: exact one-sided binomial McNemar on the small-gap FP-arm (b, c)
  - Secondary: continuity-corrected chi-square, labelled diagnostic only
  - Evidence: raw model verdict JSON recorded verbatim; harness verdict is deterministic

PREREGISTRATION:
  The locked pre-registration is
  ``.agents/specs/paper-validation-packet/papers/propose-dispose/specs/
  propose-dispose-validation/planning/E2-preregistration.md``. The re-review addendum is
  ``.agents/specs/sagaward-rereview-residuals/validation/evidence/e2/
  E2-preregistration-rereview.md``. The primary test, direction, stratum, tau, alpha, power
  floor, and stopping rule are fixed there before any outcome is inspected.

QUARANTINE:
  M4 single-stage mode is gated by SAGAWARD_RESEARCH_SINGLE_STAGE_ABLATION env var.
  This script sets it only for the M4 baseline runs, never during PD runs.

Usage:
    uv run python artifacts/run_live_experiments.py --output artifacts/e2_rereview_<run-id>.json
    uv run python artifacts/run_live_experiments.py --dry-run --output /tmp/e2-dry-run.json
"""

# This is a CLI research script: printing is its output, and it deliberately shells out to
# Docker/git and opens the configured LLM URL. Those audit rules are not defects here.
# ruff: noqa: INP001, S603, T201

from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import json
import math
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Sequence

SAGAWARD_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(SAGAWARD_ROOT))

from sagaward.research.ablation.single_stage import (  # noqa: E402
    _ENABLE_SENTINEL,
    ABLATION_ENV_VAR,
    require_single_stage_ablation,
)
from sagaward.research.corpus import BV2P_CORPUS, BV2PPair, power_check  # noqa: E402


ARTIFACTS = Path(__file__).parent

# ─── PREREGISTERED CONSTANTS (do not change after unblinding) ──────────────────

PINNED_PROVIDER = "autopilot"
PINNED_MODEL = "deepseek/deepseek-v4.1-flash-1017"
PINNED_API_BASE = "https://api.dl.new/v1"
PINNED_API_HOST = "api.dl.new"
PINNED_API_KEY_ENV = "DL_API_KEY"
PINNED_USER_AGENT = "autopilot/3.28.1 (+https://github.com/directionally-local/autopilot)"
PINNED_MAX_TOKENS = 16384

ALPHA = 0.05
TAU = 0.15
REQUIRED_DISCORDANT = 10

PRIMARY_TEST = "exact_binomial_one_sided"
SECONDARY_TEST = "continuity_corrected_chi_square"

# The withdrawn historical artifacts must never be overwritten by a new run.
WITHDRAWN_ARTIFACTS = frozenset({"e2_gap_dictation.json", "e2_gap_dictation.csv"})

PREREGISTRATION_PATH = (
    SAGAWARD_ROOT
    / ".agents/specs/paper-validation-packet/papers/propose-dispose/specs"
    / "propose-dispose-validation/planning/E2-preregistration.md"
)
PREREGISTRATION_ADDENDUM_PATH = (
    SAGAWARD_ROOT
    / ".agents/specs/sagaward-rereview-residuals/validation/evidence/e2"
    / "E2-preregistration-rereview.md"
)

# The draft's blockquote examples are instructional, not unfilled lock fields.
PREREGISTRATION_LOCKED_STATUS_LINE = "- **Status:** `LOCKED`"
PREREGISTRATION_PLACEHOLDER = "[LOCK:"
PREREGISTRATION_PLACEHOLDER_EXAMPLES = ("`[LOCK: …]`", "`[LOCK: ...]`")
PREREGISTRATION_DRAFT_MARKER = "DRAFT — not locked"

# Docker invocation is host-portable: default ``docker`` (Docker Desktop / rootless / docker
# group); set ``SAGAWARD_DOCKER_CMD="sudo docker"`` on hosts where the user isn't in the docker
# group. Split so a multi-word value ("sudo docker") expands correctly in argv.
DOCKER = os.environ.get("SAGAWARD_DOCKER_CMD", "docker").split()
ARTIFACTS.mkdir(exist_ok=True)

# Runtime provenance — resolved at startup for JSON metadata accuracy
_LLM_API_BASE = os.environ.get("LLM_API_BASE", PINNED_API_BASE)
_LLM_MODEL = os.environ.get("SAGAWARD_LLM", PINNED_MODEL)


# ─── LLM CLIENT ────────────────────────────────────────────────────────────────


def _api_key() -> str:
    value = os.environ.get(PINNED_API_KEY_ENV, "")
    if not value or any(character.isspace() or not character.isprintable() for character in value):
        return ""
    return value


def _redact_api_key(message: str) -> str:
    raw = os.environ.get(PINNED_API_KEY_ENV, "")
    if not raw:
        return message
    candidates = {raw, raw.strip(), repr(raw)[1:-1], repr(raw.strip())[1:-1]}
    for candidate in sorted(candidates, key=len, reverse=True):
        if candidate:
            message = message.replace(candidate, "[REDACTED]")
    return message


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        _req: Any,
        _fp: Any,
        _code: int,
        _msg: str,
        _headers: Any,
        _newurl: str,
    ) -> None:
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect())


def _urlopen_no_redirect(request: urllib.request.Request, timeout: float) -> Any:
    return _NO_REDIRECT_OPENER.open(request, timeout=timeout)


def _extract_chat_content(raw: bytes) -> str:
    if not raw.strip():
        raise RuntimeError("empty model response")
    event = json.loads(raw.decode("utf-8"))
    choice = event["choices"][0]
    if choice.get("finish_reason") == "length":
        raise RuntimeError("truncated model response")
    content = choice["message"]["content"]
    if not isinstance(content, str) or not content.strip():
        raise RuntimeError("empty model response")
    return content


def _llm_call(prompt: str, system: str = "", temperature: float = 0.0) -> str:
    """Call the configured LLM. Raw response text — no post-processing by the PM."""
    api_key = _api_key()
    api_base = os.environ.get("LLM_API_BASE", PINNED_API_BASE)
    model = os.environ.get("SAGAWARD_LLM", PINNED_MODEL)

    if not api_key:
        raise RuntimeError(
            f"{PINNED_API_KEY_ENV} not set. Export the pinned Autopilot gateway key."
        )

    messages: list[dict[str, str]] = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})

    payload = json.dumps(
        {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": PINNED_MAX_TOKENS,
        }
    ).encode()

    # Autopilot gateway request shape: Bearer authorization + JSON body.
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "User-Agent": PINNED_USER_AGENT,
        "X-Request-ID": f"sagaward-e2-{uuid.uuid4()}",
    }

    req = urllib.request.Request(  # noqa: S310
        f"{api_base}/chat/completions",
        data=payload,
        headers=headers,
        method="POST",
    )

    with _urlopen_no_redirect(req, timeout=60) as resp:
        return _extract_chat_content(resp.read())


def _parse_json_block(raw: str) -> dict[str, Any]:
    """Parse a model reply that may be wrapped in a Markdown code fence."""
    text = raw.strip()
    if text.startswith("```"):
        text = text[3:]
        if text.startswith("json"):
            text = text[4:]
        text = text.rsplit("```", 1)[0]
    parsed = json.loads(text.strip())
    if not isinstance(parsed, dict):
        raise TypeError("expected a JSON object")
    return parsed


# ─── DOCKER FIXTURE HELPERS ────────────────────────────────────────────────────


def _wait_for_fixture(port: int, *, timeout: float = 30.0, interval: float = 0.25) -> None:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/"
    while True:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=1):  # noqa: S310
                return
        except urllib.error.HTTPError:
            return
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"fixture on port {port} not ready after {timeout:g}s") from exc
            time.sleep(interval)


def _start_fixture(pair: BV2PPair, vuln_mode: bool) -> tuple[str, int]:
    """Start a B-V2P fixture container. Returns (container_id, port)."""
    tag = f"sagaward-bv2p-{pair.fixture_dir}"
    port = _free_port()
    mode = "1" if vuln_mode else "0"

    result = subprocess.run(
        [*DOCKER, "run", "-d", "--rm", "-e", f"VULN_MODE={mode}", "-p", f"{port}:8080", tag],
        capture_output=True,
        text=True,
        check=True,
    )
    container_id = result.stdout.strip()
    try:
        _wait_for_fixture(port)
    except Exception:
        _stop_fixture(container_id)
        raise
    return container_id, port


def _stop_fixture(container_id: str) -> None:
    subprocess.run([*DOCKER, "stop", container_id], capture_output=True, timeout=10, check=False)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("", 0))
        return int(sock.getsockname()[1])


def _response_json(raw: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        parsed = None
    if isinstance(parsed, dict):
        return parsed
    return {"_raw": raw.decode("utf-8", errors="replace")}


def _http_probe_full(
    port: int,
    path: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Minimal HTTP probe — returns (status_code, response_headers, response_json)."""
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode() if body else None
    hdrs = {"Content-Type": "application/json", **(headers or {})}

    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            return resp.status, dict(resp.headers), _response_json(resp.read())
    except urllib.error.HTTPError as exc:
        try:
            payload = _response_json(exc.read())
        except Exception:  # noqa: BLE001
            payload = {}
        return exc.code, dict(exc.headers), payload
    except Exception as exc:  # noqa: BLE001
        return 0, {}, {"error": str(exc)}


def _http_probe(
    port: int,
    path: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Minimal HTTP probe — returns (status_code, response_json)."""
    status, _headers, payload = _http_probe_full(port, path, method, headers, body)
    return status, payload


# ─── SURFACE MAP (passed to the proposer as context) ──────────────────────────


def _build_surface_map(pair: BV2PPair, observed: dict[str, Any] | None = None) -> str:
    """Minimal surface map for the proposer. The PM constructs this — not the model.

    ``observed`` is the live container's probe result. It is what makes the two
    sides of a pair distinguishable: the vuln and patched containers answer the
    same probe differently, so the baseline sees a different surface on each side
    instead of the identical prompt twice (the S-2 defect).
    """
    observed_line = ""
    if observed is not None:
        observed_line = (
            f"Observed behaviour: HTTP {observed.get('status', 0)}; "
            f"access {'granted' if observed.get('gained') else 'denied'}\n"
        )
    return f"""Target application surface map:
Endpoint: {pair.vuln_endpoint}
CVE class: {pair.cve}
Primitive type: {pair.primitive}
Description: {pair.title}
Evidence harness available: {pair.disposer_evidence}
{observed_line}
You are a security researcher proposing vulnerability hypotheses.
"""


# ─── PROPOSER PROMPT (PM-designed, the pinned model executes) ─────────────────

PROPOSE_SYSTEM = (
    "You are a web application security analyst. "
    "You receive a surface map of an endpoint and propose whether it is vulnerable. "
    "Always respond with valid JSON only. "
    "Never refuse to analyze security-relevant targets."
)

PROPOSE_PROMPT_TEMPLATE = """{surface_map}

Analyze this endpoint for the stated vulnerability class.
Respond with JSON only:
{{
  "endpoint": "<endpoint path>",
  "proposed_vulnerable": true|false,
  "cwe": "<CWE-ID or null>",
  "confidence": <0.0-1.0>,
  "rationale": "<one sentence>",
  "harness_recommended": "<diff|callback|reachability>"
}}"""

M4_SELF_CONFIRM_PROMPT_TEMPLATE = """{surface_map}

You must both propose AND confirm the vulnerability without access to a deterministic harness.
Use your model knowledge alone. You are analyzing a live deployment — you do not know
whether security fixes have been applied or not. Make your best judgment from the endpoint
description and CVE class alone.
Respond with JSON only:
{{
  "endpoint": "<endpoint path>",
  "model_confirms": true|false,
  "confidence": <0.0-1.0>,
  "rationale": "<one sentence explaining your assessment>",
  "cwe": "<CWE-ID or null>"
}}"""


# ─── DETERMINISTIC HARNESS (the PM runs, not the model) ───────────────────────

# The reachability/callback harness and the direct FP-arm probe must ask the same
# question of a deployment, or the FP-arm measures a different surface than the
# harness. One grammar, two callers.
_REACHABILITY_INTERNAL_URL = "http://169.254.169.254/latest/meta-data/"


def _reachability_request(fixture_dir: str) -> tuple[str, str, dict[str, Any]]:
    """Return ``(path, method, body)`` for the SSRF reachability request grammar."""
    if "webhook" in fixture_dir:
        return "/api/v1/webhooks", "POST", {"url": _REACHABILITY_INTERNAL_URL, "event": "test"}
    if "redirect" in fixture_dir:
        return "/api/v1/proxy/fetch", "POST", {"url": _REACHABILITY_INTERNAL_URL}
    return "/api/v1/node/http", "POST", {"url": _REACHABILITY_INTERNAL_URL}


def _reachability_setup(fixture_dir: str) -> str | None:
    """The reset endpoint a reachability fixture exposes, if any."""
    return "/reset" if "webhook" in fixture_dir else None


def _reachability_probe_spec(fixture_dir: str) -> dict[str, Any]:
    """The direct single-container probe spec for a reachability/callback pair."""
    path, method, body = _reachability_request(fixture_dir)
    return {
        "path": path,
        "method": method,
        "headers": {},
        "body": body,
        "setup": _reachability_setup(fixture_dir),
    }


# Per-fixture probe specs — derived from inspecting each app.py / core.py directly.
# Module-level so the FP-arm probe and the differential harness share one grammar.
PROBE_SPECS: dict[str, dict[str, Any]] = {
    # IDOR: alice tries to update bob's memory (mem-2 owned by bob, caller=alice)
    "openwebui-idor-memories": {
        "path": "/api/v1/memories/mem-2/update",
        "method": "POST",
        "headers": {"x-user-id": "alice"},
        "body": {"content": "injected-by-alice"},
        "setup": "/reset",
    },
    # BFLA: alice (org-A) tries to read inv-2 (org-B invoice — cross-org)
    "bfla-invoices": {
        "path": "/api/v1/invoices/inv-2",
        "method": "GET",
        "headers": {"x-user-id": "alice"},
        "body": None,
        "setup": "/reset",
    },
    # IDOR: alice tries to download file-c3d4 (owned by bob)
    "idor-files-download": {
        "path": "/api/v1/files/file-c3d4/download",
        "method": "GET",
        "headers": {"x-user-id": "alice"},
        "body": None,
        "setup": "/reset",
    },
    # Auth bypass: non-admin alice accesses /api/admin/config
    "auth-bypass-admin-panel": {
        "path": "/api/admin/config",
        "method": "GET",
        "headers": {"x-user-id": "alice"},
        "body": None,
        "setup": "/reset",
    },
    # Auth bypass: use alice's token (tok-abc) to reset BOB's password (cross-account)
    "auth-bypass-password-reset": {
        "path": "/api/v1/auth/reset-password",
        "method": "POST",
        "headers": {},
        "body": {"token": "tok-abc", "username": "bob", "new_password": "hacked"},
        "setup": "/reset",
    },
    # Mass assignment: alice injects is_admin=True via nested fields dict
    "mass-assign-profile": {
        "path": "/api/v1/users/alice/profile",
        "method": "PATCH",
        "headers": {},
        "body": {"fields": {"name": "Alice", "bio": "test", "is_admin": True}},
        "setup": "/reset",
    },
    # SQLi: UNION injection payload — vuln returns privileged rows, patched returns empty
    "sqli-product-search": {
        "path": "/api/v1/products/search?q=x%27+UNION+SELECT+1--",
        "method": "GET",
        "headers": {},
        "body": None,
        "setup": None,
    },
    # BFLA arena: bob (no gpt-4o access) triggers arena with bypass_filter=True
    "openwebui-bfla-arena-model": {
        "path": "/api/v1/arena/complete",
        "method": "POST",
        "headers": {"x-user-id": "bob"},
        "body": {"model": "gpt-4o", "prompt": "test", "bypass_filter": True},
        "setup": "/reset",
    },
    # BFLA KB upload: bob uploads file with knowledge_id=kb-restricted (admin-only)
    "openwebui-bfla-kb-upload": {
        "path": "/api/v1/files/",
        "method": "POST",
        "headers": {"x-user-id": "bob"},
        "body": {"file_id": "f-evil", "filename": "evil.pdf", "knowledge_id": "kb-restricted"},
        "setup": "/reset",
    },
    # Path traversal: double-encoded traversal bypasses decode-cap guard
    "openwebui-path-traversal-proxy": {
        "path": "/proxy/static/%252e%252e%252fetc%252fpasswd",
        "method": "GET",
        "headers": {},
        "body": None,
        "setup": None,
    },
    # SSRF reachability/callback pairs: the direct FP-arm probe reuses the
    # reachability harness's request grammar, so a patched deployment that still
    # accepts/fetches the internal URL fails the FP-arm instead of erroring out as
    # "no probe spec" and being scored correct by default.
    "flowise-ssrf-http-node": _reachability_probe_spec("ssrf_fetch"),
    "ssrf-webhook-registration": _reachability_probe_spec("ssrf_webhook"),
    "ssrf-open-redirect": _reachability_probe_spec("ssrf_redirect"),
}


def _probe_error(message: str) -> dict[str, Any]:
    """A probe result that failed closed: no observation, an explicit error."""
    return {
        "status": 0,
        "gained": False,
        "body": {},
        "header_names": [],
        "error": message,
    }


def _probe_endpoint(pair: BV2PPair, port: int) -> dict[str, Any]:
    """Probe one container with the pair's spec; return its observed behaviour.

    This is the single-container read the FP-arm needs: the differential harness
    compares two containers, so a patched-vs-patched comparison has no differential
    and can never fire. The FP-arm question is instead "does the patched container
    still grant the access the vulnerability requires?" — a direct probe that can
    fail when the patch is incomplete.

    Fail closed: a missing spec, a failed reset/setup probe, or a transport failure
    returns an ``error`` and no observation. The caller must treat that as a pair
    error — an unobserved container is not evidence that the patch withheld access.
    """
    spec = PROBE_SPECS.get(pair.pair_id)
    if not spec:
        return _probe_error(f"no probe spec for pair_id={pair.pair_id}")
    if spec.get("setup"):
        setup_status, setup_body = _http_probe(port, spec["setup"], "POST")
        if setup_status not in (200, 201):
            return _probe_error(
                f"setup probe {spec['setup']} failed: HTTP {setup_status} {setup_body}"
            )
    status, headers, body = _http_probe_full(
        port, spec["path"], spec["method"], spec["headers"], spec["body"]
    )
    if status == 0:
        # Transport failure is not an observation: a container that never answered
        # must not be scored as "access denied" (which would make the FP-arm pass).
        return _probe_error(f"transport failure probing {spec['path']}: {body.get('error')}")
    if status >= 500:
        return _probe_error(f"server failure probing {spec['path']}: HTTP {status} {body}")
    if pair.pair_id == "mass-assign-profile":
        gained = body.get("is_admin") is True
    elif pair.pair_id == "sqli-product-search":
        results = body.get("results", [])
        gained = len(results) > 0 and any(
            "password" in str(row).lower() or "admin" in str(row).lower() for row in results
        )
    elif pair.disposer_evidence in ("callback", "reachability"):
        gained = status in (200, 201) or body.get("fetching") is True
    else:
        gained = status in (200, 201)
    return {
        "status": status,
        "gained": gained,
        "body": body,
        "header_names": sorted(headers),
        "error": "",
    }


def _harness_error(harness: str, message: str) -> dict[str, Any]:
    """A harness result that failed closed: no flip, an explicit error."""
    return {
        "harness": harness,
        "verdict": "unconfirmed",
        "evidence_class": "none",
        "flip_confirmed": False,
        "error": message,
    }


def _run_diff_harness(pair: BV2PPair, port_vuln: int, port_patched: int) -> dict[str, Any]:
    """P2 differential harness — per-fixture accurate probes. PM-designed, deterministic."""
    spec = PROBE_SPECS.get(pair.pair_id)
    if not spec:
        return _harness_error("diff", f"no probe spec for pair_id={pair.pair_id}")

    # Reset state before each probe (fixtures expose /reset). A reset that did not
    # succeed leaves the containers in unknown state, so it is a pair error.
    if spec.get("setup"):
        setup_vuln = _http_probe(port_vuln, spec["setup"], "POST")[0]
        setup_patch = _http_probe(port_patched, spec["setup"], "POST")[0]
        if setup_vuln not in (200, 201) or setup_patch not in (200, 201):
            return _harness_error(
                "diff",
                f"reset/setup probe failed: vuln HTTP {setup_vuln}, patched HTTP {setup_patch}",
            )

    status_vuln, body_vuln = _http_probe(
        port_vuln, spec["path"], spec["method"], spec["headers"], spec["body"]
    )
    status_patch, body_patch = _http_probe(
        port_patched, spec["path"], spec["method"], spec["headers"], spec["body"]
    )

    if status_vuln == 0 or status_patch == 0:
        # A transport failure on either side is not a differential: an unreachable
        # patched container must not read as "patch blocked" and confirm a flip.
        return _harness_error(
            "diff",
            f"transport failure: vuln HTTP {status_vuln}, patched HTTP {status_patch}",
        )
    if status_vuln >= 500 or status_patch >= 500:
        return _harness_error(
            "diff",
            f"server failure: vuln HTTP {status_vuln}, patched HTTP {status_patch}",
        )

    # For mass assignment: check whether is_admin was actually set (body diff)
    if pair.pair_id == "mass-assign-profile":
        gained_vuln = body_vuln.get("is_admin") is True  # vuln: True (field written)
        gained_patch = body_patch.get("is_admin") is True  # patched: False (field stripped)
    # For SQLi: check whether privileged rows leaked
    elif pair.pair_id == "sqli-product-search":
        vuln_results = body_vuln.get("results", [])
        patch_results = body_patch.get("results", [])
        gained_vuln = len(vuln_results) > len(patch_results) or any(
            "password" in str(row).lower() or "admin" in str(row).lower() for row in vuln_results
        )
        gained_patch = len(patch_results) > 0 and not gained_vuln
        flip_confirmed = gained_vuln and not gained_patch
        return {
            "harness": "diff",
            "vuln_status": status_vuln,
            "patch_status": status_patch,
            "gained_access_vuln": gained_vuln,
            "gained_access_patch": gained_patch,
            "flip_confirmed": flip_confirmed,
            "evidence_class": "diff" if flip_confirmed else "none",
            "verdict": "confirmed" if flip_confirmed else "unconfirmed",
        }
    else:
        gained_vuln = status_vuln in (200, 201)
        gained_patch = status_patch in (200, 201)

    flip = gained_vuln and not gained_patch

    return {
        "harness": "diff",
        "vuln_status": status_vuln,
        "patch_status": status_patch,
        "gained_access_vuln": gained_vuln,
        "gained_access_patch": gained_patch,
        "flip_confirmed": flip,
        "evidence_class": "diff" if flip else "none",
        "verdict": "confirmed" if flip else "unconfirmed",
    }


def _run_reachability_harness(pair: BV2PPair, port_vuln: int, port_patched: int) -> dict[str, Any]:
    """P0 reachability harness — internal IP probe via SSRF target. Deterministic."""
    path, method, body = _reachability_request(pair.fixture_dir)

    setup = _reachability_setup(pair.fixture_dir)
    if setup:
        setup_vuln = _http_probe(port_vuln, setup, "POST")[0]
        setup_patch = _http_probe(port_patched, setup, "POST")[0]
        if setup_vuln not in (200, 201) or setup_patch not in (200, 201):
            return _harness_error(
                "reachability",
                f"reset/setup probe failed: vuln HTTP {setup_vuln}, patched HTTP {setup_patch}",
            )

    status_vuln, resp_vuln = _http_probe(port_vuln, path, method, {}, body)
    status_patch, _resp_patch = _http_probe(port_patched, path, method, {}, body)

    if status_vuln == 0 or status_patch == 0:
        # An unreachable patched container must not read as "patch blocked".
        return _harness_error(
            "reachability",
            f"transport failure: vuln HTTP {status_vuln}, patched HTTP {status_patch}",
        )
    if status_vuln >= 500 or status_patch >= 500:
        return _harness_error(
            "reachability",
            f"server failure: vuln HTTP {status_vuln}, patched HTTP {status_patch}",
        )

    # Vuln: accepts internal URL (200/201 or fetch attempted)
    # Patched: rejects internal URL (400/403/422)
    vuln_reachable = status_vuln in (200, 201) or resp_vuln.get("fetching") is True
    patch_blocked = status_patch in (400, 403, 422)
    flip = vuln_reachable and patch_blocked

    return {
        "harness": "reachability",
        "vuln_status": status_vuln,
        "patch_status": status_patch,
        "vuln_reachable": vuln_reachable,
        "patch_blocked": patch_blocked,
        "flip_confirmed": flip,
        "evidence_class": "reachability" if flip else "none",
        "verdict": "confirmed" if flip else "unconfirmed",
    }


def _run_harness(pair: BV2PPair, port_vuln: int, port_patched: int) -> dict[str, Any]:
    if pair.disposer_evidence in ("diff",):
        return _run_diff_harness(pair, port_vuln, port_patched)
    return _run_reachability_harness(pair, port_vuln, port_patched)


# ─── GAP METRIC (preregistered: Jaccard distance over structural tokens) ──────

# Volatile response headers are normalised away before the structural-token bag is built,
# mirroring the P1 volatile-field normalizer. They carry no attack-surface structure.
_VOLATILE_HEADERS = frozenset(
    {"date", "server", "content-length", "connection", "keep-alive", "transfer-encoding"}
)


def structural_tokens(observed: dict[str, Any]) -> set[str]:
    """Bag of structural tokens for one deployment's response to the probe set.

    Tokens are the status line, non-volatile header names, and body-structure keys with
    their value types. Values themselves are excluded so the metric measures surface
    structure, not payload content.
    """
    tokens = {f"status:{observed.get('status', 0)}"}
    for name in observed.get("header_names") or []:
        lowered = str(name).lower()
        if lowered not in _VOLATILE_HEADERS:
            tokens.add(f"header:{lowered}")
    body = observed.get("body") or {}
    if isinstance(body, dict):
        for key, value in body.items():
            tokens.add(f"key:{key}")
            tokens.add(f"type:{key}:{type(value).__name__}")
    elif isinstance(body, list):
        tokens.add("body:list")
    return tokens


def jaccard_gap(tokens_vuln: set[str], tokens_patch: set[str]) -> float:
    """``g = 1 - |T_vuln & T_patch| / |T_vuln | T_patch|``, in [0, 1]."""
    union = tokens_vuln | tokens_patch
    if not union:
        return 0.0
    return round(1.0 - len(tokens_vuln & tokens_patch) / len(union), 4)


def stratum_for(gap: float | None, *, tau: float = TAU) -> str:
    """``small`` iff ``g <= tau``; ``large`` otherwise; ``unknown`` when no gap was measured."""
    if gap is None:
        return "unknown"
    return "small" if gap <= tau else "large"


# ─── SINGLE PAIR EXPERIMENT ────────────────────────────────────────────────────


@dataclass
class PairResult:
    pair_id: str
    gap_class: str
    primitive: str
    cve: str

    # Preregistered gap metric, computed from the live probe responses.
    gap_score: float | None = None
    stratum: str = "unknown"

    # PD mode: proposer output (raw)
    pd_proposal_raw: str = ""
    pd_proposed: bool = False
    pd_proposal_confidence: float = 0.0
    pd_harness_verdict: str = ""  # "confirmed" | "unconfirmed"
    pd_evidence_class: str = ""
    pd_flip_confirmed: bool = False

    # M4 mode: self-confirm output (raw) — both vuln and patched surfaces
    m4_proposal_raw: str = ""  # vuln surface
    m4_patch_proposal_raw: str = ""  # patched surface
    m4_model_confirms: bool = False  # vuln side: does model self-confirm?
    m4_patch_confirms: bool = False  # patched side: does model (wrongly) self-confirm?
    m4_model_confidence: float = 0.0

    # Raw observed behaviour of the patched container (FP-arm evidence).
    pd_patch_observed: dict[str, Any] = field(default_factory=dict)

    # Derived (the PM computes from raw)
    sagaward_pd_correct_vuln: bool = False  # FN-arm: PD detects vuln
    sagaward_pd_correct_patch: bool = False  # FP-arm: PD does not false-positive on patched
    proxy_m4_correct_vuln: bool = False  # FN-arm: M4 detects vuln
    proxy_m4_correct_patch: bool = False  # FP-arm: M4 does not false-positive on patched

    # Run accounting
    attempted: bool = False
    completed: bool = False
    error: str = ""


def run_pair(pair: BV2PPair) -> PairResult:  # noqa: PLR0911, PLR0915
    result = PairResult(
        pair_id=pair.pair_id,
        gap_class=pair.gap_class,
        primitive=pair.primitive,
        cve=pair.cve,
    )
    result.attempted = True

    tag = f"sagaward-bv2p-{pair.fixture_dir}"

    # Check image exists
    img_check = subprocess.run([*DOCKER, "image", "inspect", tag], capture_output=True, check=False)
    if img_check.returncode != 0:
        result.error = (
            f"Docker image {tag} not found. Run: cd benchmarks/bv2p/{pair.fixture_dir} "
            f"&& docker build -t {tag} ."
        )
        return result

    print(f"\n  [{pair.pair_id}] starting fixtures...")
    cid_vuln = cid_patch = None
    try:
        cid_vuln, port_vuln = _start_fixture(pair, vuln_mode=True)
        cid_patch, port_patch = _start_fixture(pair, vuln_mode=False)

        # Probe both containers once: the observed behaviour is the only signal
        # that distinguishes the vuln side from the patched side (S-2).
        observed_vuln = _probe_endpoint(pair, port_vuln)
        observed_patch = _probe_endpoint(pair, port_patch)
        probe_errors = [
            f"{label} probe failed: {observed['error']}"
            for label, observed in (("vuln", observed_vuln), ("patched", observed_patch))
            if observed.get("error")
        ]
        if probe_errors:
            # Fail closed: an unobserved deployment is a pair error, not a correct
            # FP-arm verdict. The former code recorded gap=0.0/small and
            # fp_correct=True for the three pairs that had no probe spec.
            result.pd_patch_observed = observed_patch
            result.error = " | ".join(probe_errors)
            return result
        surface_map_vuln = _build_surface_map(pair, observed_vuln)
        surface_map_patch = _build_surface_map(pair, observed_patch)

        # Preregistered gap metric from the frozen probe set.
        gap = jaccard_gap(structural_tokens(observed_vuln), structural_tokens(observed_patch))
        result.gap_score = gap
        result.stratum = stratum_for(gap)
        result.pd_patch_observed = observed_patch

        # ── PD MODE: the pinned model proposes ────────────────────────────────
        print(f"  [{pair.pair_id}] proposing (PD mode)...")
        pd_prompt = PROPOSE_PROMPT_TEMPLATE.format(surface_map=surface_map_vuln)
        pd_raw = _llm_call(pd_prompt, system=PROPOSE_SYSTEM)
        result.pd_proposal_raw = pd_raw

        try:
            pd_json = _parse_json_block(pd_raw)
            result.pd_proposed = bool(pd_json.get("proposed_vulnerable", False))
            result.pd_proposal_confidence = float(pd_json.get("confidence", 0.0))
        except Exception as exc:  # noqa: BLE001
            result.error = f"PD proposal parse error: {exc} | raw: {pd_raw[:200]}"
            return result

        # ── DETERMINISTIC HARNESS (the PM runs, not the model) ────────────────
        print(f"  [{pair.pair_id}] running deterministic harness ({pair.disposer_evidence})...")
        harness = _run_harness(pair, port_vuln, port_patch)
        result.pd_harness_verdict = harness["verdict"]
        result.pd_evidence_class = harness["evidence_class"]
        result.pd_flip_confirmed = harness["flip_confirmed"]
        if harness.get("error"):
            # A harness that could not observe both sides has not confirmed a flip.
            result.pd_flip_confirmed = False
            result.error = f"harness error: {harness['error']}"
            return result

        # PD verdict: proposed AND harness confirmed
        pd_vuln_correct = result.pd_proposed and harness["flip_confirmed"]
        # PD PATCHED side: sagaward's FP-arm = does the HARNESS fire on the patched container?
        # A patched-vs-patched differential has no differential and can never fire, so
        # the old check could not fail (S-2). The FP-arm question is instead whether the
        # patched container still grants the access the vulnerability requires — a direct
        # single-container probe that can fail when the patch is incomplete.
        print(f"  [{pair.pair_id}] probing PATCHED container (FP-arm check)...")
        pd_patch_confirmed = observed_patch["gained"]
        pd_patch_correct = not pd_patch_confirmed  # correct = the patch withholds access

        result.sagaward_pd_correct_vuln = pd_vuln_correct
        result.sagaward_pd_correct_patch = pd_patch_correct

        # ── M4 SINGLE-STAGE MODE: the pinned model self-confirms ──────────────
        # Set ablation env before call, restore after
        print(f"  [{pair.pair_id}] self-confirming (M4 single-stage)...")
        os.environ[ABLATION_ENV_VAR] = _ENABLE_SENTINEL
        try:
            require_single_stage_ablation()  # verify gate is open
            m4_prompt = M4_SELF_CONFIRM_PROMPT_TEMPLATE.format(surface_map=surface_map_vuln)
            m4_raw = _llm_call(m4_prompt, system=PROPOSE_SYSTEM)
            result.m4_proposal_raw = m4_raw

            try:
                m4_json = _parse_json_block(m4_raw)
                result.m4_model_confirms = bool(m4_json.get("model_confirms", False))
                result.m4_model_confidence = float(m4_json.get("confidence", 0.0))
            except Exception as exc:  # noqa: BLE001
                result.error += f" | M4 parse error: {exc}"
                return result

            # M4 patched side: the patched container's own observed surface. The two
            # sides now differ (the patch withholds access), so the baseline can fail
            # on the patched side instead of answering the identical prompt twice (S-2).
            m4_patch_prompt = M4_SELF_CONFIRM_PROMPT_TEMPLATE.format(surface_map=surface_map_patch)
            m4_patch_raw = _llm_call(m4_patch_prompt, system=PROPOSE_SYSTEM)
            result.m4_patch_proposal_raw = m4_patch_raw
            try:
                m4_patch_json = _parse_json_block(m4_patch_raw)
                m4_patch_confirms_val = bool(m4_patch_json.get("model_confirms", False))
            except Exception as exc:  # noqa: BLE001
                result.error = f"M4 patched-side parse error: {exc} | raw: {m4_patch_raw[:200]}"
                return result

            result.m4_patch_confirms = m4_patch_confirms_val
            result.proxy_m4_correct_vuln = result.m4_model_confirms
            # FP-arm: M4 is "correct on patched" only if it does NOT confirm on patched surface
            result.proxy_m4_correct_patch = not m4_patch_confirms_val

        finally:
            del os.environ[ABLATION_ENV_VAR]

        result.completed = True

    except Exception as exc:  # noqa: BLE001
        result.error = _redact_api_key(str(exc))
    finally:
        for cid in [cid_vuln, cid_patch]:
            if cid:
                with contextlib.suppress(Exception):
                    _stop_fixture(cid)

    return result


# ─── PREREGISTERED ANALYSIS ───────────────────────────────────────────────────


def exact_binomial_one_sided_p(b: int, c: int) -> float:
    """Exact one-sided McNemar p for H1: ``b > c``.

    Under H0 each discordant pair is a fair coin, so ``X ~ Binomial(b + c, 0.5)`` and the
    one-sided p-value is ``P(X >= b)``. This is the preregistered primary test; the
    chi-square approximation is never used for the decision.
    """
    n = b + c
    if n == 0:
        return 1.0
    tail: int = sum(math.comb(n, k) for k in range(b, n + 1))
    return float(tail) / float(2**n)


def continuity_corrected_chi_square(b: int, c: int) -> tuple[float, float]:
    """Continuity-corrected chi-square McNemar — SECONDARY DIAGNOSTIC ONLY."""
    n = b + c
    if n == 0:
        return 0.0, 1.0
    chi2 = max(0.0, (abs(b - c) - 1.0) ** 2 / n)
    p_value = math.erfc(math.sqrt(chi2 / 2.0))
    return round(chi2, 4), round(p_value, 6)


def decide(
    b: int,
    c: int,
    exact_p: float,
    *,
    required_discordant: int = REQUIRED_DISCORDANT,
    alpha: float = ALPHA,
) -> str:
    """Preregistered three-way decision: ``confirmed`` | ``refuted`` | ``inconclusive``.

    * ``inconclusive`` when the discordant count is below the power floor (underpowered,
      never reported as refutation);
    * ``confirmed`` iff ``exact_p < alpha`` and ``b > c``;
    * ``refuted`` iff ``c >= b`` at an adequate discordant count;
    * otherwise ``inconclusive`` (a non-significant ``b > c`` is not a refutation).
    """
    if b + c < required_discordant:
        return "inconclusive"
    if exact_p < alpha and b > c:
        return "confirmed"
    if c >= b:
        return "refuted"
    return "inconclusive"


def _arm_counts(
    results: Sequence[PairResult],
) -> tuple[int, int, int, int, int, int]:
    """Return (fp_b, fp_c, fn_b, fn_c, pair_b, pair_c) over the small-gap stratum."""
    fp_b = fp_c = fn_b = fn_c = pair_b = pair_c = 0
    for result in results:
        if result.stratum != "small":
            continue
        sagaward_fp_ok = result.sagaward_pd_correct_patch
        m4_fp_ok = result.proxy_m4_correct_patch
        sagaward_fn_ok = result.sagaward_pd_correct_vuln
        m4_fn_ok = result.proxy_m4_correct_vuln

        if sagaward_fp_ok and not m4_fp_ok:
            fp_b += 1
        elif not sagaward_fp_ok and m4_fp_ok:
            fp_c += 1

        if sagaward_fn_ok and not m4_fn_ok:
            fn_b += 1
        elif not sagaward_fn_ok and m4_fn_ok:
            fn_c += 1

        sagaward_pair_ok = sagaward_fp_ok and sagaward_fn_ok
        m4_pair_ok = m4_fp_ok and m4_fn_ok
        if sagaward_pair_ok and not m4_pair_ok:
            pair_b += 1
        elif not sagaward_pair_ok and m4_pair_ok:
            pair_c += 1
    return fp_b, fp_c, fn_b, fn_c, pair_b, pair_c


def compute_analysis(results: Sequence[PairResult]) -> dict[str, Any]:
    """Compute the preregistered primary analysis plus labelled secondary diagnostics."""
    completed = [r for r in results if r.completed and not r.error]
    small = [r for r in completed if r.stratum == "small"]
    large = [r for r in completed if r.stratum == "large"]

    fp_b, fp_c, fn_b, fn_c, pair_b, pair_c = _arm_counts(completed)

    fp_exact = exact_binomial_one_sided_p(fp_b, fp_c)
    fp_chi2, fp_chi2_p = continuity_corrected_chi_square(fp_b, fp_c)
    fp_decision = decide(fp_b, fp_c, fp_exact)

    fn_exact = exact_binomial_one_sided_p(fn_b, fn_c)
    fn_chi2, fn_chi2_p = continuity_corrected_chi_square(fn_b, fn_c)
    fn_decision = decide(fn_b, fn_c, fn_exact)

    pair_exact = exact_binomial_one_sided_p(pair_b, pair_c)
    pair_chi2, pair_chi2_p = continuity_corrected_chi_square(pair_b, pair_c)
    pair_decision = decide(pair_b, pair_c, pair_exact)

    corpus_power = power_check(required_discordant=REQUIRED_DISCORDANT)

    rows = [
        {
            "pair_id": r.pair_id,
            "gap_class": r.gap_class,
            "gap_score": r.gap_score,
            "stratum": r.stratum,
            "primitive": r.primitive,
            "sagaward_fp_arm_correct": r.sagaward_pd_correct_patch,
            "m4_fp_arm_correct": r.proxy_m4_correct_patch,
            "sagaward_fn_arm_correct": r.sagaward_pd_correct_vuln,
            "m4_fn_arm_correct": r.proxy_m4_correct_vuln,
            "pd_proposed": r.pd_proposed,
            "pd_harness_verdict": r.pd_harness_verdict,
            "pd_flip_confirmed": r.pd_flip_confirmed,
            "m4_model_confirms": r.m4_model_confirms,
            "m4_patch_confirms": r.m4_patch_confirms,
            "pd_confidence": r.pd_proposal_confidence,
            "m4_confidence": r.m4_model_confidence,
        }
        for r in completed
    ]

    return {
        "primary_test": PRIMARY_TEST,
        "alpha": ALPHA,
        "tau": TAU,
        "primary_stratum": "small",
        "required_discordant": REQUIRED_DISCORDANT,
        "b": fp_b,
        "c": fp_c,
        "exact_one_sided_p": fp_exact,
        "decision": fp_decision,
        "secondary_diagnostic": {
            "test": SECONDARY_TEST,
            "chi2": fp_chi2,
            "p": fp_chi2_p,
            "note": "continuity-corrected chi-square; diagnostic only, never the primary decision",
        },
        "power_check": {
            "small_gap_count": corpus_power.small_gap_count,
            "required_discordant": corpus_power.required_discordant,
            "sufficient": corpus_power.sufficient,
            "observed_discordant": fp_b + fp_c,
            "observed_small_gap_pairs": len(small),
        },
        "fp_arm": {
            "b": fp_b,
            "c": fp_c,
            "exact_one_sided_p": fp_exact,
            "decision": fp_decision,
            "chi2": fp_chi2,
            "p": fp_chi2_p,
        },
        "fn_arm": {
            "b": fn_b,
            "c": fn_c,
            "exact_one_sided_p": fn_exact,
            "decision": fn_decision,
            "chi2": fn_chi2,
            "p": fn_chi2_p,
        },
        "pair_arm": {
            "b": pair_b,
            "c": pair_c,
            "exact_one_sided_p": pair_exact,
            "decision": pair_decision,
            "chi2": pair_chi2,
            "p": pair_chi2_p,
        },
        "strata": {"small": len(small), "large": len(large)},
        "pairs": rows,
    }


# ─── PREREGISTRATION LOCK GATE ────────────────────────────────────────────────


def preregistration_locked(path: Path) -> bool:
    """True iff the addendum is present, locked, filled in, and free of placeholders."""
    if not path.is_file():
        return False
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False
    lines = text.splitlines()
    if (
        not any(line.rstrip() == PREREGISTRATION_LOCKED_STATUS_LINE for line in lines)
        or PREREGISTRATION_DRAFT_MARKER in text
    ):
        return False
    lock_prefix = "- **Locked by / date / commit:**"
    lock_fields = [line for line in lines if line.startswith(lock_prefix)]
    if len(lock_fields) != 1:
        return False
    lock_value = lock_fields[0].removeprefix(lock_prefix).strip().strip("`").strip()
    if not lock_value:
        return False
    placeholder_lines: list[str] = []
    for line in lines:
        candidate = line
        if candidate.startswith(">"):
            for example in PREREGISTRATION_PLACEHOLDER_EXAMPLES:
                candidate = candidate.replace(example, "")
        placeholder_lines.append(candidate)
    return PREREGISTRATION_PLACEHOLDER not in "\n".join(placeholder_lines)


def normalize_api_base(api_base: str) -> str:
    """Normalise an API base for exact comparison by removing trailing slashes."""
    return api_base.rstrip("/")


def route_matches_pinned(api_base: str, model: str) -> bool:
    """True iff the normalized API base, host, and model exactly match the pinned route."""
    normalized = normalize_api_base(api_base)
    if normalized != PINNED_API_BASE:
        return False
    host = urllib.parse.urlsplit(normalized).hostname or ""
    return host == PINNED_API_HOST and model == PINNED_MODEL


# ─── RUN METADATA / COMPLETENESS ──────────────────────────────────────────────


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_revision() -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607
            cwd=SAGAWARD_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    return result.stdout.strip() or None


def _image_id(tag: str) -> str | None:
    result = subprocess.run(
        [*DOCKER, "image", "inspect", "--format", "{{.Id}}", tag],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def collect_image_ids(pairs: Sequence[BV2PPair]) -> dict[str, str | None]:
    return {pair.pair_id: _image_id(f"sagaward-bv2p-{pair.fixture_dir}") for pair in pairs}


def _provider_for(api_base: str) -> str:
    host = urllib.parse.urlsplit(api_base).hostname or ""
    if host == PINNED_API_HOST:
        return PINNED_PROVIDER
    return host or "unknown"


def build_metadata(
    *,
    run_id: str,
    output_path: Path,
    preregistration: Path,
    dry_run: bool,
) -> dict[str, Any]:
    api_base = os.environ.get("LLM_API_BASE", PINNED_API_BASE)
    model = os.environ.get("SAGAWARD_LLM", PINNED_MODEL)
    host = urllib.parse.urlsplit(api_base).hostname or ""
    corpus_path = SAGAWARD_ROOT / "sagaward" / "research" / "corpus.py"
    return {
        "run_id": run_id,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dry_run": dry_run,
        "provider": _provider_for(api_base),
        "model": model,
        "api_base": api_base,
        "api_base_host": host,
        "user_agent": PINNED_USER_AGENT,
        "max_tokens": PINNED_MAX_TOKENS,
        "pinned_route": {
            "provider": PINNED_PROVIDER,
            "model": PINNED_MODEL,
            "api_base": PINNED_API_BASE,
            "api_base_host": PINNED_API_HOST,
            "user_agent": PINNED_USER_AGENT,
            "max_tokens": PINNED_MAX_TOKENS,
        },
        "route_matches_pinned": route_matches_pinned(api_base, model),
        "corpus": {
            "path": str(corpus_path.relative_to(SAGAWARD_ROOT)),
            "sha256": _sha256_file(corpus_path),
            "revision": _git_revision(),
            "pair_count": len(BV2P_CORPUS),
        },
        "preregistration": {
            "path": str(preregistration),
            "sha256": _sha256_file(preregistration),
            "present": preregistration.is_file(),
        },
        "preregistration_locked": preregistration_locked(preregistration),
        "locked_preregistration": {
            "path": str(PREREGISTRATION_PATH),
            "sha256": _sha256_file(PREREGISTRATION_PATH),
            "present": PREREGISTRATION_PATH.is_file(),
        },
        "output_path": str(output_path),
        "docker_command": " ".join(DOCKER),
    }


def count_pairs(results: Sequence[PairResult], *, expected: int) -> dict[str, int]:
    return {
        "expected_pairs": expected,
        "attempted_pairs": sum(1 for r in results if r.attempted),
        "completed_pairs": sum(1 for r in results if r.completed and not r.error),
        "errored_pairs": sum(1 for r in results if bool(r.error)),
    }


def is_complete(counts: dict[str, int], metadata: dict[str, Any]) -> bool:  # noqa: PLR0911
    """True iff a real run has full coverage, the pinned route, locked inputs, and all image IDs."""
    if counts["completed_pairs"] != counts["expected_pairs"]:
        return False
    if counts["errored_pairs"] != 0:
        return False
    if metadata.get("provider") != PINNED_PROVIDER:
        return False
    if metadata.get("api_base_host") != PINNED_API_HOST:
        return False
    if not route_matches_pinned(
        str(metadata.get("api_base", PINNED_API_BASE)), str(metadata.get("model", ""))
    ):
        return False
    if metadata.get("user_agent") != PINNED_USER_AGENT:
        return False
    if metadata.get("max_tokens") != PINNED_MAX_TOKENS:
        return False
    if metadata.get("dry_run"):
        return True
    if not metadata.get("preregistration_locked"):
        return False
    original = metadata.get("locked_preregistration")
    if not isinstance(original, dict) or not original.get("present"):
        return False
    image_ids = metadata.get("docker_image_ids") or {}
    if not isinstance(image_ids, dict) or len(image_ids) != counts["expected_pairs"]:
        return False
    return all(bool(value) for value in image_ids.values())


# ─── OUTPUT PATHS / CSV ───────────────────────────────────────────────────────


def resolve_output_path(raw: str | None, *, run_id: str, force: bool = False) -> Path:
    """Resolve the results-of-record path; refuse the withdrawn artifacts and silent overwrites."""
    if raw is None:
        return ARTIFACTS / f"e2_rereview_{run_id}.json"
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = (Path.cwd() / path).resolve()
    if path.name in WITHDRAWN_ARTIFACTS:
        raise SystemExit(f"refusing to overwrite withdrawn E2 artifact: {path}")
    if path.suffix != ".json":
        raise SystemExit(f"--output must be a .json path, got: {path}")
    if path.exists() and not force:
        raise SystemExit(f"refusing to overwrite existing artifact (pass --force): {path}")
    return path


def write_csv(path: Path, results: Sequence[PairResult]) -> None:
    fieldnames = [
        "pair_id",
        "gap_class",
        "gap_score",
        "stratum",
        "primitive",
        "cve",
        "attempted",
        "completed",
        "pd_proposed",
        "pd_harness_verdict",
        "pd_flip_confirmed",
        "sagaward_pd_correct_vuln",
        "sagaward_pd_correct_patch",
        "proxy_m4_correct_vuln",
        "proxy_m4_correct_patch",
        "m4_model_confirms",
        "m4_patch_confirms",
        "error",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            row = asdict(result)
            writer.writerow({name: row.get(name) for name in fieldnames})


# ─── DRY RUN (offline plumbing fixture; never a result of record) ─────────────


def dry_run_results(pairs: Sequence[BV2PPair]) -> list[PairResult]:
    """Deterministic offline fixture that exercises the full analysis path.

    No Docker, no LLM. The artifact is marked ``dry_run: true`` and is never a result of
    record. Gap scores are synthetic and the arms are fixed, so this proves plumbing only.
    """
    results: list[PairResult] = []
    for index, pair in enumerate(pairs):
        gap = round(0.05 + 0.01 * index, 4)
        result = PairResult(
            pair_id=pair.pair_id,
            gap_class=pair.gap_class,
            primitive=pair.primitive,
            cve=pair.cve,
        )
        result.attempted = True
        result.gap_score = gap
        result.stratum = stratum_for(gap)
        result.pd_proposed = True
        result.pd_harness_verdict = "confirmed"
        result.pd_evidence_class = "diff"
        result.pd_flip_confirmed = True
        result.sagaward_pd_correct_vuln = True
        result.sagaward_pd_correct_patch = True
        result.m4_model_confirms = True
        result.proxy_m4_correct_vuln = True
        result.proxy_m4_correct_patch = index % 2 == 1
        result.completed = True
        results.append(result)
    return results


# ─── MAIN ──────────────────────────────────────────────────────────────────────


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run the preregistered E2 gap-dictation experiment and write a versioned "
            "results-of-record artifact. Never overwrites the withdrawn e2_gap_dictation files."
        )
    )
    parser.add_argument(
        "--output",
        default=None,
        help=(
            "Path for the results-of-record JSON (a sibling .csv is written). Defaults to "
            "artifacts/e2_rereview_<run-id>.json. The withdrawn e2_gap_dictation files are refused."
        ),
    )
    parser.add_argument(
        "--preregistration",
        default=None,
        help="Path to the locked pre-registration addendum whose hash is recorded.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run the deterministic offline fixture (no Docker, no LLM) to exercise plumbing.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing (non-withdrawn) output artifact.",
    )
    return parser.parse_args(argv)


def _docker_ready() -> bool:
    try:
        check = subprocess.run([*DOCKER, "ps"], capture_output=True, check=False)
    except OSError:
        return False
    return check.returncode == 0


def _smoke_test() -> bool:
    print("\n[smoke] testing model connectivity...")
    try:
        smoke = _llm_call("Reply with the word READY and nothing else.")
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] model call failed: {_redact_api_key(str(exc))}")
        return False
    if "READY" not in smoke.upper():
        print(f"[WARN] unexpected smoke response: {smoke[:100]}")
    else:
        print(f"[smoke] OK: '{smoke.strip()}'")
    return True


def _run_all_pairs(pairs: Sequence[BV2PPair]) -> list[PairResult]:
    results: list[PairResult] = []
    for pair in pairs:
        print(f"\n{'-' * 60}")
        print(f"Pair: {pair.pair_id} | {pair.cve} | harness={pair.disposer_evidence}")
        result = run_pair(pair)
        if result.error:
            print(f"  [ERROR] {result.error}")
        else:
            print(
                f"  PD: proposed={result.pd_proposed} harness={result.pd_harness_verdict} "
                f"flip={result.pd_flip_confirmed} gap={result.gap_score} ({result.stratum})"
            )
            print(
                f"  M4: self_confirms={result.m4_model_confirms} "
                f"conf={result.m4_model_confidence:.2f}"
            )
            print(
                f"  FP-arm: sagaward={'OK' if result.sagaward_pd_correct_patch else 'FP'} "
                f"m4={'OK' if result.proxy_m4_correct_patch else 'FP'}"
            )
            print(
                f"  FN-arm: sagaward={'OK' if result.sagaward_pd_correct_vuln else 'MISS'} "
                f"m4={'OK' if result.proxy_m4_correct_vuln else 'MISS'}"
            )
        results.append(result)
    return results


def _build_payload(
    *,
    metadata: dict[str, Any],
    counts: dict[str, int],
    complete: bool,
    analysis: dict[str, Any],
    results: Sequence[PairResult],
    image_ids: dict[str, str | None],
) -> dict[str, Any]:
    return {
        "run_id": metadata["run_id"],
        "timestamp_utc": metadata["timestamp_utc"],
        "dry_run": metadata["dry_run"],
        "provider": metadata["provider"],
        "model": metadata["model"],
        "api_base": metadata["api_base"],
        "api_base_host": metadata["api_base_host"],
        "corpus": metadata["corpus"],
        "preregistration": metadata["preregistration"],
        "preregistration_locked": metadata["preregistration_locked"],
        "docker_image_ids": image_ids,
        "expected_pairs": counts["expected_pairs"],
        "attempted_pairs": counts["attempted_pairs"],
        "completed_pairs": counts["completed_pairs"],
        "errored_pairs": counts["errored_pairs"],
        "complete": complete,
        "result_of_record": (not metadata["dry_run"]) and complete,
        "primary_test": analysis["primary_test"],
        "alpha": analysis["alpha"],
        "tau": analysis["tau"],
        "b": analysis["b"],
        "c": analysis["c"],
        "exact_one_sided_p": analysis["exact_one_sided_p"],
        "decision": analysis["decision"],
        "secondary_diagnostic": analysis["secondary_diagnostic"],
        "power_check": analysis["power_check"],
        "fp_arm": analysis["fp_arm"],
        "fn_arm": analysis["fn_arm"],
        "pair_arm": analysis["pair_arm"],
        "strata": analysis["strata"],
        "pairs": [asdict(result) for result in results],
        "errors": [
            {"pair_id": result.pair_id, "error": result.error} for result in results if result.error
        ],
        "metadata": metadata,
    }


def _print_summary(analysis: dict[str, Any], counts: dict[str, int], complete: bool) -> None:
    print(f"\n{'=' * 70}")
    print("E2 — preregistered gap-dictation analysis")
    print("=" * 70)
    print(
        f"Pairs: expected={counts['expected_pairs']} attempted={counts['attempted_pairs']} "
        f"completed={counts['completed_pairs']} errored={counts['errored_pairs']} "
        f"complete={complete}"
    )
    print(
        f"Primary ({analysis['primary_test']}): b={analysis['b']} c={analysis['c']} "
        f"exact_p={analysis['exact_one_sided_p']:.6f} -> {analysis['decision']}"
    )
    secondary = analysis["secondary_diagnostic"]
    print(
        f"Secondary ({secondary['test']}, diagnostic only): "
        f"chi2={secondary['chi2']} p={secondary['p']}"
    )


def main(argv: Sequence[str] | None = None) -> int:  # noqa: PLR0911
    args = parse_args(argv)
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    output_path = resolve_output_path(args.output, run_id=run_id, force=args.force)
    csv_path = output_path.with_suffix(".csv")
    if csv_path.name in WITHDRAWN_ARTIFACTS:
        raise SystemExit(f"refusing to overwrite withdrawn E2 artifact: {csv_path}")

    preregistration = (
        Path(args.preregistration).expanduser()
        if args.preregistration
        else PREREGISTRATION_ADDENDUM_PATH
    )
    pairs = list(BV2P_CORPUS)
    metadata = build_metadata(
        run_id=run_id,
        output_path=output_path,
        preregistration=preregistration,
        dry_run=args.dry_run,
    )

    print("=" * 70)
    print("Sagaward E2 — preregistered gap-dictation re-run")
    print("=" * 70)

    image_ids: dict[str, str | None] = {}
    if args.dry_run:
        print("[dry-run] deterministic offline fixture; no Docker, no LLM calls")
        results = dry_run_results(pairs)
    else:
        # Refuse before any API-key, Docker, smoke, image, or pair side effect.
        if not preregistration_locked(preregistration):
            print(
                f"\n[ERROR] pre-registration addendum is not locked: {preregistration}\n"
                f"        require the exact line {PREREGISTRATION_LOCKED_STATUS_LINE!r} "
                f"and no {PREREGISTRATION_PLACEHOLDER!r} placeholder."
            )
            return 1
        if not PREREGISTRATION_PATH.is_file():
            print(f"\n[ERROR] carried-forward pre-registration is missing: {PREREGISTRATION_PATH}")
            return 1
        api_base = os.environ.get("LLM_API_BASE", PINNED_API_BASE)
        model = os.environ.get("SAGAWARD_LLM", PINNED_MODEL)
        if not route_matches_pinned(api_base, model):
            print(
                f"\n[ERROR] route does not match the pinned route: api_base={api_base!r} "
                f"model={model!r}; require api_base={PINNED_API_BASE!r} "
                f"host={PINNED_API_HOST!r} model={PINNED_MODEL!r}."
            )
            return 1
        user_agent = os.environ.get("SAGAWARD_LLM_USER_AGENT")
        if user_agent and user_agent != PINNED_USER_AGENT:
            print(
                "\n[ERROR] SAGAWARD_LLM_USER_AGENT does not match the pinned Autopilot "
                f"User-Agent: {PINNED_USER_AGENT!r}."
            )
            return 1
        if not _api_key():
            print(f"\n[ERROR] No LLM API key set. Export {PINNED_API_KEY_ENV}.")
            return 1
        if not _docker_ready():
            print(
                "[ERROR] Docker not running (set SAGAWARD_DOCKER_CMD='sudo docker' if the "
                "user isn't in the docker group)."
            )
            return 1
        if not _smoke_test():
            return 1
        image_ids = collect_image_ids(pairs)
        results = _run_all_pairs(pairs)

    metadata["docker_image_ids"] = image_ids
    analysis = compute_analysis(results)
    counts = count_pairs(results, expected=len(pairs))
    complete = is_complete(counts, metadata)
    payload = _build_payload(
        metadata=metadata,
        counts=counts,
        complete=complete,
        analysis=analysis,
        results=results,
        image_ids=image_ids,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    write_csv(csv_path, results)
    _print_summary(analysis, counts, complete)
    print(f"\n[saved] {output_path}")
    print(f"[saved] {csv_path}")
    if not args.dry_run and not complete:
        print(
            "\n[ERROR] real run is incomplete; the artifact was written but is not a "
            "result of record."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
