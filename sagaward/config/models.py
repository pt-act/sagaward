"""SDK model configuration helpers."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from agents import (
    set_default_openai_api,
    set_default_openai_client,
    set_default_openai_key,
    set_tracing_disabled,
)
from openai import AsyncOpenAI
from agents.models.multi_provider import MultiProvider
from agents.retry import (
    ModelRetryBackoffSettings,
    ModelRetrySettings,
    retry_policies,
)


if TYPE_CHECKING:
    from agents.models.interface import ModelProvider

    from sagaward.config.settings import Settings


class SagawardProvider(MultiProvider):
    """Route any non-OpenAI prefix through LiteLLM with the prefix preserved,
    so users type ``deepseek/deepseek-chat`` rather than
    ``litellm/deepseek/deepseek-chat``.
    """

    def _resolve_prefixed_model(
        self,
        *,
        original_model_name: str,
        prefix: str,
        stripped_model_name: str | None,
    ) -> tuple[ModelProvider, str | None]:
        if prefix in {"openai", "litellm", "any-llm"}:
            return super()._resolve_prefixed_model(
                original_model_name=original_model_name,
                prefix=prefix,
                stripped_model_name=stripped_model_name,
            )
        return self._get_fallback_provider("litellm"), original_model_name


def request_timeout_extra_args(timeout_s: float | None) -> dict[str, float] | None:
    """Per-request model timeout (connect + read/inactivity) as SDK ``extra_args``.

    Fork-native wiring for the existing ``LLM_TIMEOUT`` setting, which was
    defined but never forwarded to the model call. A stalled model stream now
    trips this timeout and is retried by ``DEFAULT_MODEL_RETRY`` (which already
    covers 408/429/5xx + the b.ai transient 400) instead of hanging the scan
    indefinitely. The value is forwarded to the underlying ``responses.create`` /
    ``chat.completions.create`` / ``litellm.acompletion`` call. This adds no new
    retry layer and does not alter the retry policy or the reasoning path.

    A non-positive or unset timeout yields ``None`` (no ``extra_args`` override).
    """
    if not timeout_s or timeout_s <= 0:
        return None
    return {"timeout": float(timeout_s)}


DEFAULT_MODEL_RETRY = ModelRetrySettings(
    max_retries=5,
    backoff=ModelRetryBackoffSettings(
        initial_delay=2.0,
        max_delay=90.0,
        multiplier=2.0,
        jitter=False,
    ),
    policy=retry_policies.any(
        retry_policies.provider_suggested(),
        retry_policies.network_error(),
        # 400 is included because some OpenAI-compatible free endpoints (b.ai
        # deepseek) intermittently return "Invalid request body" (HTTP 400) for
        # a well-formed request that succeeds verbatim on retry (verified 8/8).
        # Without this a single transient 400 aborts a multi-turn scan. Real
        # client errors will still exhaust retries and surface.
        retry_policies.http_status((400, 408, 429, 500, 502, 503, 504)),
    ),
)


def configure_sdk_model_defaults(settings: Settings) -> None:
    """Apply Sagaward config to SDK-native defaults."""
    llm = settings.llm
    set_tracing_disabled(True)
    _configure_litellm_compatibility()
    if llm.api_key:
        set_default_openai_key(llm.api_key, use_for_tracing=False)
        _configure_litellm_default("api_key", llm.api_key)
        _mirror_api_key_to_provider_env(llm.model, llm.api_key)
    if llm.api_base:
        os.environ["OPENAI_BASE_URL"] = llm.api_base
        _configure_litellm_default("api_base", llm.api_base)
        if llm.api_style == "responses":
            set_default_openai_api("responses")
        else:
            set_default_openai_api("chat_completions")
    else:
        set_default_openai_api("responses")

    # Some LLM endpoints require a specific ``User-Agent`` header on every request.
    # Set ``SAGAWARD_LLM_USER_AGENT`` to supply one; unset, this is a no-op.
    user_agent = llm.user_agent or os.environ.get("SAGAWARD_LLM_USER_AGENT")
    if user_agent:
        import litellm

        litellm.headers = {**(litellm.headers or {}), "User-Agent": user_agent}
        if llm.api_base:
            # SDK-native requests (the default OpenAI provider used by bare and
            # ``openai/``-prefixed model names) bypass LiteLLM entirely, so the
            # header has to ride on the default client as well.
            set_default_openai_client(
                AsyncOpenAI(
                    api_key=llm.api_key,
                    base_url=llm.api_base,
                    default_headers={"User-Agent": user_agent},
                ),
                use_for_tracing=False,
            )
            # The SDK's Responses model sends its own per-request User-Agent
            # (``agents.models.openai_responses._HEADERS``), which takes
            # precedence over the client's default_headers. Replace it so a
            # User-Agent-gated endpoint sees the configured UA on every request.
            import agents.models.openai_responses as _sdk_responses

            _sdk_responses._HEADERS = {"User-Agent": user_agent}


def _mirror_api_key_to_provider_env(model_name: str | None, api_key: str) -> None:
    if not model_name:
        return
    import litellm

    name = model_name.strip()
    for prefix in ("litellm/", "any-llm/"):
        if name.lower().startswith(prefix):
            name = name[len(prefix) :]
            break
    try:
        report = litellm.validate_environment(model=name.lower())
    except Exception:  # noqa: BLE001
        return
    for env_key in report.get("missing_keys") or []:
        if env_key.endswith("_API_KEY"):
            os.environ.setdefault(env_key, api_key)


def _configure_litellm_compatibility() -> None:
    """Enable LiteLLM's permissive param handling and disable its callbacks."""
    import litellm

    litellm.drop_params = True
    litellm.modify_params = True
    litellm.turn_off_message_logging = True
    litellm.disable_streaming_logging = True
    litellm.suppress_debug_info = True

    _register_litellm_cost_callback()


def _register_litellm_cost_callback() -> None:
    import litellm

    from sagaward.report.state import litellm_cost_callback

    for bucket_name in ("success_callback", "_async_success_callback"):
        bucket = getattr(litellm, bucket_name, None)
        if not isinstance(bucket, list):
            continue
        if litellm_cost_callback in bucket:
            continue
        bucket.append(litellm_cost_callback)


def _configure_litellm_default(name: str, value: str) -> None:
    """Set LiteLLM's module-level defaults without adding a provider wrapper."""
    import litellm

    setattr(litellm, name, value)


def uses_chat_completions_tool_schema(model_name: str, settings: Settings) -> bool:
    """Return whether the resolved SDK route can only receive JSON function tools."""
    model = model_name.strip().lower()
    if "/" in model and not model.startswith("openai/"):
        return True
    if settings.llm.api_base:
        return settings.llm.api_style != "responses"
    return not model_supports_reasoning(model_name)


def model_supports_reasoning(model_name: str) -> bool:
    import litellm

    name = model_name.strip().lower()
    for prefix in ("litellm/", "any-llm/", "openai/"):
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    entry = litellm.model_cost.get(name)
    if entry is None and "/" in name:
        entry = litellm.model_cost.get(name.rsplit("/", 1)[1])
    return bool(entry and entry.get("supports_reasoning"))


def is_known_openai_bare_model(model_name: str) -> bool:
    import litellm

    name = model_name.strip().lower()
    if not name or "/" in name:
        return False
    entry = litellm.model_cost.get(name)
    return bool(entry and entry.get("litellm_provider") == "openai")
