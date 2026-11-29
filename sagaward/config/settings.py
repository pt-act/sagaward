"""Sagaward application settings — pydantic-settings powered."""

from __future__ import annotations

from typing import Literal

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]

_BASE_CONFIG = SettingsConfigDict(
    case_sensitive=False,
    populate_by_name=True,
    extra="ignore",
)


class LlmSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="SAGAWARD_LLM")
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"),
    )
    api_base: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
        ),
    )
    # Which OpenAI transport the resolved SDK route speaks when ``api_base`` is
    # set. ``chat_completions`` is the historical default for OpenAI-compatible
    # proxies; some endpoints (and some models behind them) only serve the
    # OpenAI Responses API, in which case set ``responses``.
    api_style: Literal["chat_completions", "responses"] = Field(
        default="chat_completions", alias="SAGAWARD_LLM_API_STYLE"
    )
    # ``SAGAWARD_LLM_USER_AGENT``: some endpoints gate on the client's
    # User-Agent. Applied to LiteLLM's module headers and — when ``api_base``
    # is set — to the SDK's default client via ``default_headers``.
    user_agent: str | None = Field(default=None, alias="SAGAWARD_LLM_USER_AGENT")
    reasoning_effort: ReasoningEffort = Field(default="high", alias="SAGAWARD_REASONING_EFFORT")
    force_reasoning_effort: bool = Field(default=False, alias="SAGAWARD_FORCE_REASONING_EFFORT")
    timeout: int = Field(default=300, alias="LLM_TIMEOUT")


class RuntimeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    image: str = Field(
        default="sagaward-sandbox:latest",
        alias="SAGAWARD_IMAGE",
    )
    backend: str = Field(default="docker", alias="SAGAWARD_RUNTIME_BACKEND")


class TelemetrySettings(BaseSettings):
    model_config = _BASE_CONFIG

    # The telemetry transports were removed pre-publication; the setting stays
    # default-off for compatibility with existing environments.
    enabled: bool = Field(default=False, alias="SAGAWARD_TELEMETRY")


class IntegrationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    perplexity_api_key: str | None = Field(default=None, alias="PERPLEXITY_API_KEY")


class Settings(BaseSettings):
    model_config = _BASE_CONFIG

    llm: LlmSettings = Field(default_factory=LlmSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)
    integrations: IntegrationSettings = Field(default_factory=IntegrationSettings)
