"""S-9 runtime parity — missing images are never pulled by tag.

The installer enforces digest pinning; these cells prove the runtime pull paths
(``SagawardDockerSandboxClient._create_container`` and
``sagaward.interface.main.pull_docker_image``) fail closed the same way.
"""

from __future__ import annotations

import asyncio
import contextlib
from types import SimpleNamespace
from typing import Any

import pytest
from docker.errors import ImageNotFound

from sagaward.interface import main as main_module
from sagaward.runtime.docker_client import SagawardDockerSandboxClient
from sagaward.runtime.image_policy import (
    ImagePolicyError,
    has_valid_digest,
    pull_decision,
)


DIGEST = "sha256:" + "a" * 64
DIGEST_IMAGE = f"ghcr.io/pt-act/sagaward-sandbox@{DIGEST}"


class _FakeImages:
    def __init__(self, state: dict[str, bool]) -> None:
        self._state = state
        self.pulls: list[tuple[str, dict[str, Any]]] = []

    def get(self, reference: str) -> Any:
        if not self._state["exists"]:
            raise ImageNotFound(reference)
        return SimpleNamespace(id="fake-image")

    def pull(self, reference: str, **kwargs: Any) -> None:
        self.pulls.append((reference, kwargs))
        self._state["exists"] = True


class _FakeContainers:
    def create(self, **kwargs: Any) -> Any:
        return SimpleNamespace(short_id="fake-container", **kwargs)


class _FakeDockerClient:
    def __init__(self, *, exists: bool) -> None:
        self._state = {"exists": exists}
        self.images = _FakeImages(self._state)
        self.containers = _FakeContainers()


class _FakeConsole:
    def print(self, *_args: Any, **_kwargs: Any) -> None:
        pass

    def status(self, *_args: Any, **_kwargs: Any) -> Any:
        return contextlib.nullcontext()


def test_tag_only_slashless_reference_is_local_only() -> None:
    for reference in ("sagaward-sandbox:latest", "ubuntu:latest"):
        with pytest.raises(ImagePolicyError, match="Build it locally"):
            pull_decision(reference)


def test_tag_only_remote_reference_is_refused() -> None:
    with pytest.raises(ImagePolicyError, match="digest"):
        pull_decision("ghcr.io/pt-act/sagaward-sandbox:1.4.0")


def test_digest_pinned_reference_is_pullable() -> None:
    assert has_valid_digest(DIGEST_IMAGE)
    assert pull_decision(DIGEST_IMAGE) == "pull"


def test_malformed_digest_is_not_pullable() -> None:
    malformed = "ghcr.io/pt-act/sagaward-sandbox@sha256:short"
    assert not has_valid_digest(malformed)
    with pytest.raises(ImagePolicyError):
        pull_decision(malformed)


def test_docker_client_refuses_tag_only_missing_image() -> None:
    fake = _FakeDockerClient(exists=False)
    client = SagawardDockerSandboxClient(fake)

    with pytest.raises(ImagePolicyError):
        asyncio.run(client._create_container("sagaward-sandbox:latest"))

    assert fake.images.pulls == []


def test_docker_client_pulls_digest_pinned_missing_image() -> None:
    fake = _FakeDockerClient(exists=False)
    client = SagawardDockerSandboxClient(fake)

    container = asyncio.run(client._create_container(DIGEST_IMAGE))

    assert container.short_id == "fake-container"
    assert fake.images.pulls == [(DIGEST_IMAGE, {"all_tags": False})]


def test_main_refuses_tag_only_missing_image(monkeypatch: pytest.MonkeyPatch) -> None:
    pulled: list[str] = []

    def _pull(image: str, **_kwargs: Any) -> Any:
        pulled.append(image)
        return iter(())

    fake_client = SimpleNamespace(api=SimpleNamespace(pull=_pull))
    monkeypatch.setattr(main_module, "check_docker_connection", lambda: fake_client)
    monkeypatch.setattr(
        main_module,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(image="sagaward-sandbox:latest")),
    )
    monkeypatch.setattr(main_module, "image_exists", lambda _client, _image: False)
    monkeypatch.setattr(main_module, "Console", _FakeConsole)

    with pytest.raises(SystemExit) as excinfo:
        main_module.pull_docker_image()

    assert excinfo.value.code == 1
    assert pulled == []


def test_main_pulls_digest_pinned_missing_image(monkeypatch: pytest.MonkeyPatch) -> None:
    pulled: list[tuple[str, dict[str, Any]]] = []

    def _pull(image: str, **kwargs: Any) -> Any:
        pulled.append((image, kwargs))
        return iter(({"status": "ok"},))

    fake_client = SimpleNamespace(api=SimpleNamespace(pull=_pull))
    monkeypatch.setattr(main_module, "check_docker_connection", lambda: fake_client)
    monkeypatch.setattr(
        main_module,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(image=DIGEST_IMAGE)),
    )
    monkeypatch.setattr(main_module, "image_exists", lambda _client, _image: False)
    monkeypatch.setattr(main_module, "Console", _FakeConsole)
    monkeypatch.setattr(main_module, "process_pull_line", lambda *_args, **_kwargs: "")

    main_module.pull_docker_image()

    assert pulled == [(DIGEST_IMAGE, {"stream": True, "decode": True})]
