"""Fail-closed runtime image acquisition policy.

The installer and the runtime share one rule: a missing local image is never
pulled by tag. A missing image is pulled only when its reference carries a
valid ``@sha256:`` digest. Slash-less references such as
``sagaward-sandbox:latest`` or ``ubuntu:latest`` are local-only when absent.
"""

from __future__ import annotations

import re


_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


class ImagePolicyError(RuntimeError):
    """Raised when a missing image cannot be acquired under the digest-pin rule."""


def has_valid_digest(reference: str) -> bool:
    """True when ``reference`` ends in a well-formed ``@sha256:`` digest."""
    return bool(_DIGEST_RE.search(reference))


def is_remote_reference(reference: str) -> bool:
    """A reference with a registry/repository path is remote; a bare name:tag is local."""
    return "/" in reference


def pull_decision(reference: str) -> str:
    """Decide whether a missing image may be pulled.

    Returns ``"pull"`` only for a digest-pinned reference. Raises
    :class:`ImagePolicyError` for a tag-only remote reference and for a
    slash-less local reference, so callers fail closed instead of pulling by tag.
    """
    if has_valid_digest(reference):
        return "pull"
    if is_remote_reference(reference):
        raise ImagePolicyError(
            f"Refusing to pull remote image '{reference}': a remote image must be "
            "pinned by an @sha256: digest."
        )
    raise ImagePolicyError(
        f"Local image '{reference}' is not present. Build it locally or supply a "
        "digest-pinned remote reference (registry/repo@sha256:...)."
    )
