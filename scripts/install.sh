#!/usr/bin/env bash
#
# Sagaward source-local installer.
#
# Sagaward publishes no release binaries. This installer never downloads or
# executes remote code. It locates the checkout that contains it, verifies the
# locked source tree, and installs the CLI from that tree with `uv sync --locked`.
#
# Sandbox images are local-first: the default is the locally built
# `sagaward-sandbox:latest`. A remote SAGAWARD_IMAGE is accepted only when it is
# pinned by an `@sha256:` digest; tag-only remote references fail closed.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

DEFAULT_IMAGE="sagaward-sandbox:latest"
SAGAWARD_IMAGE="${SAGAWARD_IMAGE:-$DEFAULT_IMAGE}"

MUTED='\033[0;2m'
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info() { printf '%b%s%b\n' "$MUTED" "$*" "$NC"; }
ok() { printf '%b%s%b\n' "$GREEN" "$*" "$NC"; }
warn() { printf '%b%s%b\n' "$YELLOW" "$*" "$NC"; }
fail() {
    printf '%b%s%b\n' "$RED" "$*" "$NC" >&2
    exit 1
}

require_source_checkout() {
    local pyproject="$PROJECT_ROOT/pyproject.toml"
    local lockfile="$PROJECT_ROOT/uv.lock"

    if [[ ! -f "$pyproject" || ! -f "$lockfile" ]]; then
        fail "Refusing to install: $PROJECT_ROOT is not a Sagaward source checkout (pyproject.toml and uv.lock are required)."
    fi
    if ! grep -qE '^name[[:space:]]*=[[:space:]]*"sagaward"' "$pyproject"; then
        fail "Refusing to install: $pyproject does not declare the sagaward project."
    fi
}

require_uv() {
    if ! command -v uv >/dev/null 2>&1; then
        fail "uv is required but was not found on PATH. Install uv (https://docs.astral.sh/uv/) and re-run."
    fi
}

install_from_source() {
    info "Installing Sagaward from the local checkout at $PROJECT_ROOT"
    if ! uv sync --locked --project "$PROJECT_ROOT"; then
        fail "uv sync --locked failed: the checkout does not match uv.lock. Refusing to install an unlocked tree."
    fi
    ok "Sagaward installed from source (locked)."
}

is_remote_image() {
    # A reference with a registry/repository path is remote; a bare name:tag is local.
    [[ "$1" == */* ]]
}

check_sandbox_image() {
    local image="$SAGAWARD_IMAGE"

    if ! command -v docker >/dev/null 2>&1; then
        warn "Docker not found; skipping the sandbox image check."
        return 0
    fi

    if is_remote_image "$image"; then
        if [[ "$image" != *"@sha256:"* ]]; then
            fail "Refusing remote image '$image': a remote SAGAWARD_IMAGE must be pinned by an @sha256: digest."
        fi
        if docker image inspect "$image" >/dev/null 2>&1; then
            ok "Sandbox image available: $image"
        else
            info "Pulling digest-pinned sandbox image $image"
            docker pull "$image" || fail "Failed to pull digest-pinned image $image"
        fi
        return 0
    fi

    if docker image inspect "$image" >/dev/null 2>&1; then
        ok "Sandbox image available: $image"
    else
        warn "Local sandbox image '$image' is not built."
        info "Build it from this checkout with: ./scripts/docker.sh dev"
        info "Sagaward will not pull a tag-only remote image automatically."
    fi
}

main() {
    require_source_checkout
    require_uv
    install_from_source
    check_sandbox_image

    echo ""
    echo -e "${CYAN}Sagaward is installed from source.${NC}"
    echo -e "${MUTED}Run it with:${NC} uv run --project \"$PROJECT_ROOT\" sagaward --help"
    echo -e "${MUTED}Set SAGAWARD_LLM and LLM_API_KEY before a scan.${NC}"
    echo ""
}

main "$@"
