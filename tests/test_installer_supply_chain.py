"""S-6 — the installer is source-local, lock-backed, and local-image-first.

The installer must never download or execute remote code. These cells run the
real ``scripts/install.sh`` against fake ``uv``/``docker`` executables so the
supply-chain posture is exercised without a network, a daemon, or a real
install.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALLER = REPO_ROOT / "scripts" / "install.sh"
DIGEST = "sha256:" + "a" * 64


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _make_checkout(tmp_path: Path, *, pyproject: bool = True, lock: bool = True) -> Path:
    root = tmp_path / "checkout"
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(INSTALLER, root / "scripts" / "install.sh")
    if pyproject:
        (root / "pyproject.toml").write_text(
            '[project]\nname = "sagaward"\nversion = "0.1.0"\n', encoding="utf-8"
        )
    if lock:
        (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    return root


def _make_fake_bin(
    tmp_path: Path,
    *,
    uv_exit: int = 0,
    inspect_exit: int = 0,
    pull_exit: int = 0,
    include_uv: bool = True,
    include_docker: bool = True,
) -> tuple[Path, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")

    if include_uv:
        _write_executable(
            bindir / "uv",
            f'#!/usr/bin/env bash\necho "uv $*" >> "{log}"\nexit {uv_exit}\n',
        )
    if include_docker:
        _write_executable(
            bindir / "docker",
            "#!/usr/bin/env bash\n"
            f'echo "docker $*" >> "{log}"\n'
            'case "$1" in\n'
            f"  image) exit {inspect_exit} ;;\n"
            f"  pull) exit {pull_exit} ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
        )
    # Any network client would be recorded here; the installer must never call one.
    for client in ("curl", "wget"):
        _write_executable(
            bindir / client,
            f'#!/usr/bin/env bash\necho "{client} $*" >> "{log}"\nexit 0\n',
        )
    return bindir, log


def _run(
    checkout: Path,
    bindir: Path,
    tmp_path: Path,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "SHELL": "/bin/bash",
    }
    env.update(extra_env or {})
    bash = shutil.which("bash") or "/bin/bash"
    return subprocess.run(  # noqa: S603 - fixed argv, test-only
        [bash, str(checkout / "scripts" / "install.sh")],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(checkout),
        check=False,
    )


def test_refuses_outside_source_checkout(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path, pyproject=False, lock=False)
    bindir, log = _make_fake_bin(tmp_path)

    result = _run(checkout, bindir, tmp_path)

    assert result.returncode != 0
    assert "not a Sagaward source checkout" in result.stderr
    assert "uv " not in log.read_text(encoding="utf-8")


def test_refuses_missing_uv(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path)
    bindir, _log = _make_fake_bin(tmp_path, include_uv=False)

    result = _run(checkout, bindir, tmp_path)

    assert result.returncode != 0
    assert "uv is required" in result.stderr


def test_refuses_lock_mismatch(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path)
    bindir, log = _make_fake_bin(tmp_path, uv_exit=1)

    result = _run(checkout, bindir, tmp_path)

    assert result.returncode != 0
    assert "does not match uv.lock" in result.stderr
    assert "sync --locked" in log.read_text(encoding="utf-8")


def test_installs_from_source_with_locked_uv(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path)
    bindir, log = _make_fake_bin(tmp_path)

    result = _run(checkout, bindir, tmp_path)

    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8")
    assert "uv sync --locked" in calls
    assert "--project" in calls


def test_local_image_is_default_and_never_pulled(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path)
    bindir, log = _make_fake_bin(tmp_path, inspect_exit=0)

    result = _run(checkout, bindir, tmp_path)

    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8")
    assert "docker image inspect sagaward-sandbox:latest" in calls
    assert "docker pull" not in calls


def test_missing_local_image_instructs_docker_sh(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path)
    bindir, log = _make_fake_bin(tmp_path, inspect_exit=1)

    result = _run(checkout, bindir, tmp_path)

    assert result.returncode == 0, result.stderr
    assert "./scripts/docker.sh dev" in result.stdout
    assert "docker pull" not in log.read_text(encoding="utf-8")


def test_tag_only_remote_image_is_refused(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path)
    bindir, log = _make_fake_bin(tmp_path)

    result = _run(
        checkout,
        bindir,
        tmp_path,
        {"SAGAWARD_IMAGE": "ghcr.io/pt-act/sagaward-sandbox:1.4.0"},
    )

    assert result.returncode != 0
    assert "digest" in result.stderr
    assert "docker pull" not in log.read_text(encoding="utf-8")


def test_digest_pinned_remote_image_is_accepted(tmp_path: Path) -> None:
    checkout = _make_checkout(tmp_path)
    bindir, log = _make_fake_bin(tmp_path, inspect_exit=1, pull_exit=0)
    image = f"ghcr.io/pt-act/sagaward-sandbox@{DIGEST}"

    result = _run(checkout, bindir, tmp_path, {"SAGAWARD_IMAGE": image})

    assert result.returncode == 0, result.stderr
    assert f"docker pull {image}" in log.read_text(encoding="utf-8")


def test_installer_makes_no_release_network_calls(tmp_path: Path) -> None:
    source = INSTALLER.read_text(encoding="utf-8")
    for forbidden in ("curl", "wget", "api.github.com", "releases/download", "releases/latest"):
        assert forbidden not in source

    checkout = _make_checkout(tmp_path)
    bindir, log = _make_fake_bin(tmp_path)

    result = _run(checkout, bindir, tmp_path)

    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8")
    assert "curl " not in calls
    assert "wget " not in calls
