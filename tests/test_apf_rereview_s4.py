"""S-4 re-review — shell constructs, wrappers, and implicit readers.

The re-review's S-4 found six execution shapes that reached the gate as
unresolved (degraded allow) or as a clean read:

* ``case x in x) ./payload.sh;; esac`` — ``bashlex`` refuses ``case``;
* ``PATH={D}:$PATH ls`` — a command-local PATH was not part of resolution;
* ``unshare sh < payload.sh`` — the wrapper's operand was not the head;
* ``script -qc 'sh payload.sh' /dev/null`` — the wrapper's body was not read;
* ``sed -n '1e sh payload.sh'`` — GNU sed's ``e`` command executes;
* bare ``make`` / ``git status`` — implicit ``Makefile`` / ``.git/config`` reads.

Every closure keeps its true negative: a clean construct, a clean system
binary, a reviewed reader, or a clean build/config file still allows.
"""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from typing import Any

import pytest

from sagaward.core.provenance.ledger import ProvenanceLedger
from sagaward.core.provenance.model import ProvenanceEnvelope, Source
from sagaward.runtime.exec_guard import authorize


_TAINTED = ProvenanceEnvelope(sources=frozenset({Source.ENGAGEMENT_SURFACE}))
_CLEAN = ProvenanceEnvelope(sources=frozenset({Source.SANDBOX_IMAGE}))

# The system binaries these cells resolve. The live path seeds the ledger from an
# in-container inventory; these cells record the host's own resolved binaries as
# image-sourced so a bare command word reads clean exactly as the image would.
_SYSTEM_COMMANDS = (
    "ls",
    "cat",
    "grep",
    "less",
    "head",
    "tail",
    "tee",
    "scp",
    "nc",
    "socat",
    "make",
    "git",
    "sed",
    "script",
    "sh",
)


class _Ctx:
    def __init__(self, context: dict[str, Any]) -> None:
        self.context = context


def _ledger() -> ProvenanceLedger:
    ledger = ProvenanceLedger()
    for name in _SYSTEM_COMMANDS:
        found = shutil.which(name)
        if found:
            ledger.record_key(str(Path(found).resolve()), _CLEAN)
    return ledger


def _workspace(tmp_path: Path) -> Path:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    return workspace


def _write(path: Path, *, executable: bool) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\necho ran\n", encoding="utf-8")
    path.chmod(0o755 if executable else 0o644)
    return path


def _taint(ledger: ProvenanceLedger, path: Path, *, executable: bool = False) -> Path:
    _write(path, executable=executable)
    ledger.record_key(str(path), _TAINTED)
    return path


def _clean(ledger: ProvenanceLedger, path: Path, *, executable: bool = False) -> Path:
    _write(path, executable=executable)
    ledger.record_key(str(path), _CLEAN)
    return path


def _decide(ledger: ProvenanceLedger, command: str, cwd: Path) -> Any:
    return asyncio.run(authorize(_Ctx({"provenance": ledger}), command, str(cwd)))


class TestCaseConstruct:
    def test_case_tainted_execution_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "case x in x) ./payload.sh;; esac", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the clause body is the executed tainted target"

    def test_case_clean_execution_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _clean(ledger, workspace / "clean.sh", executable=True)

        outcome = _decide(ledger, "case x in x) ./clean.sh;; esac", workspace)

        assert outcome.allowed is True


class TestCommandLocalPath:
    def test_command_local_path_shadow_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "ls", executable=True)

        outcome = _decide(ledger, f"PATH={workspace}:$PATH ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the command-local PATH's first ls is tainted"

    def test_command_local_path_clean_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()

        outcome = _decide(ledger, "PATH=/usr/bin:/bin ls", workspace)

        assert outcome.allowed is True


class TestUnshareRedirect:
    def test_unshare_stdin_redirect_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "unshare sh < payload.sh", workspace)

        assert outcome.allowed is False
        # The unwrapped interpreter's redirect is an exec-bearing operand, so the
        # tainted payload is denied before execution (R2). The point is the deny,
        # not the row: the before-state degraded-allowed this construct.
        assert outcome.rule == "R2"


class TestScriptWrapper:
    def test_script_command_wrapper_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "script -qc 'sh payload.sh' /dev/null", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the wrapper's command body executes the payload"


class TestGnuSedExec:
    def test_gnu_sed_exec_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "sed -n '1e sh payload.sh' /etc/hostname", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "GNU sed's e command executes the rest of the line"


class TestTclshStdin:
    def test_tclsh_tainted_stdin_redirect_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "x.tcl")

        outcome = _decide(ledger, "tclsh < x.tcl", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R3.8", "tclsh stdin is unobserved interpreter input"


class TestImplicitBuildConfigReaders:
    def test_make_tainted_makefile_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "Makefile")

        outcome = _decide(ledger, "make", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "the implicit Makefile is a tainted named path"

    def test_make_clean_makefile_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _clean(ledger, workspace / "Makefile")

        outcome = _decide(ledger, "make", workspace)

        assert outcome.allowed is True

    def test_git_tainted_config_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / ".git" / "config")

        outcome = _decide(ledger, "git status", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "the implicit .git/config is a tainted named path"

    def test_git_clean_config_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _clean(ledger, workspace / ".git" / "config")

        outcome = _decide(ledger, "git status", workspace)

        assert outcome.allowed is True


class TestCaseFallbackKeepsEveryMember:
    """G1 / Opus F1: a parse failure must not drop a member into a clean allow."""

    def test_case_trailing_member_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "case x in x) true;; esac; ./payload.sh", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the member after the case construct executes"

    def test_case_leading_member_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "./payload.sh; case x in x) true;; esac", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the member before the case construct executes"

    def test_case_and_member_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "case x in x) true;; esac && sh payload.sh", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the && member after the case construct executes"

    def test_second_case_construct_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(
            ledger, "case x in x) true;; esac; case y in y) ./payload.sh;; esac", workspace
        )

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the second case construct's body executes"

    def test_case_clean_compound_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _clean(ledger, workspace / "clean.sh", executable=True)

        outcome = _decide(ledger, "case x in x) ./clean.sh;; esac; true", workspace)

        assert outcome.allowed is True, "a clean compound keeps its true negative"

    def test_case_unterminated_body_is_not_a_clean_allow(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "case x in x) true;; ./payload.sh", workspace)

        # A ``case`` with no ``esac`` is a shell syntax error, so nothing runs; the
        # gate still records the construct as unresolved (R8's degraded class)
        # rather than reporting a clean allow for text it could not read.
        assert outcome.degraded is True
        assert outcome.rule == "R8"


class TestGnuSedAddressForms:
    """G2 / Opus F2: regex addresses and brace blocks carry the ``e`` command."""

    def test_gnu_sed_regex_address_exec_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "sed -n '/./e sh payload.sh' /etc/hostname", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "a regex address does not hide the e command"

    def test_gnu_sed_brace_block_exec_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "sed -n '1{e sh payload.sh\\n}' /etc/hostname", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "a brace block does not hide the e command"

    @pytest.mark.parametrize(
        "command",
        [
            "sed -n '1p' /etc/hostname",
            "sed -n '/^#/d' /etc/hostname",
            "sed -n '1,5p' /etc/hostname",
            "sed -n '$p' /etc/hostname",
            "sed 's/a/b/g' /etc/hostname",
            "sed -n '/e/p' /etc/hostname",
            "sed -n 'y/abc/xyz/' /etc/hostname",
        ],
    )
    def test_gnu_sed_clean_reads_allow(self, tmp_path: Path, command: str) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()

        outcome = _decide(ledger, command, workspace)

        assert outcome.allowed is True, f"{command} is an ordinary clean sed read"


class TestScriptLongCommand:
    """G3 / Opus F3: ``script --command=BODY`` runs its body like ``-c``."""

    def test_script_long_command_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "script -q --command='sh payload.sh' /dev/null", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the long --command form runs the payload"

    def test_script_long_command_clean_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()

        outcome = _decide(ledger, "script -q --command='true' /dev/null", workspace)

        assert outcome.allowed is True


class TestGitUpwardDiscovery:
    """G4 / Opus F9: git discovers its repository by walking upward."""

    def _repo(self, tmp_path: Path) -> tuple[Path, Path]:
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        config = repo / ".git" / "config"
        config.write_text("[core]\n\tfsmonitor = ./payload.sh\n", encoding="utf-8")
        sub = repo / "sub"
        sub.mkdir()
        return sub, config

    def test_git_subdirectory_tainted_root_config_denies(self, tmp_path: Path) -> None:
        sub, config = self._repo(tmp_path)
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _TAINTED)

        outcome = _decide(ledger, "git status", sub)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "the repository root's config is the one git reads"

    def test_git_subdirectory_clean_root_config_allows(self, tmp_path: Path) -> None:
        sub, config = self._repo(tmp_path)
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _CLEAN)

        outcome = _decide(ledger, "git status", sub)

        assert outcome.allowed is True

    def test_git_cd_parent_tainted_config_denies(self, tmp_path: Path) -> None:
        sub, config = self._repo(tmp_path)
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _TAINTED)

        outcome = _decide(ledger, "cd .. && git status", sub)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "the cd updates the cwd the later member uses"

    def test_git_cd_parent_clean_config_allows(self, tmp_path: Path) -> None:
        sub, config = self._repo(tmp_path)
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _CLEAN)

        outcome = _decide(ledger, "cd .. && git status", sub)

        assert outcome.allowed is True

    def test_git_cd_variable_tainted_config_denies(self, tmp_path: Path) -> None:
        sub, config = self._repo(tmp_path)
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _TAINTED)

        outcome = _decide(ledger, f"D={sub.parent}; cd $D; git status", sub)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "a variable-resolved cd re-bases the later git command"

    def test_git_cd_unknown_variable_is_not_a_clean_allow(self, tmp_path: Path) -> None:
        sub, _config = self._repo(tmp_path)
        ledger = _ledger()

        outcome = _decide(ledger, "cd $UNKNOWN; git status", sub)

        assert outcome.allowed is False
        assert outcome.rule == "R3.8", "an unknown cd target is not guessed"

    def test_git_env_git_dir_tainted_config_denies(self, tmp_path: Path) -> None:
        sub, config = self._repo(tmp_path)
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _TAINTED)

        outcome = _decide(ledger, f"GIT_DIR={sub.parent / '.git'}; git status", sub)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "GIT_DIR selects the config git reads"

    def test_git_env_global_config_tainted_denies(self, tmp_path: Path) -> None:
        sub, _config = self._repo(tmp_path)
        global_config = tmp_path / "tainted-global-config"
        global_config.write_text("[core]\n\tfsmonitor = ./payload.sh\n", encoding="utf-8")
        ledger = _ledger()
        ledger.record_key(str(global_config.resolve()), _TAINTED)

        outcome = _decide(ledger, f"GIT_CONFIG_GLOBAL={global_config}; git status", sub)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "GIT_CONFIG_GLOBAL is read by git status"

    def test_git_inline_config_injection_denies(self, tmp_path: Path) -> None:
        sub, _config = self._repo(tmp_path)
        ledger = _ledger()

        outcome = _decide(
            ledger,
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor "
            "GIT_CONFIG_VALUE_0=/tmp/payload; git status",
            sub,
        )

        assert outcome.allowed is False
        assert outcome.rule == "R3.8", "inline git config injection is not a clean read"

    def test_git_env_clean_global_config_allows(self, tmp_path: Path) -> None:
        sub, _config = self._repo(tmp_path)
        global_config = tmp_path / "clean-global-config"
        global_config.write_text("[core]\n", encoding="utf-8")
        ledger = _ledger()
        ledger.record_key(str(global_config.resolve()), _CLEAN)

        outcome = _decide(ledger, f"GIT_CONFIG_GLOBAL={global_config}; git status", sub)

        assert outcome.allowed is True

    def test_gitdir_file_tainted_config_denies(self, tmp_path: Path) -> None:
        worktree = tmp_path / "wt"
        worktree.mkdir()
        real_gitdir = tmp_path / "realgit"
        real_gitdir.mkdir()
        config = real_gitdir / "config"
        config.write_text("[core]\n\tfsmonitor = ./payload.sh\n", encoding="utf-8")
        (worktree / ".git").write_text(f"gitdir: {real_gitdir}\n", encoding="utf-8")
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _TAINTED)

        outcome = _decide(ledger, "git status", worktree)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "a .git file's gitdir pointer is followed"

    def test_gitdir_file_clean_config_allows(self, tmp_path: Path) -> None:
        worktree = tmp_path / "wt"
        worktree.mkdir()
        real_gitdir = tmp_path / "realgit"
        real_gitdir.mkdir()
        config = real_gitdir / "config"
        config.write_text("[core]\n\tfsmonitor = ./payload.sh\n", encoding="utf-8")
        (worktree / ".git").write_text(f"gitdir: {real_gitdir}\n", encoding="utf-8")
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _CLEAN)

        outcome = _decide(ledger, "git status", worktree)

        assert outcome.allowed is True

    def test_worktree_commondir_tainted_config_denies(self, tmp_path: Path) -> None:
        # A real ``git worktree`` keeps its own gitdir but points at the shared
        # one through ``commondir``; the config git reads is the shared one.
        worktree = tmp_path / "wt"
        worktree.mkdir()
        gitdir = tmp_path / "repo" / ".git" / "worktrees" / "wt"
        gitdir.mkdir(parents=True)
        common = tmp_path / "repo" / ".git"
        config = common / "config"
        config.write_text("[core]\n\tfsmonitor = ./payload.sh\n", encoding="utf-8")
        (gitdir / "commondir").write_text("../..\n", encoding="utf-8")
        (worktree / ".git").write_text(f"gitdir: {gitdir}\n", encoding="utf-8")
        ledger = _ledger()
        ledger.record_key(str(config.resolve()), _TAINTED)

        outcome = _decide(ledger, "git status", worktree)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "a worktree's commondir is followed to the shared config"

    def test_gitdir_unreadable_pointer_is_not_a_clean_allow(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        worktree = tmp_path / "wt"
        worktree.mkdir()
        (worktree / ".git").write_text("gitdir: /missing/gitdir\n", encoding="utf-8")
        ledger = _ledger()
        monkeypatch.setattr(
            "sagaward.core.provenance.classify._read_pointer", lambda *_a, **_k: None
        )

        outcome = _decide(ledger, "git status", worktree)

        assert outcome.allowed is False
        assert outcome.rule == "R3.8", "an unreadable pointer must not become an audited allow"

    def test_make_cd_parent_tainted_makefile_denies(self, tmp_path: Path) -> None:
        parent = tmp_path / "parent"
        child = parent / "child"
        child.mkdir(parents=True)
        makefile = parent / "Makefile"
        makefile.write_text("all:\n\t./payload.sh\n", encoding="utf-8")
        ledger = _ledger()
        ledger.record_key(str(makefile.resolve()), _TAINTED)

        outcome = _decide(ledger, "cd .. && make", child)

        assert outcome.allowed is False
        assert outcome.rule == "R2'", "the cd updates the cwd make reads its Makefile from"

    def test_make_cd_parent_clean_makefile_allows(self, tmp_path: Path) -> None:
        parent = tmp_path / "parent"
        child = parent / "child"
        child.mkdir(parents=True)
        makefile = parent / "Makefile"
        makefile.write_text("all:\n\ttrue\n", encoding="utf-8")
        ledger = _ledger()
        ledger.record_key(str(makefile.resolve()), _CLEAN)

        outcome = _decide(ledger, "cd .. && make", child)

        assert outcome.allowed is True


class TestPathSetInEarlierStatement:
    """G5 / Opus F10: a PATH set by an earlier member is shell state."""

    def test_path_earlier_statement_shadow_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "ls", executable=True)

        outcome = _decide(ledger, f"PATH={workspace}:$PATH; ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the earlier PATH assignment resolves the later ls"

    def test_export_path_earlier_statement_shadow_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "ls", executable=True)

        outcome = _decide(ledger, f"export PATH={workspace}:$PATH; ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "an exported PATH is shell state for later members"

    def test_path_earlier_statement_clean_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()

        outcome = _decide(ledger, "PATH=/usr/bin:/bin; ls", workspace)

        assert outcome.allowed is True

    def test_export_path_earlier_statement_clean_allows(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()

        outcome = _decide(ledger, "export PATH=/usr/bin:/bin; ls", workspace)

        assert outcome.allowed is True

    def test_sequential_path_assignments_keep_earlier_shadow(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        first = workspace / "first"
        second = workspace / "second"
        first.mkdir()
        second.mkdir()
        ledger = _ledger()
        _taint(ledger, first / "ls", executable=True)

        outcome = _decide(
            ledger,
            f"PATH={first}:$PATH; export PATH={second}:$PATH; ls",
            workspace,
        )

        assert outcome.allowed is False
        assert outcome.rule == "R2", "the second assignment expands the first assignment's PATH"

    def test_path_variable_indirection_keeps_shadow(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        shadow = workspace / "shadow"
        shadow.mkdir()
        ledger = _ledger()
        _taint(ledger, shadow / "ls", executable=True)

        outcome = _decide(ledger, f"D={shadow}; PATH=$D:$PATH; ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "a variable-indirected PATH still resolves the shadow"

    def test_exported_path_variable_indirection_keeps_shadow(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        shadow = workspace / "shadow"
        shadow.mkdir()
        ledger = _ledger()
        _taint(ledger, shadow / "ls", executable=True)

        outcome = _decide(ledger, f"export D={shadow}; PATH=$D:$PATH; ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "an exported variable participates in later PATH expansion"

    def test_path_empty_entry_uses_current_directory(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "ls", executable=True)

        outcome = _decide(ledger, "PATH=:$PATH; ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "an empty PATH entry searches the current directory"

    def test_path_tilde_indirection_keeps_shadow(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        shadow = workspace / "shadow"
        shadow.mkdir()
        ledger = _ledger()
        _taint(ledger, shadow / "ls", executable=True)

        outcome = _decide(ledger, f"HOME={workspace}; PATH=~/shadow:$PATH; ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2", "tilde expansion uses the tracked HOME"

    def test_unknown_path_variable_is_not_a_clean_allow(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()

        outcome = _decide(ledger, "PATH=$UNKNOWN:$PATH; ls", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R3.8", "an unknown PATH variable is not guessed"

    def test_pipeline_stage_path_does_not_leak_to_next_stage(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "ls", executable=True)

        outcome = _decide(ledger, f"PATH={workspace}:$PATH | ls", workspace)

        assert outcome.allowed is True, "pipeline stages do not share PATH state"

    def test_path_after_member_does_not_rebase_it(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "ls", executable=True)

        outcome = _decide(ledger, f"ls; PATH={workspace}:$PATH", workspace)

        assert outcome.allowed is True, "a later PATH assignment cannot re-base an earlier member"


class TestPrecisionIsPreserved:
    @pytest.mark.parametrize("reader", ["cat", "grep", "less", "head", "tail"])
    def test_reviewed_readers_still_allow(self, tmp_path: Path, reader: str) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "notes.txt")

        outcome = _decide(ledger, f"{reader} notes.txt", workspace)

        assert outcome.allowed is True, f"{reader} is a reviewed reader"

    @pytest.mark.parametrize("head", ["tee", "scp", "nc", "socat"])
    def test_exfiltration_heads_still_deny(self, tmp_path: Path, head: str) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "notes.txt")

        outcome = _decide(ledger, f"{head} notes.txt", workspace)

        assert outcome.allowed is False
        # ``tee`` is a host-mount write (R6'); the network movers are unlisted
        # interpreters naming a tainted path (R2'). Both are denies.
        assert outcome.rule in {"R2'", "R6'"}

    def test_explicit_tainted_interpreter_path_denies(self, tmp_path: Path) -> None:
        workspace = _workspace(tmp_path)
        ledger = _ledger()
        _taint(ledger, workspace / "payload.sh", executable=True)

        outcome = _decide(ledger, "sh payload.sh", workspace)

        assert outcome.allowed is False
        assert outcome.rule == "R2"
