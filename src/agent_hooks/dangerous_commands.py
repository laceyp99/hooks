from __future__ import annotations

import re
from typing import Any

from agent_hooks.common import (
    emit_response,
    iter_command_strings,
    load_stdin_payload,
    normalize_tool_name,
)
from agent_hooks.security import _matches_protected_git_mutation_command

COMMAND_TOOLS = {
    "bash",
    "command_execution",
    "powershell",
    "pwsh",
    "shell",
    "shell_command",
    "run_command",
}

# `rm` is judged by a helper instead of one regex: it must see every flag in the segment
# (`-rf`, `-r -f`, `--recursive --force`) and compare whole target tokens, so `.venv`
# or `~/scratch` are not mistaken for `.` or `~`. Redirections (`> /dev/null`, `2>log`) are
# not targets, and PowerShell names (`-Force`, `-Recurse`) are read as words, not letters.
RM_SEGMENT_PATTERN = re.compile(r"(?:^|[;&|\r\n])\s*(?:sudo\s+)?rm\s+([^;&|\r\n]*)", re.IGNORECASE)
ROOT_LIKE_RM_TARGETS = frozenset(
    {
        *("/", "/*", "~", "~/", "~/*"),
        *("$HOME", "$HOME/", "$HOME/*", "${HOME}", "${HOME}/", "${HOME}/*"),
        *(".", "./", "./*", "..", "../", "../*", "*"),
    }
)
DRIVE_PATH_PATTERN = re.compile(r"^[A-Za-z]:[\\/]")
REDIRECTION_PATTERN = re.compile(r"^(?:\d*|&)(?:>>?|<)(.*)$")

DANGEROUS_COMMAND_PATTERNS = (
    re.compile(
        r"(^|[;&|\r\n])\s*rmdir\s+/s\s+/q\s+(?:[A-Za-z]:\\|\\\\|%USERPROFILE%|%HOMEPATH%)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(^|[;&|\r\n])\s*del(?:\s+/[A-Za-z]+)+\s+(?:[A-Za-z]:\\|\\\\|%USERPROFILE%|%HOMEPATH%)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(^|[;&|\r\n])\s*(?:sudo\s+)?dd\s+.*\bof=(?:/dev/|\\\\\.\\PhysicalDrive)",
        re.IGNORECASE,
    ),
    # Match the real disk-formatting commands (`mkfs`, `mkfs.ext4`, `format`, `format.com`)
    # as complete tokens. PowerShell presentation cmdlets such as `Format-Table` contain a
    # hyphen immediately after the word and must not be treated as disk formatting.
    re.compile(
        r"(^|[;&|\r\n])\s*(?:sudo\s+)?(?:mkfs(?:\.[A-Za-z0-9]+)?|format(?:\.(?:com|exe))?)"
        r"(?=\s|[;&|\r\n]|$)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|pwsh|powershell)\b",
        re.IGNORECASE,
    ),
    re.compile(r"(^|[;&|\r\n])\s*(?:sudo\s+)?ch(?:mod|own)\s+-R\b", re.IGNORECASE),
)


def _should_check(tool_name: str) -> bool:
    name, short_name = normalize_tool_name(tool_name)
    return name in COMMAND_TOOLS or short_name in COMMAND_TOOLS


def _normalize_command(value: str) -> str:
    return "\n".join(" ".join(line.split()) for line in value.strip().splitlines())


def _is_root_like_rm_target(target: str) -> bool:
    return (
        target in ROOT_LIKE_RM_TARGETS
        or target.startswith("/")
        or bool(DRIVE_PATH_PATTERN.match(target))
    )


def _is_forceful_recursive_rm(arguments: str) -> bool:
    """Return True for an `rm` argument list with recursive and force flags and a root-like or absolute target."""
    recursive = force = False
    targets: list[str] = []
    options_ended = False
    tokens = iter(arguments.split())
    for raw_token in tokens:
        token = raw_token.strip("'\"")
        redirection = REDIRECTION_PATTERN.match(token)
        if redirection:
            if not redirection.group(1):
                next(tokens, None)  # the redirect target is the following token
        elif options_ended or not token.startswith("-") or token == "-":
            targets.append(token)
        elif token == "--":
            options_ended = True
        elif token.startswith("--"):
            recursive = recursive or token.lower() == "--recursive"
            force = force or token.lower() == "--force"
        elif len(token) > 2 and "recurse".startswith(token[1:].lower()):
            recursive = True
        elif len(token) > 2 and "force".startswith(token[1:].lower()):
            force = True
        else:
            letters = token[1:].lower()
            recursive = recursive or "r" in letters
            force = force or "f" in letters
    return recursive and force and any(_is_root_like_rm_target(target) for target in targets)


def _matches_dangerous_command(value: str) -> bool:
    normalized = _normalize_command(value)
    if not normalized:
        return False

    if any(
        _is_forceful_recursive_rm(match.group(1))
        for match in RM_SEGMENT_PATTERN.finditer(normalized)
    ):
        return True
    return any(pattern.search(normalized) for pattern in DANGEROUS_COMMAND_PATTERNS)


def _is_blocked_command(value: str) -> bool:
    return _matches_dangerous_command(value) or _matches_protected_git_mutation_command(value)


def _find_dangerous_command(value: Any) -> str | None:
    """Return the first executable command string in the payload that must be blocked.

    Only command fields (``command``, ``cmd``, ``script``, ``raw``) are inspected. Other strings
    in the payload are inert data and are never treated as executable intent. An argv list is
    checked as one space-joined command line first, then element by element, so the reported
    command is the joined line when the list as a whole is what matches.
    """
    for command in iter_command_strings(value):
        if _is_blocked_command(command):
            return command

    return None


def _block_response(command: str) -> dict[str, Any]:
    return {
        "systemMessage": "Human must review dangerous shell commands manually.",
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"Human must review dangerous shell commands manually; blocked command: {command}"
            ),
        },
    }


def evaluate(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Return the PreToolUse deny response for ``payload``, or None to allow the call."""
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    if not _should_check(tool_name):
        return None

    tool_input = payload.get("tool_input") or payload.get("toolArgs") or {}
    blocked_command = _find_dangerous_command(tool_input)
    if blocked_command:
        return _block_response(blocked_command)

    return None


def main() -> int:
    """Run these rules alone as a hook. The installed entry point is ``agent_hooks.dispatch``."""
    emit_response(evaluate(load_stdin_payload()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
