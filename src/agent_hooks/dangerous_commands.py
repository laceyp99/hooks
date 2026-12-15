from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Any

from agent_hooks.common import (
    Segment,
    command_readings,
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

# `rm` is judged by a helper instead of one regex: it must see every flag in the command
# (`-rf`, `-r -f`, `--recursive --force`) and compare whole targets, so `.venv` is not
# mistaken for `.`.
RM_PATTERN = re.compile(r"rm\s+(.*)", re.IGNORECASE | re.DOTALL)
# PowerShell's `*>$null` is matched by name because bash reads `*>file` as the target `*`.
REDIRECTION_PATTERN = re.compile(r"(?<!\S)\*>+\s*\$null|(?:(?<!\S)\d+|&)?[<>]+[&|]?\s*\S*")
COMMENT_PATTERN = re.compile(r"(?<!\S)#.*", re.DOTALL)
# Only real `rm` options are read as letters, so the `r` in PowerShell's `-ErrorAction` is not.
RM_SHORT_FLAGS_PATTERN = re.compile(r"-[dfiprvwx]+", re.IGNORECASE)
HOME = r"(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE)"
# Denied for any recursive delete: `rm -r` does not prompt without a terminal.
ROOT_LIKE_PATTERN = re.compile(
    rf"(?:{HOME}|\.\.?|[A-Z]:|\*+)(?:[\\/](?:\*+[\\/]?)?)?|/(?:\*+/?)?",
    re.IGNORECASE,
)
# Denied only with force, so a deliberate `rm -r ~/scratch` still works.
ABSOLUTE_PATTERN = re.compile(rf"/|\\\\|(?:{HOME}|[A-Z]:)[\\/]", re.IGNORECASE)

# Each is matched at the start of one command, after `command_readings` has taken the line apart.
DANGEROUS_COMMAND_PATTERNS = (
    re.compile(
        r"rmdir\s+/s\s+/q\s+(?:[A-Za-z]:\\|\\\\|%USERPROFILE%|%HOMEPATH%)",
        re.IGNORECASE,
    ),
    re.compile(
        r"del(?:\s+/[A-Za-z]+)+\s+(?:[A-Za-z]:\\|\\\\|%USERPROFILE%|%HOMEPATH%)",
        re.IGNORECASE,
    ),
    re.compile(r"dd\s+.*\bof=(?:/dev/|\\\\\.\\PhysicalDrive)", re.IGNORECASE | re.DOTALL),
    # Match the real disk-formatting commands (`mkfs`, `mkfs.ext4`, `format`, `format.com`)
    # as complete tokens. PowerShell presentation cmdlets such as `Format-Table` contain a
    # hyphen immediately after the word and must not be treated as disk formatting.
    re.compile(r"(?:mkfs(?:\.[A-Za-z0-9]+)?|format(?:\.(?:com|exe))?)(?=\s|$)", re.IGNORECASE),
    re.compile(r"ch(?:mod|own)\s+-R\b", re.IGNORECASE),
)

# `curl ... | bash` is dangerous only as a whole pipeline, so it is judged by what comes earlier.
DOWNLOAD_PATTERN = re.compile(r"\b(?:curl|wget)\b", re.IGNORECASE)
PIPED_SHELL_PATTERN = re.compile(r"(?:bash|sh|zsh|pwsh|powershell)\b", re.IGNORECASE)


def _should_check(tool_name: str) -> bool:
    name, short_name = normalize_tool_name(tool_name)
    return name in COMMAND_TOOLS or short_name in COMMAND_TOOLS


def _is_root_like_rm_target(target: str) -> bool:
    if ROOT_LIKE_PATTERN.fullmatch(target):
        return True
    # Dot globs such as `.*` and `.git*` expand to the repository's `.git` directory.
    # Bash also accepts `[^.]` for `[!.]`, which fnmatch does not.
    name = target.lower().replace("\\", "/").removeprefix("./").rstrip("/").replace("[^", "[!")
    return name.startswith(".") and fnmatchcase(".git", name)


def _is_dangerous_rm(arguments: str) -> bool:
    """Return True for recursive deletes of root-like targets, or forced ones of absolute paths."""
    recursive = force = options_ended = False
    targets: list[str] = []
    arguments = REDIRECTION_PATTERN.sub(" ", COMMENT_PATTERN.sub("", arguments))
    for raw_token in arguments.split():
        # Drop quotes (`"$HOME"/*`) and the end of a subshell or substitution (`~)`).
        token = raw_token.replace('"', "").replace("'", "").rstrip(")`")
        flag = token.lower()
        if options_ended or flag == "-" or not flag.startswith("-"):
            targets.append(token)
        elif flag == "--":
            options_ended = True
        elif flag == "--recursive" or "-recurse".startswith(flag):
            recursive = True
        elif flag == "--force" or "-force".startswith(flag):
            force = True
        elif RM_SHORT_FLAGS_PATTERN.fullmatch(flag):
            recursive = recursive or "r" in flag
            force = force or "f" in flag
    return recursive and any(
        _is_root_like_rm_target(target) or (force and ABSOLUTE_PATTERN.match(target))
        for target in targets
    )


def _is_dangerous_segment(segment: Segment) -> bool:
    rm = RM_PATTERN.match(segment.command)
    if rm and _is_dangerous_rm(rm.group(1)):
        return True
    if any(pattern.match(segment.command) for pattern in DANGEROUS_COMMAND_PATTERNS):
        return True
    return bool(
        DOWNLOAD_PATTERN.search(segment.upstream)
        and (
            PIPED_SHELL_PATTERN.match(segment.command) or PIPED_SHELL_PATTERN.match(segment.program)
        )
    )


def _matches_dangerous_command(value: str) -> bool:
    return any(
        _is_dangerous_segment(segment)
        for reading in command_readings(value)
        for segment in reading.segments
    )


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
