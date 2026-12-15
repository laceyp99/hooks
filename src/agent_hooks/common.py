from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Iterator
from functools import lru_cache
from pathlib import PurePath
from typing import Any, NamedTuple

PATH_TOKEN_RE = re.compile(r"[^\s\"'`;&|<>]+")

# Payload fields that name a file the tool is about to read, write, move, or delete.
FILE_TARGET_FIELD_NAMES = frozenset(
    {
        "destination",
        "destination_path",
        "dst",
        "file",
        "file_path",
        "filepath",
        "filename",
        "new_path",
        "notebook_path",
        "old_path",
        "path",
        "paths",
        "source",
        "source_path",
        "src",
        "target",
        "target_path",
    }
)

# Payload fields that carry an executable shell command.
COMMAND_FIELD_NAMES = frozenset(
    {
        "cmd",
        "command",
        "raw",
        "script",
    }
)

# Payload fields that carry an apply_patch style document. Only the file headers inside the
# patch name real targets; the patch body is inert data.
PATCH_FIELD_NAMES = frozenset({"patch"})

# Codex sends its apply_patch document in the ``command`` field rather than ``patch``, so the
# field name alone cannot identify a patch. Any string opening with this marker is one.
PATCH_DOCUMENT_PREFIX = "*** Begin Patch"

PATCH_TARGET_RE = re.compile(
    r"^\*{3} (?:Add|Delete|Update) File:\s*(.+?)\s*$|^\*{3} Move to:\s*(.+?)\s*$",
    re.MULTILINE,
)


def _read_stdin_text() -> str:
    """Read the hook payload from stdin as text, tolerating a leading byte order mark.

    Reading the binary buffer first and decoding with ``utf-8-sig`` means a BOM is consumed
    rather than left in front of the JSON. PowerShell prepends one when a string is piped into a
    native program, and ``json`` rejects it, so without this the payload parses as empty and
    every guard silently allows the action. Text streams without a ``buffer`` (a test's
    ``StringIO``) fall back to a decoded read, where a BOM arrives as ``\\ufeff``.
    """
    stdin_buffer = getattr(sys.stdin, "buffer", None)
    if stdin_buffer is not None:
        try:
            raw = stdin_buffer.read()
        except (OSError, ValueError):
            raw = None

        if isinstance(raw, bytes):
            return raw.decode("utf-8-sig", errors="replace")
        if isinstance(raw, str):
            return raw.lstrip("﻿")

    data = sys.stdin.read()
    if isinstance(data, bytes):
        return data.decode("utf-8-sig", errors="replace")
    return data.lstrip("﻿")


def load_stdin_payload() -> dict[str, Any]:
    """Return the hook payload, or an empty mapping when stdin cannot be understood.

    An unreadable payload still allows the action: a hook that cannot see the tool call has no
    grounds to deny it, and failing closed would break every session the moment a host changed
    its wire format. The warning on stderr keeps that decision visible in the host's debug log
    instead of silent.
    """
    text = _read_stdin_text()
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, UnicodeDecodeError):
        sys.stderr.write(
            "agent-hooks: could not parse the hook payload on stdin; allowing the tool call "
            "unchecked. This hook enforced nothing for this call.\n"
        )
        return {}
    return payload if isinstance(payload, dict) else {}


def emit_response(response: dict[str, Any] | None) -> None:
    """Write a hook response to stdout as one JSON line. None means allow and prints nothing.

    Every harness and bridge reads the decision from stdout, and an empty stdout means allow, so
    a hook that has nothing to say must stay silent.
    """
    if response is None:
        return
    json.dump(response, sys.stdout)
    sys.stdout.write("\n")


def normalize_tool_name(tool_name: str) -> tuple[str, str]:
    name = tool_name.lower()
    return name, name.rsplit(".", 1)[-1]


def iter_strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for item in value.values():
            yield from iter_strings(item)
        return

    if isinstance(value, list):
        for item in value:
            yield from iter_strings(item)
        return

    if isinstance(value, str):
        yield value


def iter_string_tokens(value: str) -> Iterator[str]:
    normalized = value.strip().replace("\\", "/")
    if not normalized:
        return

    tokens = PATH_TOKEN_RE.findall(normalized)
    if tokens:
        yield from tokens
    else:
        yield normalized


def is_patch_document(value: Any) -> bool:
    """Return True when ``value`` is an apply_patch document, whatever field carries it."""
    return isinstance(value, str) and value.lstrip().startswith(PATCH_DOCUMENT_PREFIX)


def iter_patch_targets(patch: str) -> Iterator[str]:
    for match in PATCH_TARGET_RE.finditer(patch):
        target = match.group(1) or match.group(2)
        if target:
            yield target


def iter_field_strings(
    value: Any,
    field_names: frozenset[str] | set[str],
    *,
    include_patch_targets: bool = True,
    selected: bool = False,
) -> Iterator[str]:
    """Yield strings that live under the selected payload fields.

    Only dictionary keys in ``field_names`` (case-insensitive) are inspected. Strings nested in
    lists or dictionaries beneath a selected key are yielded, while everything else is ignored so
    that inert data such as documentation, metadata, or patch bodies cannot masquerade as a
    command or file target. Patch documents contribute only their file headers, and are
    recognized by their opening marker under any key so Codex's ``command``-carried apply_patch
    payload is narrowed the same way a ``patch`` field is.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            normalized_key = str(key).lower()
            if include_patch_targets and (
                normalized_key in PATCH_FIELD_NAMES or is_patch_document(item)
            ):
                if isinstance(item, str):
                    yield from iter_patch_targets(item)
                continue

            if selected or normalized_key in field_names:
                yield from iter_field_strings(
                    item,
                    field_names,
                    include_patch_targets=include_patch_targets,
                    selected=True,
                )
        return

    if isinstance(value, list):
        if selected:
            for item in value:
                yield from iter_field_strings(
                    item,
                    field_names,
                    include_patch_targets=include_patch_targets,
                    selected=True,
                )
        return

    if selected and isinstance(value, str):
        yield value


def _iter_command_values(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        if not is_patch_document(value):
            yield value
        return

    if isinstance(value, dict):
        for item in value.values():
            yield from _iter_command_values(item)


def iter_command_strings(value: Any) -> Iterator[str]:
    """Yield executable command strings found under command fields.

    Only strings count. Every host checked sends a command field as one string: Claude Code's
    Bash and PowerShell tools, and Codex, which routes its shell tool through
    ``powershell.exe -Command '<string>'`` and reports the tool as ``Bash``. Nothing joins a
    list into a command line, because no host was found that emits an argv vector.

    An apply_patch document is data rather than a command line, so it is skipped here and
    inspected through its file headers instead.
    """
    if isinstance(value, str):
        yield value
        return

    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in COMMAND_FIELD_NAMES:
                yield from _iter_command_values(item)


def first_matching_string(value: Any, predicate: Callable[[str], bool]) -> str | None:
    for item in iter_strings(value):
        if predicate(item):
            return item

        for token in iter_string_tokens(item):
            if predicate(token):
                return token

    return None


# Shells and interpreters, whose arguments or standard input hold another command line.
INTERPRETER_COMMANDS = frozenset(
    {
        "bash",
        "bun",
        "cmd",
        "dash",
        "deno",
        "fish",
        "irb",
        "ksh",
        "node",
        "perl",
        "php",
        "powershell",
        "pwsh",
        "py",
        "python",
        "python2",
        "python3",
        "ruby",
        "sh",
        "zsh",
    }
)

# Programs that hand quoted text to a shell without being one themselves.
COMMAND_WRAPPERS = frozenset(
    {
        "docker",
        "env",
        "eval",
        "iex",
        "invoke-expression",
        "nohup",
        "podman",
        "ssh",
        "su",
        "timeout",
        "watch",
        "wsl",
        "xargs",
    }
)

# What can sit in front of the program name: a keyword, ``sudo``, or an assignment. A value that
# holds ``$(...)`` is skipped whole, so its words are not read as this command's program.
COMMAND_PREFIX_RE = re.compile(
    r"""\s*(?:
        (?:if|then|elif|else|while|until|do|time|return|!)(?=\s)
        | (?:\S*[\\/])?sudo(?:\.exe)?(?=\s)
        | \w+\+?=(?:"[^"]*"|'[^']*'|\$\([^()]*\)|`[^`]*`|\$(?!\()|[^\s"'`$])*(?=\s)
        | [\w-]+\s+=(?!=)                       # PowerShell hashtable entry
        | (?:\[[\w.\[\],]+\]\s*)?               # PowerShell variable, with an optional cast
          \$[\w:.{}$]+(?:\[[^\]]*\])?(?:\s*,\s*\$[\w:.{}]+)*
          \s*(?:[-+*/%]|\?\?)?=(?!=)
    )\s*""",
    re.IGNORECASE | re.VERBOSE,
)
FIRST_WORD_RE = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")

HEREDOC_RE = re.compile(r"<<(-?)[ \t]*(\\|['\"]?)([\w.-]+)['\"]?")
ANSI_C_QUOTE_RE = re.compile(r"'(?:\\.|[^'\\])*'", re.DOTALL)
REDIRECT_TARGET_RE = re.compile(r"\s*(\"[^\"]*\"|'[^']*'|[^\s;&|<>]+)")
# A double-quoted string that opens like a Windows path. Its backslashes are separators, so the
# last one in ``"C:\dir\"`` does not escape the closing quote.
WINDOWS_PATH_START_RE = re.compile(r"[A-Za-z]:\\|\\\\|\.{1,2}\\|\$\w+:\w+\\")


class Segment(NamedTuple):
    """One command a shell would run."""

    # The source text, including any nested ``( )``, ``{ }``, or ``$( )``. Comments, line
    # continuations, and heredoc bodies are blanked out.
    text: str
    # Files that ``>`` or ``>>`` write to, quotes included.
    redirect_targets: tuple[str, ...]
    # Everything earlier in the same pipeline, so ``curl x | bash`` can be judged as a whole.
    upstream: str


class _Frame:
    """An open ``(``, ``{``, backtick, or double quote while scanning a command."""

    # A plain class because importing ``dataclasses`` slows every hook call by several ms.
    def __init__(self, closer: str, start: int, *, quoted: bool = False, inherited: str = ""):
        self.closer = closer
        self.start = self.segment_start = self.pipeline_start = start
        self.quoted = quoted
        # Pipeline text inherited from the enclosing command.
        self.inherited = inherited
        self.programs: list[str] = []
        self.redirects: list[int] = []


def normalize_program(token: str) -> str:
    """Return a program token lowercased, without quotes, directory, or ``.exe``."""
    stripped = token.strip("\"'")
    if not stripped:
        return ""
    return PurePath(stripped.replace("\\", "/")).name.lower().removesuffix(".exe")


def strip_command_prefix(text: str) -> str:
    """Drop the keywords, ``sudo``, and assignments in front of a segment's program."""
    position = 0
    while match := COMMAND_PREFIX_RE.match(text, position):
        position = match.end()
    return text[position:].strip()


def command_words(text: str) -> list[str]:
    """Return a segment's words, program first. A quoted first word is kept in one piece."""
    stripped = strip_command_prefix(text)
    match = FIRST_WORD_RE.match(stripped)
    if match is None:
        return []
    words = [match.group(), *stripped[match.end() :].split()]
    while words and not normalize_program(words[0]):
        words.pop(0)
    return words


@lru_cache(maxsize=32)
def split_command(command: str) -> tuple[Segment, ...]:
    """Split a command line into every command a shell would run, nested ones included.

    Quoted text is data, except for ``$(...)`` in double quotes, which still runs. The payload
    does not say which shell will run the command, and a backtick substitutes in bash but escapes
    in PowerShell, so a command with a backtick is split both ways.

    Two kinds of text are split at separators only, without regard to quotes: heredoc bodies, and
    pipelines that run an interpreter or wrapper, whose quoted text is often code.
    """
    command = command.replace("\r\n", "\n").replace("\r", "\n")
    segments = _scan(command, backtick_runs=True)
    if "`" in command:
        segments += _scan(command, backtick_runs=False)
    return tuple(segments)


def _scan(
    command: str, *, backtick_runs: bool, plain: bool = False, quoted: bool = False
) -> list[Segment]:
    """Scan ``command`` once. ``plain`` ignores quotes and nesting; ``quoted`` starts in a string.

    Open constructs are kept on an explicit stack, so deep nesting cannot exhaust Python's own.
    """
    chars = list(command)
    segments: list[Segment] = []
    frames = [_Frame(closer="", start=0, quoted=quoted)]
    heredocs: list[re.Match[str]] = []

    def split_plainly(text: str) -> None:
        segments.extend(_scan(text, backtick_runs=False, plain=True))

    def blank(start: int, end: int) -> None:
        chars[start:end] = " " * (end - start)

    def end_segment(end: int, next_start: int, *, piped: bool = False) -> None:
        frame = frames[-1]
        text = "".join(chars[frame.segment_start : end])
        if text.strip():
            targets = (
                REDIRECT_TARGET_RE.match(text, offset - frame.segment_start)
                for offset in frame.redirects
            )
            upstream = "".join(chars[frame.pipeline_start : frame.segment_start])
            segments.append(
                Segment(
                    text.strip(),
                    tuple(target.group(1) for target in targets if target),
                    frame.inherited + upstream,
                )
            )
            words = command_words(text)
            frame.programs.append(normalize_program(words[0]) if words else "")

        frame.segment_start = next_start
        frame.redirects = []
        if piped:
            return

        if not plain and any(
            program in INTERPRETER_COMMANDS or program in COMMAND_WRAPPERS
            for program in frame.programs
        ):
            split_plainly("".join(chars[frame.pipeline_start : end]))
        frame.pipeline_start = next_start
        frame.programs = []

    def open_frame(closer: str, start: int, *, quoted: bool = False) -> None:
        parent = frames[-1]
        inherited = parent.inherited + "".join(chars[parent.pipeline_start : parent.segment_start])
        frames.append(_Frame(closer, start, quoted=quoted, inherited=inherited))

    def skip_heredoc_bodies(newline: int) -> int:
        """Split the bodies that start after ``newline`` and return where scanning resumes."""
        position = newline
        for heredoc in heredocs:
            indent = r"\t*" if heredoc.group(1) else ""
            terminator = re.compile(rf"^{indent}{re.escape(heredoc.group(3))}$", re.MULTILINE)
            match = terminator.search(command, position + 1)
            if match is None:
                continue
            body = command[position + 1 : match.start()]
            split_plainly(body)
            if not heredoc.group(2):
                segments.extend(_scan(body, backtick_runs=backtick_runs, quoted=True))
            blank(position, match.end())
            position = match.end()
        heredocs.clear()
        return position

    index = 0
    while index < len(chars):
        frame = frames[-1]
        char = chars[index]
        following = command[index + 1 : index + 2]
        after_space = index == 0 or chars[index - 1].isspace()

        if frame.closer and command.startswith(frame.closer, index):
            if not frame.quoted:
                end_segment(index, index)
            frames.pop()
            index += len(frame.closer)
        elif not plain and char == "$" and following == "(":
            open_frame(")", index + 2)
            index += 2
        elif not plain and char == "`" and backtick_runs:
            open_frame("`", index + 1)
            index += 1
        elif frame.quoted:
            escapes = char == "`" or (
                char == "\\" and not WINDOWS_PATH_START_RE.match(command, frame.start)
            )
            index += 2 if escapes else 1
        elif following == "\n" and (char == "`" or (char == "\\" and after_space)):
            blank(index, index + 2)
            index += 2
        elif char == "#" and (after_space or chars[index - 1] in ";&|(){}"):
            end = command.find("\n", index)
            end = len(command) if end == -1 else end
            blank(index, end)
            index = end
        elif char == ">":
            index += 2 if following and following in ">&|" else 1
            frame.redirects.append(index)
        elif (char == "&" and following == ">") or (char == "<" and following == "&"):
            index += 1 if char == "&" else 2
        elif char == "\n":
            resume = skip_heredoc_bodies(index) if heredocs else index
            # A line that ends in ``|`` carries its pipeline on to the next one.
            blank_line = not "".join(chars[frame.segment_start : index]).strip()
            end_segment(index, resume + 1, piped=bool(frame.programs) and blank_line)
            index = resume + 1
        elif char in ";&|":
            width = 2 if following == char or (char == "|" and following == "&") else 1
            end_segment(index, index + width, piped=char == "|" and following != "|")
            index += width
        elif plain:
            index += 1
        elif char == "\\":
            # A backslash is also a path separator, so it escapes only where a path cannot end.
            index += 2 if after_space or (following and following in "'\"\\") else 1
        elif char == "`":
            index += 2
        elif char == "'":
            end = _single_quote_end(command, index)
            index = index + 1 if end is None else end
        elif char == '"':
            here_string = command[max(index - 1, 0) : index + 2] == '@"\n'
            open_frame('\n"@' if here_string else '"', index + 1, quoted=True)
            index += 1
        elif char == "$" and following == "{":
            open_frame("}", index + 2, quoted=True)
            index += 2
        elif char in "({":
            open_frame(")" if char == "(" else "}", index + 1)
            index += 1
        elif char in ")}":
            # Unbalanced, as in a ``case`` pattern: a new command follows.
            end_segment(index, index + 1)
            index += 1
        elif command.startswith("<<<", index):
            index += 3
        elif heredoc := HEREDOC_RE.match(command, index):
            heredocs.append(heredoc)
            index = heredoc.end()
        else:
            index += 1

    while frames:
        frame = frames[-1]
        if not frame.quoted:
            end_segment(len(chars), len(chars))
        elif frame.closer:
            # The quote never closes, so it may not be a quote at all.
            split_plainly(command[frame.start :])
        frames.pop()

    return segments


def _single_quote_end(command: str, index: int) -> int | None:
    """Return where the text quoted by the ``'`` at ``index`` ends, or None if it never does."""
    previous = command[index - 1 : index] if index else ""
    if previous == "@" and command.startswith("'\n", index):
        # A PowerShell here-string ends only at ``'@`` on a line of its own.
        end = command.find("\n'@", index + 1)
        return None if end == -1 else end + 3
    if previous == "$":
        match = ANSI_C_QUOTE_RE.match(command, index)
        return match.end() if match else None
    end = command.find("'", index + 1)
    return None if end == -1 else end + 1
