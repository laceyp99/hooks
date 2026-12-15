from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Iterator
from functools import lru_cache
from itertools import pairwise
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

# Programs that hand quoted text to a shell without naming one. Launchers such as ``sudo -u`` or
# ``xargs`` need no entry, because the interpreter they start is on the command line.
COMMAND_WRAPPERS = frozenset(
    {"eval", "iex", "invoke-expression", "ssh", "su", "trap", "watch", "wsl"}
)

# What can sit in front of the program name: a keyword, ``sudo``, or an assignment. A value that
# holds ``$(...)`` is skipped whole, so its words are not read as this command's program.
COMMAND_PREFIX_RE = re.compile(
    r"""\s*(?:
        (?:if|then|elif|else|while|until|do|time|return|!)(?=\s)
        | (?:\S*[\\/])?sudo(?:\.exe)?(?=\s)
        | \w+\+?=(?:"[^"]*"|'[^']*'|\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|\$(?!\()|[^\s"'`$])*(?=\s)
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
# What follows ``"build\"`` when the quote closes the string, as PowerShell reads it.
COMMAND_END_RE = re.compile(r"[ \t]*(?:[;&|)\n]|\Z)|[ \t]+\}")
QUOTED_TEXT_RE = re.compile(r"\"[^\"]*\"|'[^']*'")


class Segment(NamedTuple):
    """One command a shell would run."""

    # The source text, including any nested ``( )``, ``{ }``, or ``$( )``. Comments, line
    # continuations, and heredoc bodies are blanked out.
    text: str
    # Files that ``>`` or ``>>`` write to, quotes included.
    redirect_targets: tuple[str, ...]
    # Everything earlier in the same pipeline, so ``curl x | bash`` can be judged as a whole.
    upstream: str
    # How many subshells enclose it, because a ``cd`` inside ``( )`` ends with the subshell.
    subshell: int


class _Frame:
    """An open ``(``, ``{``, backtick, or double quote while scanning a command."""

    # A plain class because importing ``dataclasses`` slows every hook call by several ms.
    def __init__(self, closer: str, start: int, *, quoted: bool = False, inherited: str = ""):
        self.closer = closer
        self.start = self.segment_start = self.pipeline_start = start
        self.quoted = quoted
        # Pipeline text inherited from the enclosing command.
        self.inherited = inherited
        # True for ``$(`` and ``${``, which can sit in the middle of a word.
        self.expansion = False
        # Whether the open pipeline has a command yet, and whether one of them runs text.
        self.in_pipeline = self.runs_text = False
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


def _runs_text(text: str) -> bool:
    """Return True when a segment may run its quoted text or standard input as code."""
    words = command_words(text)
    program = normalize_program(words[0]) if words else ""
    if program in INTERPRETER_COMMANDS or program in COMMAND_WRAPPERS:
        return True

    # ``sudo -u root bash -c "..."``: an interpreter and its option, behind any launcher.
    words = QUOTED_TEXT_RE.sub(" '' ", text).split()
    return any(
        normalize_program(word) in INTERPRETER_COMMANDS and option.lower().startswith(("-", "/c"))
        for word, option in pairwise(words)
    )


def split_command(command: str) -> tuple[Segment, ...]:
    """Split a command line into every command a shell would run, under every reading of it."""
    return tuple(segment for reading in command_readings(command) for segment in reading)


@lru_cache(maxsize=32)
def command_readings(command: str) -> tuple[tuple[Segment, ...], ...]:
    """Split a command line into the commands a shell would run, nested ones included.

    Quoted text is data, except for ``$(...)`` in double quotes, which still runs. The payload
    does not say which shell will run the command, and bash and PowerShell disagree on two things:
    a backtick substitutes in one and escapes in the other, and ``"build\\"`` is a whole string
    only in PowerShell. A command with either is split both ways, giving two readings.

    Two kinds of text are split at separators only, without regard to quotes: heredoc bodies, and
    pipelines that run an interpreter or wrapper, whose quoted text is often code.
    """
    command = command.replace("\r\n", "\n").replace("\r", "\n")
    readings = [tuple(_scan(command, powershell=False))]
    if "`" in command or '\\"' in command:
        readings.append(tuple(_scan(command, powershell=True)))
    return tuple(readings)


def _scan(
    command: str,
    *,
    powershell: bool,
    plain: bool = False,
    quoted: bool = False,
    subshell: int = 0,
) -> list[Segment]:
    """Scan ``command`` once. ``plain`` ignores quotes and nesting; ``quoted`` starts in a string.

    Open constructs are kept on an explicit stack, so deep nesting cannot exhaust Python's own.
    """
    chars = list(command)
    segments: list[Segment] = []
    frames = [_Frame(closer="", start=0, quoted=quoted)]
    heredocs: list[re.Match[str]] = []
    expansion_end = -1

    def subshell_depth() -> int:
        return subshell + sum(frame.closer in (")", "`") for frame in frames)

    def split_plainly(text: str) -> None:
        segments.extend(_scan(text, powershell=True, plain=True, subshell=subshell_depth()))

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
                    subshell_depth(),
                )
            )
            frame.in_pipeline = True
            frame.runs_text = frame.runs_text or _runs_text(text)

        frame.segment_start = next_start
        frame.redirects = []
        if piped:
            return

        if frame.runs_text and not plain:
            split_plainly("".join(chars[frame.pipeline_start : end]))
        frame.pipeline_start = next_start
        frame.in_pipeline = frame.runs_text = False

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
                segments.extend(
                    _scan(body, powershell=powershell, quoted=True, subshell=subshell_depth())
                )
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
            if frame.expansion:
                expansion_end = index
        elif not plain and char == "$" and following == "(":
            open_frame(")", index + 2)
            frames[-1].expansion = True
            index += 2
        elif not plain and char == "`" and not powershell:
            open_frame("`", index + 1)
            index += 1
        elif frame.quoted:
            # A backslash before ``"`` may instead end a path, and then it escapes nothing.
            ends_path = (
                powershell and following == '"' and COMMAND_END_RE.match(command, index + 2)
            ) or WINDOWS_PATH_START_RE.match(command, frame.start)
            index += 2 if char == "`" or (char == "\\" and not ends_path) else 1
        elif following == "\n" and (char == "`" or (char == "\\" and after_space)):
            blank(index, index + 2)
            index += 2
        elif (
            char == "#"
            and (after_space or chars[index - 1] in ";&|(){}")
            and index != expansion_end  # ``${a}#b`` is one word
        ):
            end = command.find("\n", index)
            end = len(command) if end == -1 else end
            blank(index, end)
            index = end
        elif char == ">":
            index += 2 if following and following in ">&|" else 1
            # ``2>&1`` and ``2>&-`` name a stream, not a file.
            if following != "&" or command[index : index + 1] not in set("0123456789-"):
                frame.redirects.append(index)
        elif (char == "&" and following == ">") or (char == "<" and following == "&"):
            index += 1 if char == "&" else 2
        elif char == "\n":
            resume = skip_heredoc_bodies(index) if heredocs else index
            # A line that ends in ``|`` carries its pipeline on to the next one.
            blank_line = not "".join(chars[frame.segment_start : index]).strip()
            end_segment(index, resume + 1, piped=frame.in_pipeline and blank_line)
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
            frames[-1].expansion = True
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
