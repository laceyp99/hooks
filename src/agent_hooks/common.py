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

# Commands that only search for, print, or record their quoted arguments. Quoted text is trusted to
# be data for these alone; any other program might run it, so there it is checked as code.
TEXT_COMMAND_RE = re.compile(
    r"""(?:
        rg | grep | egrep | fgrep | findstr | select-string | sls
        | echo | printf | write-output | write-host
        | git\s+(?:-C\s+\S+\s+)?(?:commit|grep|log|tag)
        | gh\s+(?:pr|issue|release)
        # Filters, which pass text along a pipeline without running or storing it.
        | cat | cut | head | jq | sort | tail | tr | uniq | wc
        | convertto-json | measure-object | out-host | out-null | out-string
        | select-object | sort-object
    )(?=\s|$)""",
    re.IGNORECASE | re.VERBOSE,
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
ASSIGNMENT_WORD_RE = re.compile(r"\w+=")
SUDO_PREFIX_RE = re.compile(r"\s*(?:sudo\s+)?", re.IGNORECASE)
FIRST_WORD_RE = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")

PLAIN_SEPARATOR_RE = re.compile(r"\|\||&&|\|&|;|\n|(?<!>)\||(?<![<>])&(?!>)")
LINE_CONTINUATION_RE = re.compile(r"(?:(?<=\s)\\|`)\n")
HEREDOC_RE = re.compile(r"<<(-?)[ \t]*(\\|['\"]?)([\w.-]+)['\"]?")
ANSI_C_QUOTE_RE = re.compile(r"'(?:\\.|[^'\\])*'", re.DOTALL)
# A redirect and the file it writes. ``2>&1`` and ``2>&-`` name a stream, so they do not match.
REDIRECT_RE = re.compile(
    r""">(?:>|\||&(?![\d-]))?\s*(
        (?:"[^"]*"|'[^']*'|\$\([^()]*\)|[^\s;&|<>"'])+
        | [^\s;&|<>]+                            # a quote cut in half by the plain split
    )""",
    re.VERBOSE,
)
# The output of a whole loop or ``if`` goes to a pipe or file, as in ``done | bash``.
COMPOUND_OUTPUT_RE = re.compile(r"\b(?:done|fi|esac)\b[^;\n]*[|>]")
NULL_DEVICES = frozenset({"/dev/null", "$null", "nul"})
# A double-quoted string that opens like a Windows path. Its backslashes are separators, so the
# last one in ``"C:\dir\"`` does not escape the closing quote.
WINDOWS_PATH_START_RE = re.compile(r"[A-Za-z]:\\|\\\\|\.{1,2}\\|\$\w+:\w+\\")


class Segment(NamedTuple):
    """One command a shell would run."""

    # The source text, including any nested ``( )``, ``{ }``, or ``$( )``.
    text: str
    # The text from the program name on, without keywords, ``sudo``, or assignments. The plain
    # split drops only ``sudo``: it also sees prose, such as a heredoc commit message, where a
    # line that starts with "If" or "Time" is not a command.
    command: str
    # The words of ``command``, program first.
    words: tuple[str, ...]
    # Files that ``>`` or ``>>`` write to, without quotes. The null device is left out.
    redirect_targets: tuple[str, ...]
    # Everything earlier in the same pipeline, so ``curl x | bash`` can be judged as a whole.
    upstream: str

    @property
    def program(self) -> str:
        return normalize_program(self.words[0]) if self.words else ""


class Reading(NamedTuple):
    """The commands found by one way of reading a command line."""

    segments: tuple[Segment, ...]
    # True for the split that ignores nesting and, unless it is known to be data, quoting.
    plain: bool


def normalize_program(token: str) -> str:
    """Return a program token lowercased, without quotes, directory, or ``.exe``."""
    stripped = token.strip("\"'")
    if not stripped:
        return ""
    return PurePath(stripped.replace("\\", "/")).name.lower().removesuffix(".exe")


def _split_nested_words(text: str) -> tuple[str, list[str]]:
    """Return a segment's text from its program on, and its words."""
    position = 0
    while match := COMMAND_PREFIX_RE.match(text, position):
        position = match.end()
    command = text[position:].strip()
    # A quoted first word is kept in one piece, so ``'cat .env'`` does not run ``cat``.
    first = FIRST_WORD_RE.match(command)
    words = [first.group(), *command[first.end() :].split()] if first else []
    while words and not normalize_program(words[0]):
        words.pop(0)
    return command, words


def _split_plain_words(text: str) -> tuple[str, list[str]]:
    """Do the same for text whose quotes may be cut in half, so they are not relied on."""
    words = text.split()
    while words and (
        ASSIGNMENT_WORD_RE.match(words[0]) or normalize_program(words[0]) in ("", "sudo")
    ):
        words.pop(0)
    return SUDO_PREFIX_RE.sub("", text, count=1).strip(), words


def _make_segment(text: str, targets: Iterator[str], upstream: str, *, plain: bool) -> Segment:
    command, words = _split_plain_words(text) if plain else _split_nested_words(text)
    files = (target.strip("\"'") for target in targets)
    return Segment(
        text.strip(),
        command,
        tuple(words),
        tuple(file for file in files if file.lower() not in NULL_DEVICES),
        upstream,
    )


@lru_cache(maxsize=32)
def command_readings(command: str) -> tuple[Reading, ...]:
    """Read a command line as the commands a shell would run. A rule should judge every reading.

    Which shell runs the command, and which programs run their arguments, is often unknown. So the
    line is always split plainly at separators, with quoted text hidden only where it is known to
    be data. The nested readings add the commands inside ``( )``, ``{ }``, ``$( )``, backticks, and
    keyword bodies. They can only find more, so a mistake in them does not hide a plain command.
    """
    command = command.replace("\r\n", "\n").replace("\r", "\n")
    nested = _NestedScan(command)
    readings = [Reading(tuple(nested.segments), plain=False)]
    if "`" in command:
        # A backtick substitutes in bash but escapes in PowerShell.
        readings.append(Reading(tuple(_NestedScan(command, powershell=True).segments), plain=False))

    chars = list(command)
    for start, end in nested.data_spans:
        chars[start:end] = "_" * (end - start)
    visible = "".join(chars)
    readings.append(Reading(tuple(_split_plainly(visible)), plain=True))
    joined = LINE_CONTINUATION_RE.sub("  ", visible)
    if joined != visible:
        readings.append(Reading(tuple(_split_plainly(joined)), plain=True))
    return tuple(readings)


def _split_plainly(text: str) -> Iterator[Segment]:
    """Split at separators alone, as if there were no quotes or nesting."""
    pipeline_start = start = 0
    while start <= len(text):
        separator = PLAIN_SEPARATOR_RE.search(text, start)
        end, following = separator.span() if separator else (len(text), len(text) + 1)
        piece = text[start:end]
        if piece.strip():
            targets = (match.group(1) for match in REDIRECT_RE.finditer(piece))
            yield _make_segment(piece, targets, text[pipeline_start:start], plain=True)

        kind = separator.group() if separator else ""
        # A line that ends in ``|`` carries its pipeline on to the next one.
        carries_on = kind == "\n" and not piece.strip() and start > pipeline_start
        if kind not in ("|", "|&") and not carries_on:
            pipeline_start = following
        start = following


class _Frame:
    """An open ``(``, ``{``, backtick, or double quote while scanning a command."""

    # A plain class because importing ``dataclasses`` slows every hook call by several ms.
    def __init__(self, closer: str, start: int, *, quoted: bool = False, inherited: str = ""):
        self.closer = closer
        self.start = self.segment_start = self.pipeline_start = start
        self.quoted = quoted
        # Pipeline text inherited from the enclosing command.
        self.inherited = inherited
        self.redirects: list[int] = []
        # Whether the open pipeline has a command yet, whether all of them only handle text, and
        # where its quoted strings are.
        self.in_pipeline = False
        self.only_text = True
        self.strings: list[tuple[int, int]] = []


class _NestedScan:
    """Find every command in a command line, nested ones included.

    Quoted text is data, except for ``$(...)`` in double quotes, which still runs. Open constructs
    are kept on an explicit stack, so deep nesting cannot exhaust Python's own.
    """

    def __init__(self, command: str, *, powershell: bool = False, quoted: bool = False) -> None:
        self.command = command
        self.powershell = powershell
        # The source with comments, line continuations, and heredoc bodies blanked out.
        self.chars = list(command)
        self.segments: list[Segment] = []
        # Quoted text that is certain to be data: see ``TEXT_COMMAND_RE``.
        self.data_spans: list[tuple[int, int]] = []
        # Where shells start to disagree about quoting. Nothing after it is certain.
        self.uncertain_from = len(command)
        self.frames = [_Frame(closer="", start=0, quoted=quoted)]
        self.heredocs: list[re.Match[str]] = []
        if COMPOUND_OUTPUT_RE.search(command):
            self._doubt(0)
        self._scan()
        self.data_spans = [span for span in self.data_spans if span[1] <= self.uncertain_from]

    def _text(self, start: int, end: int) -> str:
        return "".join(self.chars[start:end])

    def _blank(self, start: int, end: int) -> None:
        self.chars[start:end] = " " * (end - start)

    def _doubt(self, index: int) -> None:
        self.uncertain_from = min(self.uncertain_from, index)

    def _open(self, closer: str, start: int, *, quoted: bool = False) -> None:
        parent = self.frames[-1]
        inherited = parent.inherited + self._text(parent.pipeline_start, parent.segment_start)
        self.frames.append(_Frame(closer, start, quoted=quoted, inherited=inherited))

    def _end_segment(self, end: int, next_start: int, *, piped: bool = False) -> None:
        frame = self.frames[-1]
        text = self._text(frame.segment_start, end)
        if text.strip():
            matches = [
                REDIRECT_RE.match(text, offset - frame.segment_start) for offset in frame.redirects
            ]
            upstream = frame.inherited + self._text(frame.pipeline_start, frame.segment_start)
            targets = (match.group(1) for match in matches if match)
            segment = _make_segment(text, targets, upstream, plain=False)
            self.segments.append(segment)
            frame.in_pipeline = True
            # Text that is stored in a file, or sent to ``>(bash)``, may be run from there.
            stored = segment.redirect_targets or ">(" in text
            if stored or not TEXT_COMMAND_RE.match(segment.command):
                frame.only_text = False

        frame.segment_start = next_start
        frame.redirects = []
        if piped:
            return

        # Inside another command, such as ``eval "$(echo '...')"``, the text may still be run.
        if frame.only_text and len(self.frames) == 1:
            self.data_spans += frame.strings
        frame.pipeline_start = next_start
        frame.in_pipeline = False
        frame.only_text = True
        frame.strings = []

    def _skip_heredoc_bodies(self, newline: int) -> int:
        """Blank the bodies that start after ``newline`` and return where scanning resumes."""
        position = newline
        for heredoc in self.heredocs:
            indent = r"\t*" if heredoc.group(1) else ""
            terminator = re.compile(rf"^{indent}{re.escape(heredoc.group(3))}$", re.MULTILINE)
            match = terminator.search(self.command, position + 1)
            if match is None:
                self._doubt(newline)
                continue
            if not heredoc.group(2):
                # An unquoted delimiter leaves ``$(...)`` in the body running, as in a string.
                body = self.command[position + 1 : match.start()]
                scan = _NestedScan(body, powershell=self.powershell, quoted=True)
                self.segments += scan.segments
            self._blank(position, match.end())
            position = match.end()
        self.heredocs = []
        return position

    def _scan(self) -> None:
        index = 0
        while index < len(self.command):
            frame = self.frames[-1]
            if frame.closer and self.command.startswith(frame.closer, index):
                index = self._close(index)
            elif self.command.startswith("$(", index):
                self._open(")", index + 2)
                index += 2
            elif self.command[index] == "`":
                index = self._read_backtick(index)
            elif frame.quoted:
                index = self._read_quoted(index)
            else:
                index = self._read_code(index)

        while self.frames:
            frame = self.frames[-1]
            if frame.quoted:
                self._doubt(frame.start)
            else:
                self._end_segment(len(self.command), len(self.command))
            self.frames.pop()

    def _close(self, index: int) -> int:
        frame = self.frames[-1]
        if not frame.quoted:
            self._end_segment(index, index)
        self.frames.pop()
        if frame.closer in ('"', '\n"@'):
            self._add_string(frame.start, index)
        return index + len(frame.closer)

    def _add_string(self, start: int, end: int) -> None:
        # The plain split must still see a substitution, because it runs.
        if "$(" not in self.command[start:end]:
            self.frames[-1].strings.append((start, end))

    def _read_backtick(self, index: int) -> int:
        self._doubt(index)
        if not self.powershell:
            self._open("`", index + 1)
            return index + 1
        if self.command.startswith("\n", index + 1) and not self.frames[-1].quoted:
            self._blank(index, index + 2)
        return index + 2

    def _read_quoted(self, index: int) -> int:
        if self.command[index] != "\\":
            return index + 1
        if self.command.startswith('"', index + 1):
            self._doubt(index)
        in_path = WINDOWS_PATH_START_RE.match(self.command, self.frames[-1].start)
        return index + (1 if in_path else 2)

    def _read_code(self, index: int) -> int:
        command = self.command
        char = command[index]
        following = command[index + 1 : index + 2]
        after_space = index == 0 or self.chars[index - 1].isspace()

        if char == "\\":
            if following and following in "\n;&|(){}'\"":
                self._doubt(index)  # an escape in bash, but not in PowerShell
            if following == "\n" and after_space:
                self._blank(index, index + 2)
                return index + 2
            if following and following in "'\"":
                return index + 2
            # A backslash is also a path separator, so it escapes only where a path cannot end.
            return index + (2 if after_space or following == "\\" else 1)

        if char == "#" and (after_space or command[index - 1] in ";&|({"):
            end = command.find("\n", index)
            end = len(command) if end == -1 else end
            self._blank(index, end)
            return end

        if char == ">":
            self.frames[-1].redirects.append(index)
            return index + (2 if following and following in ">&|" else 1)

        if (char == "&" and following == ">") or (char == "<" and following == "&"):
            return index + (1 if char == "&" else 2)

        if char == "\n":
            resume = self._skip_heredoc_bodies(index) if self.heredocs else index
            # A line that ends in ``|`` carries its pipeline on to the next one.
            frame = self.frames[-1]
            blank_line = not self._text(frame.segment_start, index).strip()
            self._end_segment(index, resume + 1, piped=frame.in_pipeline and blank_line)
            return resume + 1

        if char in ";&|":
            width = 2 if following == char or (char == "|" and following == "&") else 1
            piped = char == "|" and following != "|"
            self._end_segment(index, index + width, piped=piped)
            return index + width

        if char == "'":
            return self._read_single_quoted(index)

        if char == '"':
            here_string = command[max(index - 1, 0) : index + 2] == '@"\n'
            self._open('\n"@' if here_string else '"', index + 1, quoted=True)
            return index + 1

        if command.startswith("${", index):
            self._open("}", index + 2, quoted=True)
            return index + 2

        if char in "({":
            self._open(")" if char == "(" else "}", index + 1)
            return index + 1

        if char in ")}":
            # Unbalanced, as in a ``case`` pattern: a new command follows.
            self._end_segment(index, index + 1)
            return index + 1

        if command.startswith("<<<", index):
            return index + 3

        if command.startswith("<#", index):
            self._doubt(index)  # a PowerShell block comment, which may hold a stray quote

        heredoc = HEREDOC_RE.match(command, index)
        if heredoc:
            self.heredocs.append(heredoc)
            return heredoc.end()
        return index + 1

    def _read_single_quoted(self, index: int) -> int:
        command = self.command
        previous = command[index - 1 : index] if index else ""
        if previous == "$":
            self._doubt(index)
            match = ANSI_C_QUOTE_RE.match(command, index)
            return match.end() if match else index + 1

        # A PowerShell here-string ends only at ``'@`` at the start of a line.
        here_string = previous == "@" and command.startswith("'\n", index)
        closer = "\n'@" if here_string else "'"
        end = command.find(closer, index + 1)
        if end == -1:
            self._doubt(index)
            return index + 1
        self._add_string(index + 1, end)
        return end + len(closer)
