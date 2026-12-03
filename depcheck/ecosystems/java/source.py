"""Read Java/Kotlin namespace declarations without loading or compiling code."""

from __future__ import annotations

import re
from collections.abc import Iterator

from depcheck.ecosystems.static import StaticReadError

_NAME = re.compile(r"[^\W\d][\w$]*|\$[\w$]*", re.UNICODE)
_BODY = frozenset(
    {"class", "interface", "enum", "record", "object", "fun", "val", "var", "typealias"}
)


def _tokens(text: str, kotlin: bool) -> Iterator[tuple[str, int]]:
    offset = count = 0
    while offset < len(text):
        start = offset
        char = text[offset]
        if char.isspace() or (offset == 0 and char == "\ufeff"):
            offset += 1
            if kotlin and char == "\n":
                yield "\n", start
            continue
        if text.startswith("//", offset):
            end = text.find("\n", offset)
            end = len(text) if end < 0 else end
            if not kotlin and "\\u" in text[offset:end]:
                raise StaticReadError(
                    "Java Unicode escapes in declarations/comments are uncollected"
                )
            offset = end
            continue
        if text.startswith("/*", offset):
            offset += 2
            depth = 1
            while depth and offset < len(text):
                if kotlin and text.startswith("/*", offset):
                    depth += 1
                    if depth > 64:
                        raise StaticReadError("Kotlin comment depth budget exceeded")
                    offset += 2
                elif text.startswith("*/", offset):
                    depth -= 1
                    offset += 2
                else:
                    offset += 1
            if depth:
                raise StaticReadError("Unclosed Java/Kotlin comment")
            if not kotlin and "\\u" in text[start:offset]:
                raise StaticReadError(
                    "Java Unicode escapes in declarations/comments are uncollected"
                )
            if kotlin and "\n" in text[start:offset]:
                yield "\n", start
            continue
        if char in {'"', "'", "`"}:
            delimiter = '"""' if text.startswith('"""', offset) else char
            offset += len(delimiter)
            while offset < len(text) and not text.startswith(delimiter, offset):
                if len(delimiter) == 1 and char != "`" and text[offset] == "\\":
                    offset += 2
                elif len(delimiter) == 1 and text[offset] == "\n":
                    raise StaticReadError("Unclosed Java/Kotlin literal")
                else:
                    offset += 1
            if offset >= len(text):
                raise StaticReadError("Unclosed Java/Kotlin literal")
            offset += len(delimiter)
            if char == "`":
                raise StaticReadError(
                    "Escaped Kotlin declaration identifiers are uncollected"
                )
            yield "<literal>", start
        else:
            if not kotlin and text.startswith("\\u", offset):
                raise StaticReadError(
                    "Java Unicode escapes in declarations are uncollected"
                )
            name = _NAME.match(text, offset)
            value = name[0] if name else char
            offset += len(value)
            yield value, start
        count += 1
        if count > 100_000:
            raise StaticReadError("Java/Kotlin declaration token budget exceeded")


def namespace_declarations(
    text: str, *, kotlin: bool
) -> Iterator[tuple[str, str, int]]:
    tokens = iter(_tokens(text, kotlin))
    annotation_depth = 0
    token = next(tokens, None)
    while token is not None:
        value = token[0]
        if value == "(":
            annotation_depth += 1
        elif value == ")":
            annotation_depth = max(0, annotation_depth - 1)
        if not annotation_depth and (value in _BODY or value == "{"):
            return
        if annotation_depth or value not in {"package", "import"}:
            token = next(tokens, None)
            continue
        kind = value
        token = next(tokens, None)
        while token and token[0] == "\n":
            token = next(tokens, None)
        if kind == "import" and not kotlin and token and token[0] == "static":
            token = next(tokens, None)
        if token is None or _NAME.fullmatch(token[0]) is None:
            raise StaticReadError(f"Malformed {kind} declaration")
        offset = token[1]
        parts = [token[0]]
        token = next(tokens, None)
        newline_terminated = False
        while token is not None:
            if token[0] == "\n":
                while token is not None and token[0] == "\n":
                    token = next(tokens, None)
                if token is None or token[0] != ".":
                    newline_terminated = True
                    break
            if token[0] != ".":
                break
            token = next(tokens, None)
            while token and token[0] == "\n":
                token = next(tokens, None)
            if token is None or not (
                _NAME.fullmatch(token[0]) or (kind == "import" and token[0] == "*")
            ):
                raise StaticReadError(f"Malformed {kind} namespace")
            parts.append(token[0])
            token = next(tokens, None)
            if parts[-1] == "*":
                break
        if (
            not newline_terminated
            and kotlin
            and kind == "import"
            and token
            and token[0] == "as"
        ):
            alias = next(tokens, None)
            if alias is None or _NAME.fullmatch(alias[0]) is None:
                raise StaticReadError("Malformed Kotlin import alias")
            token = next(tokens, None)
        if not newline_terminated and (
            (token is None and not kotlin)
            or (
                token is not None and token[0] not in ({";", "\n"} if kotlin else {";"})
            )
        ):
            raise StaticReadError(f"Unterminated {kind} declaration")
        yield kind, ".".join(parts).removesuffix(".*"), offset
        if not newline_terminated:
            token = next(tokens, None)
