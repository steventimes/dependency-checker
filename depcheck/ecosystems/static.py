from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import depcheck.filesystem as bounded_io
from depcheck.evidence.input import evidence_json_decoder
from depcheck.core.model import SourceLocation
from depcheck.diagnostics.profiling import measured

DEFAULT_EXCLUDED_DIRECTORIES = frozenset(
    {
        ".cache",
        ".git",
        ".gradle",
        ".idea",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tmp",
        ".tox",
        ".venv",
        ".vscode",
        "__pycache__",
        "bazel-bin",
        "bazel-out",
        "build",
        "coverage",
        "dist",
        "dist-packages",
        "node_modules",
        "out",
        "site-packages",
        "target",
        "vendor",
        "venv",
    }
)
DEFAULT_MAX_BYTES = bounded_io.DEFAULT_MAX_BYTES


# Official SemVer grammar. The Python semver parser caps versions at 255
# characters, below both node-semver's 256 limit and Cargo's accepted
# lengths, so exact-version checks validate the grammar directly and apply
# each ecosystem's own numeric bound to the returned components.
_SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def semver_components(value: str) -> tuple[int, int, int] | None:
    """Major/minor/patch of a canonical SemVer string, or None if invalid."""
    if not value.isascii():
        return None
    match = _SEMVER.fullmatch(value)
    if match is None or any(len(match.group(index)) > 20 for index in (1, 2, 3)):
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


class StaticReadError(ValueError):
    """A repository file cannot be consumed safely as bounded static data."""

    def __init__(self, message: str, *, source: SourceLocation | None = None) -> None:
        super().__init__(message)
        self.source = source


@measured("discovery.static")
def discover_files(
    root: Path,
    *,
    names: frozenset[str] = frozenset(),
    suffixes: frozenset[str] = frozenset(),
    excluded_directories: Iterable[str] = (),
) -> tuple[Path, ...]:
    repository_root = Path(root).resolve()
    configured = tuple(Path(str(item)) for item in excluded_directories if str(item))
    suffix_endings = tuple(suffixes)
    found: list[Path] = []
    for current, directories, files in os.walk(
        repository_root,
        topdown=True,
        followlinks=False,
        onerror=bounded_io.raise_discovery_error,
    ):
        current_path = Path(current)
        directories[:] = sorted(
            directory
            for directory in directories
            if directory not in DEFAULT_EXCLUDED_DIRECTORIES
            and not is_excluded(
                (current_path / directory).relative_to(repository_root),
                configured,
            )
            and not (current_path / directory).is_symlink()
            and _inside(repository_root, current_path / directory)
        )
        for filename in sorted(files):
            if filename not in names and not filename.lower().endswith(suffix_endings):
                continue
            path = current_path / filename
            if path.is_symlink() or not _inside(repository_root, path):
                continue
            found.append(path)
    return tuple(found)


def exclusions_for(
    settings: Mapping[str, Any],
    project_root: Path = Path("."),
) -> tuple[str, ...]:
    raw = settings.get("excluded_directories", ())
    if isinstance(raw, str) or not isinstance(raw, Iterable):
        return ()
    root = Path(project_root)
    result: list[str] = []
    for value in raw:
        if not isinstance(value, str) or not value:
            continue
        path = Path(value)
        if len(path.parts) == 1 or root == Path("."):
            result.append(path.as_posix())
        elif root in path.parents:
            result.append(path.relative_to(root).as_posix())
    return tuple(result)


def is_excluded(
    relative_path: Path,
    excluded_directories: Iterable[str | Path],
) -> bool:
    configured = tuple(Path(str(item)) for item in excluded_directories)
    return _configured_exclusion(Path(relative_path), configured)


def read_text(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> str:
    try:
        content = bounded_io.read_bytes(path, max_bytes=max_bytes)
        return content.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except (OSError, UnicodeError) as exc:
        raise StaticReadError(f"cannot read {path}: {exc}") from exc


def read_json(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    return parse_json(read_text(path, max_bytes=max_bytes), path)


@measured("parsing.json")
def parse_json(text: str, path: Path) -> dict[str, Any]:
    try:
        value = evidence_json_decoder(unique_keys=False).decode(text)
    except json.JSONDecodeError as exc:
        raise StaticReadError(
            f"invalid JSON in {path}: {exc}",
            source=SourceLocation(path, exc.lineno, exc.colno),
        ) from exc
    except RecursionError as exc:
        raise StaticReadError(
            f"JSON nesting exceeds the parser limit in {path}"
        ) from exc
    except ValueError as exc:
        raise StaticReadError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise StaticReadError(f"JSON root in {path} must be an object")
    return value


def _inside(root: Path, path: Path) -> bool:
    try:
        common = os.path.commonpath((path.resolve(), root))
    except (OSError, ValueError):
        return False
    return os.path.normcase(common) == os.path.normcase(str(root))


def _configured_exclusion(
    relative_path: Path,
    configured: tuple[Path, ...],
) -> bool:
    return any(
        (len(item.parts) == 1 and item.name in relative_path.parts)
        or relative_path == item
        or item in relative_path.parents
        for item in configured
    )
