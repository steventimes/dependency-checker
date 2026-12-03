from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import NormalizedName, canonicalize_name

from depcheck.filesystem import (
    ContentChangedError,
    atomic_write,
    read_bytes,
    require_within_project,
)


@dataclass(frozen=True)
class RequirementUpdate:
    file_path: Path
    updated: dict[str, str]
    added: dict[str, str]


@dataclass(frozen=True)
class RequirementUpdatePlan:
    file_path: Path
    original_digest: str
    original_content: str
    updated_content: str
    updated: dict[str, str]
    added: dict[str, str]
    project_root: Path | None = None


class ConcurrentModificationError(RuntimeError):
    """Refuse to overwrite files changed since the plan was created."""


class RequirementsUpdater:
    def __init__(
        self, project_root: Path | None = None, *, allow_aliases: bool = True
    ) -> None:
        self.project_root = (
            Path(project_root).resolve() if project_root is not None else None
        )
        self.allow_aliases = allow_aliases

    def plan(
        self,
        file_path: Path,
        updates: dict[str, str],
        *,
        add_missing: bool = False,
    ) -> RequirementUpdatePlan:
        path = Path(file_path)
        project_root = self.project_root or path.parent.resolve()
        require_within_project(
            project_root,
            path,
            operation="read requirements update target",
        )
        original_bytes = read_bytes(
            path, project_root=project_root, allow_aliases=self.allow_aliases
        )
        original = original_bytes.decode("utf-8")
        normalized: dict[NormalizedName, str] = {
            canonicalize_name(name, validate=True): self._normalize_spec(spec)
            for name, spec in updates.items()
        }
        self._check_hashed_updates(original, normalized)
        updated: dict[str, str] = {}
        matched: set[NormalizedName] = set()
        new_lines: list[str] = []

        for raw_line in original.splitlines(keepends=True):
            line, ending = self._without_ending(raw_line)
            content, comment = self._split_comment(line)
            indentation = content[: len(content) - len(content.lstrip())]
            stripped = content.strip()
            continuation = ""
            if stripped.endswith("\\"):
                stripped = stripped[:-1].rstrip()
                continuation = " \\"

            if not stripped or stripped.startswith("-"):
                new_lines.append(raw_line)
                continue

            try:
                requirement = Requirement(stripped)
            except InvalidRequirement:
                new_lines.append(raw_line)
                continue

            name = canonicalize_name(requirement.name)
            if name not in normalized:
                new_lines.append(raw_line)
                continue
            matched.add(name)
            if requirement.url is not None:
                new_lines.append(raw_line)
                continue

            marker_suffix = ""
            if ";" in stripped:
                marker_suffix = stripped[stripped.index(";") :]
            rebuilt = (
                indentation
                + self._format_requirement(requirement, normalized[name], marker_suffix)
                + continuation
                + comment
                + ending
            )
            new_lines.append(rebuilt)
            matched.add(name)
            updated[str(name)] = normalized[name]

        # splitlines returns no lines for empty files; preserve the original line endings.
        newline = "\r\n" if "\r\n" in original else "\n"
        added: dict[str, str] = {}
        missing = {
            name: spec for name, spec in normalized.items() if name not in matched
        }
        if add_missing and missing:
            if new_lines and not new_lines[-1].endswith(("\n", "\r")):
                new_lines[-1] += newline
            for name, spec in sorted(missing.items()):
                new_lines.append(f"{name}{spec}{newline}")
                added[str(name)] = spec

        return RequirementUpdatePlan(
            file_path=path,
            original_digest=self._digest(original_bytes),
            original_content=original,
            updated_content="".join(new_lines),
            updated=updated,
            added=added,
            project_root=project_root,
        )

    def apply_plan(self, plan: RequirementUpdatePlan) -> RequirementUpdate:
        path = plan.file_path
        project_root = plan.project_root or self.project_root or path.parent.resolve()
        require_within_project(
            project_root,
            path,
            operation="read requirements update target",
        )
        current = read_bytes(path, project_root=project_root, allow_aliases=True)
        if self._digest(current) != plan.original_digest:
            raise ConcurrentModificationError(
                f"{path} changed after the update plan was created"
            )

        if plan.updated_content != plan.original_content:
            require_within_project(
                project_root,
                path,
                operation="write requirements update target",
            )
            try:
                atomic_write(
                    path,
                    plan.updated_content.encode("utf-8"),
                    project_root=project_root,
                    allow_aliases=True,
                    expected_digest=plan.original_digest,
                )
            except ContentChangedError as exc:
                raise ConcurrentModificationError(str(exc)) from exc
        return RequirementUpdate(path, dict(plan.updated), dict(plan.added))

    def apply(
        self,
        file_path: Path,
        updates: dict[str, str],
        *,
        add_missing: bool = False,
    ) -> RequirementUpdate:
        """Legacy convenience interface; still plan first and check for concurrent edits."""
        plan = self.plan(file_path, updates, add_missing=add_missing)
        return self.apply_plan(plan)

    @staticmethod
    def _check_hashed_updates(content: str, updates: dict[NormalizedName, str]) -> None:
        # Version changes invalidate hashes; reject them when offline previews cannot rehash.
        logical = re.sub(r"\\\r?\n", " ", content)
        for line in logical.splitlines():
            prefix, separator, _ = line.partition("--hash")
            if not separator:
                continue
            try:
                requirement = Requirement(prefix.strip())
            except InvalidRequirement:
                continue
            name = canonicalize_name(requirement.name)
            if name in updates and requirement.specifier != SpecifierSet(updates[name]):
                raise ValueError(
                    f"cannot update {name} without regenerating requirement hashes"
                )

    @staticmethod
    def _normalize_spec(spec: str) -> str:
        value = str(spec).strip()
        if value and value[0].isdigit():
            value = f"=={value}"
        try:
            SpecifierSet(value)
        except InvalidSpecifier as exc:
            raise ValueError(f"invalid update specifier {spec!r}") from exc
        return value

    @staticmethod
    def _without_ending(line: str) -> tuple[str, str]:
        if line.endswith("\r\n"):
            return line[:-2], "\r\n"
        if line.endswith(("\n", "\r")):
            return line[:-1], line[-1]
        return line, ""

    @staticmethod
    def _split_comment(line: str) -> tuple[str, str]:
        # Only treat whitespace-prefixed # as comments, preserving URL fragments.
        match = re.match(r"^(.*?)(\s+#.*)$", line)
        if match:
            return match.group(1), match.group(2)
        return line, ""

    @staticmethod
    def _format_requirement(
        requirement: Requirement,
        spec: str,
        marker_suffix: str = "",
    ) -> str:
        base = requirement.name
        if requirement.extras:
            extras = ",".join(sorted(requirement.extras))
            base = f"{base}[{extras}]"
        return f"{base}{spec}{marker_suffix}"

    @staticmethod
    def _digest(content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()

    @staticmethod
    def _atomic_write(path: Path, content: bytes) -> None:
        atomic_write(path, content, project_root=path.parent, allow_aliases=True)
