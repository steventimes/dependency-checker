from __future__ import annotations

import ast
import json
import logging
import os
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import ClassVar

from depcheck.filesystem import (
    read_python,
    read_text,
    raise_discovery_error,
    repository_operation,
    require_within_project,
)
from depcheck.filesystem.positions import SourcePositions, parse_python_ast
from depcheck.model import Diagnostic, ImportEvidence, ImportScanResult, SourceLocation

logger = logging.getLogger(__name__)


class _ImportVisitor(ast.NodeVisitor):
    """Extract import locations and track control flow relevant to dependency scope."""

    def __init__(self, path: Path, scope: str) -> None:
        self.path = path
        self.scope = scope
        self.kind = "regular"
        self.script_context = False
        self.imports: list[ImportEvidence] = []
        self.diagnostics: list[Diagnostic] = []
        self.import_modules = {"importlib"}
        self.import_functions = {"__import__"}
        self.metadata_modules: set[str] = set()
        self.entry_point_functions: set[str] = set()
        self.positions: SourcePositions | None = None
        self.line_offset = 0

    def _source(self, node: ast.AST) -> SourceLocation:
        if self.positions is None:
            return SourceLocation(self.path)
        position = self.positions.ast_node(node)
        return SourceLocation(
            self.path,
            position.line + self.line_offset if position.line is not None else None,
            position.column,
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "importlib":
                self.import_modules.add(alias.asname or alias.name)
            if alias.name in {"importlib.metadata", "importlib_metadata"}:
                self.metadata_modules.add(alias.asname or alias.name)
            self._record(
                alias.name,
                node,
                kind="lazy" if getattr(node, "is_lazy", False) else None,
            )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level == 0 and node.module:
            if node.module == "importlib":
                self.import_functions.update(
                    alias.asname or alias.name
                    for alias in node.names
                    if alias.name == "import_module"
                )
                self.metadata_modules.update(
                    alias.asname or alias.name
                    for alias in node.names
                    if alias.name == "metadata"
                )
            if node.module in {"importlib.metadata", "importlib_metadata"}:
                self.entry_point_functions.update(
                    alias.asname or alias.name
                    for alias in node.names
                    if alias.name == "entry_points"
                )
            self._record(
                node.module,
                node,
                kind="lazy" if getattr(node, "is_lazy", False) else None,
            )

    def visit_If(self, node: ast.If) -> None:
        if isinstance(node.test, ast.Name) and node.test.id == "__package__":
            for child in node.body:
                self.visit(child)
            previous = self.script_context
            self.script_context = True
            for child in node.orelse:
                self.visit(child)
            self.script_context = previous
            return
        if self._is_type_checking(node.test):
            self._visit_with_kind(node.body, "typing")
            for child in node.orelse:
                self.visit(child)
            return
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        if any(self._handles_import_error(handler.type) for handler in node.handlers):
            self._visit_with_kind(node.body, "optional")
            for handler in node.handlers:
                self.visit(handler)
            for child in (*node.orelse, *node.finalbody):
                self.visit(child)
            return
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in self.entry_point_functions
            or isinstance(node.func, ast.Attribute)
            and node.func.attr == "entry_points"
            and (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.metadata_modules
                or isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "metadata"
                and isinstance(node.func.value.value, ast.Name)
                and node.func.value.value.id in self.import_modules
            )
        ):
            self.diagnostics.append(
                Diagnostic(
                    "usage.dynamic",
                    "warning",
                    "Python entry-point discovery can select packages not named in imports; plugin activation and usage remain unknown.",
                    self._source(node),
                )
            )
        is_import = (
            isinstance(node.func, ast.Name)
            and node.func.id in self.import_functions
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "import_module"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.import_modules
            )
        )
        if is_import:
            argument = (
                node.args[0]
                if node.args
                else next(
                    (item.value for item in node.keywords if item.arg == "name"), None
                )
            )
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                if argument.value and not argument.value.startswith("."):
                    self._record(argument.value, node, kind="dynamic")
            else:
                self.diagnostics.append(
                    Diagnostic(
                        code="usage.dynamic",
                        severity="warning",
                        message="Non-literal Python module load could not be mapped statically.",
                        source=self._source(node),
                    )
                )
        self.generic_visit(node)

    def _record(self, module: str, node: ast.AST, *, kind: str | None = None) -> None:
        top_level = module.split(".", 1)[0]
        if self.script_context and self._is_script_local_module(top_level):
            return
        self.imports.append(
            ImportEvidence(
                module=top_level,
                source=self._source(node),
                scope=self.scope,
                kind=self.kind if self.kind != "regular" else (kind or "regular"),
            )
        )

    def _is_script_local_module(self, name: str) -> bool:
        if not name.isidentifier():
            return False
        for suffix in (".py", ".pyi"):
            candidate = self.path.parent / (name + suffix)
            if not candidate.is_symlink() and candidate.is_file():
                return True
        return False

    def _visit_with_kind(self, nodes: list[ast.stmt], kind: str) -> None:
        previous = self.kind
        self.kind = kind
        for node in nodes:
            self.visit(node)
        self.kind = previous

    @staticmethod
    def _is_type_checking(node: ast.expr) -> bool:
        return (isinstance(node, ast.Name) and node.id == "TYPE_CHECKING") or (
            isinstance(node, ast.Attribute)
            and node.attr == "TYPE_CHECKING"
            and isinstance(node.value, ast.Name)
            and node.value.id == "typing"
        )

    @staticmethod
    def _handles_import_error(node: ast.expr | None) -> bool:
        if isinstance(node, ast.Name):
            return node.id in {"ImportError", "ModuleNotFoundError"}
        if isinstance(node, ast.Tuple):
            return any(_ImportVisitor._handles_import_error(item) for item in node.elts)
        return False


class ImportScanner:
    IGNORED_DIRECTORIES: ClassVar[set[str]] = {
        ".git",
        ".hg",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "dist-packages",
        "node_modules",
        "site-packages",
        "venv",
    }

    def __init__(self, excluded_directories: Iterable[str] = ()) -> None:
        self.excluded_directories = tuple(excluded_directories)

    def scan_directory(self, path: Path) -> set[str]:
        """Legacy interface returning third-party top-level modules from all scopes."""
        return {item.module for item in self.scan_detailed(path).imports}

    def discover_files(self, root: Path) -> tuple[Path, ...]:
        """Stable public file discovery boundary reused by incremental indexing."""
        return tuple(self._iter_python_files(Path(root)))

    @repository_operation("root")
    def scan_files(self, root: Path, paths: list[Path]) -> ImportScanResult:
        """Parse only the requested files, retaining full-scan filtering semantics."""
        project_root = Path(root)
        local_modules = self._get_local_modules(project_root)
        imports: list[ImportEvidence] = []
        diagnostics: list[Diagnostic] = []
        files: list[Path] = []
        seen_files: set[Path] = set()

        for raw_path in paths:
            file_path = Path(raw_path)
            require_within_project(
                project_root, file_path, operation="read Python source"
            )
            if file_path in seen_files:
                continue
            seen_files.add(file_path)
            files.append(file_path)
            scope = self._scope_for_file(file_path, project_root)
            file_imports, file_diagnostics = self._scan_file_detailed(file_path, scope)
            diagnostics.extend(file_diagnostics)
            imports.extend(
                item
                for item in file_imports
                if item.module not in sys.stdlib_module_names
                and item.module not in local_modules
                and item.module != "__future__"
            )

        unique: list[ImportEvidence] = []
        seen_imports: set[tuple[object, ...]] = set()
        for item in imports:
            key = (
                item.module,
                item.source.path,
                item.source.line,
                item.source.column,
                item.scope,
                item.kind,
            )
            if key not in seen_imports:
                seen_imports.add(key)
                unique.append(item)

        return ImportScanResult(tuple(unique), tuple(diagnostics), tuple(files))

    @repository_operation("path")
    def scan_detailed(self, path: Path) -> ImportScanResult:
        root = Path(path)
        local_modules = self._get_local_modules(root)
        imports: list[ImportEvidence] = []
        diagnostics: list[Diagnostic] = []
        files: list[Path] = []

        for file_path in self._iter_python_files(root):
            files.append(file_path)
            scope = self._scope_for_file(file_path, root)
            file_imports, file_diagnostics = self._scan_file_detailed(file_path, scope)
            diagnostics.extend(file_diagnostics)
            imports.extend(
                item
                for item in file_imports
                if item.module not in sys.stdlib_module_names
                and item.module not in local_modules
                and item.module != "__future__"
            )

        # Deduplicate AST evidence at one location, retaining every location across files.
        unique: list[ImportEvidence] = []
        seen: set[tuple[object, ...]] = set()
        for item in imports:
            key = (
                item.module,
                item.source.path,
                item.source.line,
                item.source.column,
                item.scope,
                item.kind,
            )
            if key not in seen:
                seen.add(key)
                unique.append(item)

        logger.info(
            "Scanned %s files. Found %s third-party import locations.",
            len(files),
            len(unique),
        )
        return ImportScanResult(tuple(unique), tuple(diagnostics), tuple(files))

    def generate_dot(self, project_root: Path, output_file: Path):
        """Generates a Graphviz .dot file for visualization."""
        graph_data = self._scan_for_graph(project_root)
        local_modules = self._get_local_modules(project_root)

        try:
            with open(output_file, "w", encoding="utf-8") as f:
                f.write("digraph DepGraph {\n")
                f.write("  rankdir=LR;\n")
                f.write('  node [fontname="Helvetica"];\n')
                f.write("  edge [fontsize=10];\n\n")
                f.write("  // Styles\n")
                f.write('  node [shape=box, style=filled, fillcolor="#E3F2FD"];\n')

                for file_path, imports in graph_data.items():
                    node_id = f"file_{file_path.replace('/', '_').replace('.', '_')}"
                    f.write(f'  "{node_id}" [label="{file_path}"];\n')

                    for imported in imports:
                        imp_node = f"pkg_{imported}"
                        if imported in local_modules:
                            f.write(
                                f'  "{imp_node}" [shape=ellipse, style=filled, '
                                f'fillcolor="#FFF3E0", label="{imported}"];\n'
                            )
                            f.write(
                                f'  "{node_id}" -> "{imp_node}" '
                                f'[style=dashed, color="grey"];\n'
                            )
                        else:
                            f.write(
                                f'  "{imp_node}" [shape=ellipse, style=filled, '
                                f'fillcolor="#E8F5E9", label="{imported}"];\n'
                            )
                            f.write(f'  "{node_id}" -> "{imp_node}" [color="black"];\n')

                f.write("}\n")
            logger.info(f"Dependency graph saved to {output_file}")
        except (OSError, UnicodeError) as exc:
            logger.error(f"Failed to write graph file: {exc}")
            raise

    def _scan_for_graph(self, root: Path) -> dict[str, set[str]]:
        mapping: dict[str, set[str]] = {}
        for file_path in self._iter_python_files(root):
            rel_path = file_path.relative_to(root).as_posix()
            mapping[rel_path] = self.scan_file_(file_path)
        return mapping

    def _scan_file_detailed(
        self, path: Path, scope: str
    ) -> tuple[list[ImportEvidence], list[Diagnostic]]:
        if path.is_symlink():
            return [], [
                Diagnostic(
                    code="source.read-error",
                    severity="error",
                    message="Refusing to read symlinked Python source.",
                    source=SourceLocation(path),
                )
            ]
        if path.suffix == ".ipynb":
            return self._scan_notebook_detailed(path, scope)
        try:
            text = read_python(path)
            tree = parse_python_ast(text)
        except SyntaxError as exc:
            return [], [
                Diagnostic(
                    code="source.syntax-error",
                    severity="error",
                    message=f"Python 语法错误：{exc.msg}",
                    source=SourceLocation(path, line=exc.lineno, column=exc.offset),
                )
            ]
        except (OSError, UnicodeError) as exc:
            return [], [
                Diagnostic(
                    code="source.read-error",
                    severity="error",
                    message=f"无法读取 Python 源文件：{exc}",
                    source=SourceLocation(path),
                )
            ]

        visitor = _ImportVisitor(path, scope)
        visitor.positions = SourcePositions(path, text)
        visitor.visit(tree)
        return visitor.imports, visitor.diagnostics

    def _scan_notebook_detailed(
        self, path: Path, scope: str
    ) -> tuple[list[ImportEvidence], list[Diagnostic]]:
        try:
            payload = json.loads(read_text(path))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            return [], [
                Diagnostic(
                    code="source.notebook-read-error",
                    severity="error",
                    message=f"无法读取 notebook：{exc}",
                    source=SourceLocation(path),
                )
            ]
        cells = payload.get("cells") if isinstance(payload, Mapping) else None
        if not isinstance(cells, list):
            return [], [
                Diagnostic(
                    code="source.notebook-format-error",
                    severity="error",
                    message="notebook 缺少 cells 数组",
                    source=SourceLocation(path),
                )
            ]

        diagnostics: list[Diagnostic] = []
        visitor = _ImportVisitor(path, scope)
        line_offset = 0
        for cell_number, cell in enumerate(cells, start=1):
            if not isinstance(cell, Mapping) or cell.get("cell_type") != "code":
                continue
            raw_source = cell.get("source", "")
            if isinstance(raw_source, str):
                source = raw_source
            elif isinstance(raw_source, list) and all(
                isinstance(part, str) for part in raw_source
            ):
                source = "".join(raw_source)
            else:
                diagnostics.append(
                    Diagnostic(
                        code="source.notebook-format-error",
                        severity="error",
                        message=f"notebook 第 {cell_number} 个代码单元的 source 无效",
                        source=SourceLocation(path, line=line_offset + 1),
                    )
                )
                line_offset += 2
                continue

            source = source.replace("\r\n", "\n").replace("\r", "\n")
            if next(
                (line.lstrip() for line in source.splitlines() if line.strip()), ""
            ).startswith("%%"):
                diagnostics.append(
                    Diagnostic(
                        code="source.notebook-cell-magic-uncollected",
                        severity="error",
                        message=f"notebook 第 {cell_number} 个代码单元使用 cell magic，正文语言与导入未收集。",
                        source=SourceLocation(path, line=line_offset + 1),
                    )
                )
            sanitized = _sanitize_notebook_source(source)
            try:
                tree = parse_python_ast(sanitized)
            except (SyntaxError, UnicodeError) as exc:
                line = getattr(exc, "lineno", None)
                column = getattr(exc, "offset", None)
                diagnostics.append(
                    Diagnostic(
                        code="source.notebook-syntax-error",
                        severity="error",
                        message=(
                            f"notebook 第 {cell_number} 个代码单元语法错误：{getattr(exc, 'msg', str(exc))}"
                        ),
                        source=SourceLocation(
                            path,
                            line=line_offset + (line or 1),
                            column=column,
                        ),
                    )
                )
            else:
                visitor.positions = SourcePositions(path, sanitized)
                visitor.line_offset = line_offset
                visitor.visit(tree)
            line_offset += max(source.count("\n") + 1, 1) + 1
        return visitor.imports, [*diagnostics, *visitor.diagnostics]

    def _get_local_modules(self, root: Path) -> set[str]:
        local_modules: set[str] = set()
        for path in self._iter_python_files(root):
            if path.suffix not in {".py", ".pyi"}:
                continue
            parts = path.relative_to(root).parts
            # Only repository-root and src-root names are top-level imports.
            # pkg/requests.py belongs to pkg; it does not shadow requests.
            if parts[0] == "src" and len(parts) > 1:
                parts = parts[1:]
            name = parts[0] if len(parts) > 1 else Path(parts[0]).stem
            if name != "__init__":
                local_modules.add(name)
        return local_modules

    def _iter_python_files(self, root: Path):
        for dirpath, dirnames, filenames in os.walk(
            root, onerror=raise_discovery_error
        ):
            dirnames[:] = [
                dirname
                for dirname in dirnames
                if not self._should_ignore_path(
                    Path(dirpath) / dirname,
                    root,
                )
            ]
            current_dir = Path(dirpath)
            for filename in sorted(filenames):
                if filename.startswith(".") or Path(filename).suffix not in {
                    ".ipynb",
                    ".py",
                    ".pyi",
                }:
                    continue
                candidate = current_dir / filename
                if not candidate.is_symlink():
                    yield candidate

    def _should_ignore_dir(self, name: str) -> bool:
        return name.startswith(".") or name in self.IGNORED_DIRECTORIES

    def _should_ignore_path(self, path: Path, root: Path) -> bool:
        if path.is_symlink() or self._should_ignore_dir(path.name):
            return True
        from depcheck.ecosystems.static import is_excluded

        return is_excluded(path.relative_to(root), self.excluded_directories)

    @staticmethod
    def _scope_for_file(path: Path, root: Path) -> str:
        relative = path.relative_to(root)
        lowered_parts = {part.lower() for part in relative.parts[:-1]}
        lowered_name = relative.name.lower()
        if (
            lowered_parts.intersection({"test", "tests"})
            or lowered_name.startswith("test_")
            or lowered_name.endswith("_test.py")
            or lowered_name == "conftest.py"
        ):
            return "test"
        return "runtime"

    def scan_file_(self, path: Path) -> set[str]:
        """Legacy graph interface returning third-party imports without filtering local modules."""
        imports, diagnostics = self._scan_file_detailed(Path(path), "runtime")
        for diagnostic in diagnostics:
            logger.warning("Partial scan for %s: %s", path, diagnostic.message)
        return {
            item.module
            for item in imports
            if item.module not in sys.stdlib_module_names
            and item.module != "__future__"
        }


def _sanitize_notebook_source(source: str) -> str:
    """Remove IPython magic and shell lines while preserving logical line numbers."""
    lines = source.splitlines(keepends=True)
    first_code = next((line.lstrip() for line in lines if line.strip()), "")
    if first_code.startswith("%%"):
        return "".join("\n" if line.endswith("\n") else "" for line in lines)

    sanitized: list[str] = []
    for line in lines:
        if line.lstrip().startswith(("%", "!", "?")):
            sanitized.append("\n" if line.endswith("\n") else "")
        else:
            sanitized.append(line)
    return "".join(sanitized)
