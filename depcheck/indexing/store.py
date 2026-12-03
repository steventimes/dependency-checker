from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any, Self

from depcheck.evidence.input import parse_evidence_json
from depcheck.filesystem import (
    MAX_INDEX_BYTES,
    ReadLimitError,
    atomic_write,
    authorize_root,
    default_index_path,
    pinned_parent,
    read_descriptor,
)
from depcheck.indexing import queries
from depcheck.indexing.models import INDEX_SCHEMA
from depcheck.core.model import (
    AnalysisReport,
    Diagnostic,
    EvidenceBundle,
    ImportEvidence,
    ImportScanResult,
    ManifestParseResult,
    PythonRequirement,
    ResolvedDependencyLink,
    SourceLocation,
)
from depcheck.diagnostics.profiling import count_work, measured

MAX_CACHE_VM_STEPS = 50_000_000


_SCHEMA_SQL = """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS python_files (
                path TEXT PRIMARY KEY,
                digest TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS manifest_files (
                path TEXT PRIMARY KEY,
                digest TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS imports (
                file_path TEXT NOT NULL REFERENCES python_files(path) ON DELETE CASCADE,
                module TEXT NOT NULL,
                line INTEGER,
                column_number INTEGER,
                scope TEXT NOT NULL,
                import_kind TEXT NOT NULL,
                PRIMARY KEY (
                    file_path, module, line, column_number, scope, import_kind
                )
            );
            CREATE TABLE IF NOT EXISTS source_diagnostics (
                file_path TEXT NOT NULL REFERENCES python_files(path) ON DELETE CASCADE,
                code TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                line INTEGER,
                column_number INTEGER
            );
            CREATE TABLE IF NOT EXISTS declarations (
                source_path TEXT NOT NULL,
                line INTEGER,
                column_number INTEGER,
                raw_requirement TEXT NOT NULL,
                dependency_group TEXT NOT NULL,
                declaration_kind TEXT NOT NULL,
                origin_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS manifest_diagnostics (
                code TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                source_path TEXT,
                line INTEGER,
                column_number INTEGER
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL,
                package TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                locations_json TEXT NOT NULL,
                details_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS findings_package_idx
                ON findings(package, code);
            CREATE TABLE IF NOT EXISTS projects (
                project_id TEXT PRIMARY KEY,
                project_root TEXT NOT NULL,
                language TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                manager TEXT NOT NULL,
                manifests_json TEXT NOT NULL,
                locks_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS normalized_declarations (
                project_id TEXT NOT NULL REFERENCES projects(project_id)
                    ON DELETE CASCADE,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                display_name TEXT NOT NULL,
                purl TEXT,
                constraint_raw TEXT NOT NULL,
                constraint_scheme TEXT NOT NULL,
                constraint_normalized TEXT,
                source_path TEXT NOT NULL,
                line INTEGER,
                column_number INTEGER,
                scope TEXT NOT NULL,
                declaration_kind TEXT NOT NULL,
                marker TEXT,
                metadata_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS resolved_dependencies (
                project_id TEXT NOT NULL REFERENCES projects(project_id)
                    ON DELETE CASCADE,
                ecosystem TEXT NOT NULL,
                package TEXT NOT NULL,
                display_name TEXT NOT NULL,
                purl TEXT,
                version TEXT NOT NULL,
                source_path TEXT NOT NULL,
                line INTEGER,
                column_number INTEGER,
                direct INTEGER NOT NULL,
                integrity TEXT,
                instance_id TEXT,
                origin_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS dependency_edges (
                project_id TEXT NOT NULL REFERENCES projects(project_id)
                    ON DELETE CASCADE,
                parent_ecosystem TEXT NOT NULL,
                parent_package TEXT NOT NULL,
                parent_version TEXT NOT NULL,
                parent_instance_id TEXT,
                child_ecosystem TEXT NOT NULL,
                child_package TEXT NOT NULL,
                child_display_name TEXT NOT NULL,
                child_purl TEXT,
                child_version TEXT,
                child_instance_id TEXT
            );
            CREATE TABLE IF NOT EXISTS usages (
                project_id TEXT NOT NULL REFERENCES projects(project_id)
                    ON DELETE CASCADE,
                language TEXT NOT NULL,
                reference TEXT NOT NULL,
                source_path TEXT NOT NULL,
                line INTEGER,
                column_number INTEGER,
                scope TEXT NOT NULL,
                usage_kind TEXT NOT NULL,
                mapped_ecosystem TEXT,
                mapped_package TEXT,
                mapped_display_name TEXT,
                mapped_purl TEXT,
                mapping_confidence TEXT NOT NULL,
                mapping_reason TEXT
            );
            CREATE TABLE IF NOT EXISTS normalized_source_files (
                project_id TEXT NOT NULL REFERENCES projects(project_id)
                    ON DELETE CASCADE,
                source_path TEXT NOT NULL,
                PRIMARY KEY(project_id, source_path)
            );
            CREATE TABLE IF NOT EXISTS capabilities (
                project_id TEXT NOT NULL REFERENCES projects(project_id)
                    ON DELETE CASCADE,
                name TEXT NOT NULL,
                complete INTEGER NOT NULL,
                state TEXT NOT NULL,
                reason TEXT,
                PRIMARY KEY(project_id, name)
            );
            CREATE TABLE IF NOT EXISTS normalized_diagnostics (
                project_id TEXT NOT NULL REFERENCES projects(project_id)
                    ON DELETE CASCADE,
                code TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                source_path TEXT,
                line INTEGER,
                column_number INTEGER
            );
            CREATE INDEX IF NOT EXISTS normalized_declarations_package_idx
                ON normalized_declarations(project_id, ecosystem, package);
            CREATE INDEX IF NOT EXISTS resolved_dependencies_package_idx
                ON resolved_dependencies(project_id, ecosystem, package);
            CREATE INDEX IF NOT EXISTS usages_package_idx
                ON usages(project_id, mapped_ecosystem, mapped_package);
            """


def _schema_objects(connection: sqlite3.Connection) -> dict[tuple[str, str], str]:
    return {
        (row[0], row[1]): " ".join((row[2] or "").split())
        for row in connection.execute("SELECT type, name, sql FROM sqlite_schema")
        if not row[1].startswith("sqlite_")
    }


@lru_cache(maxsize=1)
def _expected_schema() -> dict[tuple[str, str], str]:
    connection = sqlite3.connect(":memory:")
    try:
        connection.executescript(_SCHEMA_SQL)
        return _schema_objects(connection)
    finally:
        connection.close()


class IndexStore:
    """SQLite evidence store; commit all batch updates in a single transaction."""

    @measured("storage.open")
    def __init__(
        self,
        project_root: Path,
        index_path: Path | None = None,
        *,
        read_only: bool = False,
    ) -> None:
        self.project_root = Path(project_root).resolve()
        authorize_root(self.project_root)
        self.read_only = read_only
        self._explicit_index_path = (
            index_path is not None
            and Path(index_path).absolute()
            != self.project_root / ".depcheck" / "index.sqlite3"
        )
        self.path = (
            Path(index_path).resolve()
            if index_path is not None and self._explicit_index_path
            else default_index_path(self.project_root)
        )
        self.rebuilt = False
        self._closed = False
        self._anchor = None
        self._source_digest: str | None = None
        if self._explicit_index_path and not read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        snapshot = None
        try:
            if not self._explicit_index_path:
                self._anchor = pinned_parent(
                    self.path, self.project_root, create=not read_only
                )
                self._parent, name = self._anchor.__enter__()
                try:
                    descriptor = self._parent.open(name, os.O_RDONLY)
                except FileNotFoundError:
                    if read_only:
                        raise sqlite3.OperationalError("dependency index is missing")
                else:
                    try:
                        if os.fstat(descriptor).st_nlink > 1:
                            raise PermissionError(
                                "refusing hard-linked dependency cache"
                            )
                        snapshot = read_descriptor(
                            descriptor, self.path, MAX_INDEX_BYTES
                        )
                        count_work(
                            "storage.work",
                            snapshot_reads=1,
                            snapshot_read_bytes=len(snapshot),
                        )
                    finally:
                        os.close(descriptor)
                    self._source_digest = hashlib.sha256(snapshot).hexdigest()
            self.connection = self._connect(snapshot)
            if read_only:
                if self._existing_schema() != INDEX_SCHEMA:
                    raise RuntimeError(
                        "index schema is incompatible; run 'depcheck index' to rebuild it"
                    )
            else:
                self._prepare_database()
                # Untrusted schema has been checked; trusted indexing can include
                # long source-discovery/parsing work outside SQLite.
                self.connection.set_progress_handler(None, 0)
        except BaseException:
            if hasattr(self, "connection"):
                self.connection.close()
            self._cleanup()
            raise

    def _connect(self, snapshot: bytes | None = None) -> sqlite3.Connection:
        if self._explicit_index_path:
            connection = (
                sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, timeout=10)
                if self.read_only
                else sqlite3.connect(self.path, timeout=10)
            )
        else:
            connection = sqlite3.connect(":memory:", timeout=10)
        try:
            if not self._explicit_index_path:
                if not all(
                    callable(getattr(connection, method, None))
                    for method in ("serialize", "deserialize")
                ):
                    raise RuntimeError(
                        "default dependency cache requires SQLite serialize/deserialize support"
                    )
                if not any(
                    row[0] in {"TEMP_STORE=1", "TEMP_STORE=2", "TEMP_STORE=3"}
                    for row in connection.execute("PRAGMA compile_options")
                ):
                    raise RuntimeError(
                        "default dependency cache requires SQLite in-memory temporary storage"
                    )
                if snapshot:
                    if (
                        snapshot.startswith(b"SQLite format 3\x00")
                        and snapshot[18:20] != b"\x01\x01"
                    ):
                        raise sqlite3.OperationalError(
                            "dependency cache uses an unsupported journal format"
                        )
                    connection.deserialize(snapshot)
                connection.execute("PRAGMA temp_store = MEMORY")
                page_size = connection.execute("PRAGMA page_size").fetchone()[0]
                connection.execute(
                    f"PRAGMA max_page_count = {MAX_INDEX_BYTES // page_size}"
                )
                if self.read_only:
                    connection.execute("PRAGMA query_only = ON")
            remaining = MAX_CACHE_VM_STEPS // 1000

            def progress() -> int:
                nonlocal remaining
                remaining -= 1
                return int(remaining <= 0)

            connection.set_progress_handler(progress, 1000)
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            return connection
        except BaseException:
            connection.close()
            raise

    def _prepare_database(self) -> None:
        existing_schema = self._existing_schema()
        if existing_schema is not None and existing_schema != INDEX_SCHEMA:
            self.connection.close()
            if self._explicit_index_path:
                self._validate_rebuild_target()
                self.path.unlink()
            self.connection = self._connect()
            self.rebuilt = True
        self._initialize()
        self.set_metadata({"schema": INDEX_SCHEMA})
        self.connection.commit()

    @measured("storage.validate")
    def _existing_schema(self) -> str | None:
        objects = _schema_objects(self.connection)
        if any(
            kind not in {"table", "index"} or "virtual table" in sql.lower()
            for (kind, _name), sql in objects.items()
        ):
            raise sqlite3.OperationalError(
                "unsafe dependency cache schema; move the rejected cache aside before rebuilding"
            )
        expected = _expected_schema()
        if ("table", "metadata") in objects and objects[
            ("table", "metadata")
        ] != expected[("table", "metadata")]:
            return "legacy"
        tables = {
            str(row[0])
            for row in self.connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        if not tables:
            return None
        if "metadata" not in tables:
            return "legacy"
        row = self.connection.execute(
            "SELECT value FROM metadata WHERE key = 'schema'"
        ).fetchone()
        marker = str(row[0]) if row is not None else "legacy"
        if marker == INDEX_SCHEMA and objects != expected:
            raise sqlite3.OperationalError(
                "dependency cache schema does not match its version; move the rejected cache aside before rebuilding"
            )
        return marker

    def _validate_rebuild_target(self) -> None:
        if not self.path.is_file():
            raise ValueError(f"index rebuild target is not a file: {self.path}")
        if self._explicit_index_path:
            if self.path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
                raise ValueError(
                    "explicit index path must use .db, .sqlite, or .sqlite3"
                )
            return
        cache_root = (self.project_root / ".depcheck").resolve()
        if self.path.parent != cache_root or self.path.name != "index.sqlite3":
            raise ValueError(f"refusing to rebuild unexpected cache path: {self.path}")

    @measured("storage.close")
    def close(self, *, publish: bool = True) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            snapshot = None
            try:
                if publish and not self._explicit_index_path and not self.read_only:
                    self.connection.rollback()
                    snapshot = self.connection.serialize()
                    count_work(
                        "storage.work", serializations=1, serialized_bytes=len(snapshot)
                    )
                    if len(snapshot) > MAX_INDEX_BYTES:
                        raise ReadLimitError(
                            "dependency index exceeds its snapshot size limit"
                        )
            finally:
                self.connection.close()
            if snapshot is not None:
                with self._parent.publication_lock():
                    default_index_path(self.project_root)
                    atomic_write(
                        self.path,
                        snapshot,
                        project_root=self.project_root,
                        max_bytes=MAX_INDEX_BYTES,
                        expected_digest=self._source_digest,
                        expect_absent=self._source_digest is None,
                        parent=self._parent,
                    )
                    count_work(
                        "storage.work", publications=1, published_bytes=len(snapshot)
                    )
        finally:
            self._cleanup()

    def _cleanup(self) -> None:
        if self._anchor is not None:
            anchor, self._anchor = self._anchor, None
            anchor.__exit__(None, None, None)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exception_type: object, *_args: object) -> None:
        self.close(publish=exception_type is None)

    def _initialize(self) -> None:
        self.connection.executescript(_SCHEMA_SQL)
        self.connection.commit()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        try:
            self.connection.execute("BEGIN" if self.read_only else "BEGIN IMMEDIATE")
            yield
            self.connection.commit()
        except BaseException:
            self.connection.rollback()
            raise

    def metadata(self) -> dict[str, str]:
        rows = self.connection.execute("SELECT key, value FROM metadata")
        return {str(row["key"]): str(row["value"]) for row in rows}

    def set_metadata(self, values: Mapping[str, str]) -> None:
        self.connection.executemany(
            """
            INSERT INTO metadata(key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            sorted(values.items()),
        )

    def file_digests(self, kind: str) -> dict[str, str]:
        statement = {
            "python": "SELECT path, digest FROM python_files ORDER BY path",
            "manifest": "SELECT path, digest FROM manifest_files ORDER BY path",
        }[kind]
        rows = self.connection.execute(statement)
        return {str(row["path"]): str(row["digest"]) for row in rows}

    def remove_python_files(self, paths: Sequence[str]) -> None:
        self.connection.executemany(
            "DELETE FROM python_files WHERE path = ?", ((path,) for path in paths)
        )

    def replace_python_file(
        self,
        relative_path: str,
        digest: str,
        imports: Sequence[ImportEvidence],
        diagnostics: Sequence[Diagnostic],
    ) -> None:
        self.connection.execute(
            """
            INSERT INTO python_files(path, digest) VALUES (?, ?)
            ON CONFLICT(path) DO UPDATE SET digest = excluded.digest
            """,
            (relative_path, digest),
        )
        self.connection.execute(
            "DELETE FROM imports WHERE file_path = ?", (relative_path,)
        )
        self.connection.execute(
            "DELETE FROM source_diagnostics WHERE file_path = ?", (relative_path,)
        )
        self.connection.executemany(
            """
            INSERT INTO imports(
                file_path, module, line, column_number, scope, import_kind
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    relative_path,
                    item.module,
                    item.source.line,
                    item.source.column,
                    item.scope,
                    item.kind,
                )
                for item in imports
            ),
        )
        self.connection.executemany(
            """
            INSERT INTO source_diagnostics(
                file_path, code, severity, message, line, column_number
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    relative_path,
                    item.code,
                    item.severity,
                    item.message,
                    item.source.line if item.source else None,
                    item.source.column if item.source else None,
                )
                for item in diagnostics
            ),
        )

    def load_imports(self) -> ImportScanResult:
        file_rows = list(
            self.connection.execute("SELECT path FROM python_files ORDER BY path")
        )
        import_rows = self.connection.execute(
            """
            SELECT file_path, module, line, column_number, scope, import_kind
            FROM imports
            ORDER BY file_path, line, column_number, module
            """
        )
        diagnostic_rows = self.connection.execute(
            """
            SELECT file_path, code, severity, message, line, column_number
            FROM source_diagnostics
            ORDER BY file_path, line, code
            """
        )
        imports = tuple(
            ImportEvidence(
                module=str(row["module"]),
                source=SourceLocation(
                    self.project_root / str(row["file_path"]),
                    line=row["line"],
                    column=row["column_number"],
                ),
                scope=str(row["scope"]),
                kind=str(row["import_kind"]),
            )
            for row in import_rows
        )
        diagnostics = tuple(
            Diagnostic(
                code=str(row["code"]),
                severity=str(row["severity"]),
                message=str(row["message"]),
                source=SourceLocation(
                    self.project_root / str(row["file_path"]),
                    line=row["line"],
                    column=row["column_number"],
                ),
            )
            for row in diagnostic_rows
        )
        files = tuple(self.project_root / str(row["path"]) for row in file_rows)
        return ImportScanResult(imports=imports, diagnostics=diagnostics, files=files)

    def replace_manifests(
        self,
        result: ManifestParseResult,
        digests: Mapping[str, str],
    ) -> None:
        self.connection.execute("DELETE FROM manifest_files")
        self.connection.execute("DELETE FROM declarations")
        self.connection.execute("DELETE FROM manifest_diagnostics")
        self.connection.executemany(
            "INSERT INTO manifest_files(path, digest) VALUES (?, ?)",
            sorted(digests.items()),
        )
        self.connection.executemany(
            """
            INSERT INTO declarations(
                source_path, line, column_number, raw_requirement,
                dependency_group, declaration_kind, origin_json, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    self._relative(item.source.path),
                    item.source.line,
                    item.source.column,
                    item.raw_requirement,
                    item.group,
                    item.kind,
                    json.dumps(dict(item.origin), sort_keys=True),
                    json.dumps(dict(item.metadata), sort_keys=True),
                )
                for item in result.declarations
            ),
        )
        self.connection.executemany(
            """
            INSERT INTO manifest_diagnostics(
                code, severity, message, source_path, line, column_number
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    item.code,
                    item.severity,
                    item.message,
                    self._relative(item.source.path) if item.source else None,
                    item.source.line if item.source else None,
                    item.source.column if item.source else None,
                )
                for item in result.diagnostics
            ),
        )

    def load_manifests(self) -> ManifestParseResult:
        file_rows = list(
            self.connection.execute("SELECT path FROM manifest_files ORDER BY path")
        )
        declaration_rows = self.connection.execute(
            """
            SELECT source_path, line, column_number, raw_requirement,
                   dependency_group, declaration_kind, origin_json, metadata_json
            FROM declarations
            ORDER BY source_path, line, raw_requirement
            """
        )
        diagnostic_rows = self.connection.execute(
            """
            SELECT code, severity, message, source_path, line, column_number
            FROM manifest_diagnostics
            ORDER BY source_path, line, code
            """
        )
        declarations = tuple(
            PythonRequirement.from_requirement(
                str(row["raw_requirement"]),
                source=SourceLocation(
                    self.project_root / str(row["source_path"]),
                    line=row["line"],
                    column=row["column_number"],
                ),
                group=str(row["dependency_group"]),
                kind=str(row["declaration_kind"]),
                origin=json.loads(row["origin_json"]),
                metadata=parse_evidence_json(str(row["metadata_json"]).encode("utf-8")),
            )
            for row in declaration_rows
        )
        diagnostics = tuple(
            Diagnostic(
                code=str(row["code"]),
                severity=str(row["severity"]),
                message=str(row["message"]),
                source=(
                    SourceLocation(
                        self.project_root / str(row["source_path"]),
                        line=row["line"],
                        column=row["column_number"],
                    )
                    if row["source_path"] is not None
                    else None
                ),
            )
            for row in diagnostic_rows
        )
        files = tuple(self.project_root / str(row["path"]) for row in file_rows)
        return ManifestParseResult(
            declarations=declarations,
            diagnostics=diagnostics,
            files=files,
        )

    def replace_analysis(self, report: AnalysisReport) -> None:
        self.connection.execute("DELETE FROM findings")
        self.connection.executemany(
            """
            INSERT INTO findings(
                code, package, severity, message, locations_json, details_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                (
                    item.code,
                    item.package.name,
                    item.severity,
                    item.message,
                    json.dumps(
                        [
                            location.to_dict(self.project_root)
                            for location in item.locations
                        ],
                        sort_keys=True,
                    ),
                    json.dumps(
                        {
                            **item.package.to_dict(),
                            **dict(item.details),
                        },
                        sort_keys=True,
                    ),
                )
                for item in report.findings
            ),
        )

    @measured("storage.evidence")
    def replace_evidence(self, bundles: Sequence[EvidenceBundle]) -> None:
        """Replace the normalized repository snapshot inside the caller's transaction."""
        self.connection.execute("DELETE FROM projects")
        for bundle in bundles:
            project = bundle.project
            self.connection.execute(
                """
                INSERT INTO projects(
                    project_id, project_root, language, ecosystem, manager,
                    manifests_json, locks_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project.project_id,
                    project.root.as_posix(),
                    project.language,
                    project.ecosystem,
                    project.manager,
                    json.dumps(
                        [path.as_posix() for path in project.manifests],
                        sort_keys=True,
                    ),
                    json.dumps(
                        [path.as_posix() for path in project.locks],
                        sort_keys=True,
                    ),
                ),
            )
            self.connection.executemany(
                """
                INSERT INTO normalized_declarations(
                    project_id, ecosystem, package, display_name, purl,
                    constraint_raw, constraint_scheme, constraint_normalized,
                    source_path, line, column_number, scope, declaration_kind,
                    marker, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (
                        item.project_id,
                        item.package.ecosystem,
                        item.package.name,
                        item.package.display_name,
                        item.package.purl,
                        item.constraint.raw,
                        item.constraint.scheme,
                        item.constraint.normalized,
                        self._relative(item.source.path),
                        item.source.line,
                        item.source.column,
                        item.scope,
                        item.kind,
                        item.marker,
                        json.dumps(dict(item.metadata), sort_keys=True, default=str),
                    )
                    for item in bundle.declarations
                ),
            )
            self.connection.executemany(
                """
                INSERT INTO resolved_dependencies(
                    project_id, ecosystem, package, display_name, purl, version,
                    source_path, line, column_number, direct, integrity, instance_id,
                    origin_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (
                        item.project_id,
                        item.package.ecosystem,
                        item.package.name,
                        item.package.display_name,
                        item.package.purl,
                        item.version,
                        self._relative(item.source.path),
                        item.source.line,
                        item.source.column,
                        int(item.direct),
                        item.integrity,
                        item.instance_id,
                        json.dumps(dict(item.origin), sort_keys=True),
                        json.dumps(dict(item.metadata), sort_keys=True),
                    )
                    for item in bundle.resolved
                ),
            )
            self.connection.executemany(
                """
                INSERT INTO dependency_edges(
                    project_id, parent_ecosystem, parent_package, parent_version,
                    parent_instance_id, child_ecosystem, child_package,
                    child_display_name, child_purl, child_version, child_instance_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (
                        item.project_id,
                        item.package.ecosystem,
                        item.package.name,
                        item.version,
                        item.instance_id,
                        link.package.ecosystem,
                        link.package.name,
                        link.package.display_name,
                        link.package.purl,
                        link.version,
                        link.instance_id,
                    )
                    for item in bundle.resolved
                    for link in (
                        item.dependency_links
                        or tuple(
                            ResolvedDependencyLink(package=child)
                            for child in item.dependencies
                        )
                    )
                ),
            )
            self.connection.executemany(
                """
                INSERT INTO usages(
                    project_id, language, reference, source_path, line,
                    column_number, scope, usage_kind, mapped_ecosystem,
                    mapped_package, mapped_display_name, mapped_purl,
                    mapping_confidence, mapping_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (
                        item.project_id,
                        item.language,
                        item.reference,
                        self._relative(item.source.path),
                        item.source.line,
                        item.source.column,
                        item.scope,
                        item.kind,
                        (
                            item.mapped_package.ecosystem
                            if item.mapped_package is not None
                            else None
                        ),
                        (
                            item.mapped_package.name
                            if item.mapped_package is not None
                            else None
                        ),
                        (
                            item.mapped_package.display_name
                            if item.mapped_package is not None
                            else None
                        ),
                        (
                            item.mapped_package.purl
                            if item.mapped_package is not None
                            else None
                        ),
                        item.mapping_confidence.value,
                        item.mapping_reason,
                    )
                    for item in bundle.usages
                ),
            )
            self.connection.executemany(
                """
                INSERT INTO normalized_source_files(project_id, source_path)
                VALUES (?, ?)
                """,
                (
                    (project.project_id, self._relative(path))
                    for path in bundle.source_files
                ),
            )
            self.connection.executemany(
                """
                INSERT INTO capabilities(project_id, name, complete, state, reason)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    (
                        project.project_id,
                        item.name,
                        int(item.complete),
                        item.state.value,
                        item.reason,
                    )
                    for item in bundle.capabilities
                ),
            )
            self.connection.executemany(
                """
                INSERT INTO normalized_diagnostics(
                    project_id, code, severity, message, source_path, line,
                    column_number
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    (
                        project.project_id,
                        item.code,
                        item.severity,
                        item.message,
                        item.source.to_dict(self.project_root)["path"]
                        if item.source
                        else None,
                        item.source.line if item.source else None,
                        item.source.column if item.source else None,
                    )
                    for item in bundle.diagnostics
                ),
            )

    def findings(
        self, *, package: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        return queries.findings(self.connection, package=package, limit=limit)

    def projects(self) -> list[dict[str, Any]]:
        return queries.projects(self.connection)

    def ecosystem_summary(self) -> dict[str, dict[str, int]]:
        return queries.ecosystem_summary(self.connection)

    def dependency_graph(self, project_id: str) -> dict[str, Any]:
        return queries.dependency_graph(self.connection, project_id=project_id)

    def dependency_inventory(
        self,
        *,
        search: str | None = None,
        package: str | None = None,
        ecosystem: str | None = None,
        project_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Aggregate declarations, imports and findings by distribution as structured evidence."""
        if limit < 1:
            raise ValueError("limit must be positive")
        if offset < 0:
            raise ValueError("offset must be non-negative")
        return queries.dependency_inventory(
            self.connection,
            search=search,
            package=package,
            ecosystem=ecosystem,
            project_id=project_id,
            limit=limit,
            offset=offset,
        )

    def _relative(self, path: Path) -> str:
        return Path(path).resolve().relative_to(self.project_root).as_posix()
