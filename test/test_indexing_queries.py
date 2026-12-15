"""Paged dependency inventory queries over a synthetic index.

The tables mirror the columns ``depcheck.indexing.queries`` reads; rows are
inserted directly so large-index boundaries can be exercised without
scanning a repository.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from depcheck.indexing.queries import dependency_inventory

_SCHEMA = """
CREATE TABLE projects (
    project_id TEXT PRIMARY KEY,
    project_root TEXT NOT NULL,
    language TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    manager TEXT NOT NULL,
    manifests_json TEXT NOT NULL,
    locks_json TEXT NOT NULL
);
CREATE TABLE capabilities (
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    complete INTEGER NOT NULL,
    state TEXT NOT NULL,
    reason TEXT,
    PRIMARY KEY(project_id, name)
);
CREATE TABLE normalized_diagnostics (
    project_id TEXT NOT NULL,
    code TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    source_path TEXT,
    line INTEGER,
    column_number INTEGER
);
CREATE TABLE normalized_declarations (
    project_id TEXT NOT NULL,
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
CREATE TABLE resolved_dependencies (
    project_id TEXT NOT NULL,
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
CREATE TABLE usages (
    project_id TEXT NOT NULL,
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
CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL,
    package TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    locations_json TEXT NOT NULL,
    details_json TEXT NOT NULL
);
"""


def _connection() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript(_SCHEMA)
    return connection


def _project(connection: sqlite3.Connection, project_id: str = "p1") -> None:
    connection.execute(
        "INSERT INTO projects VALUES (?, '.', 'python', 'PyPI', 'pip', '[]', '[]')",
        (project_id,),
    )
    for name in ("usage", "mapping"):
        connection.execute(
            "INSERT INTO capabilities VALUES (?, ?, 1, 'complete', NULL)",
            (project_id, name),
        )


def _declaration(
    connection: sqlite3.Connection,
    package: str,
    *,
    project_id: str = "p1",
    ecosystem: str = "PyPI",
    display_name: str | None = None,
    constraint: str = ">=1",
    source_path: str = "pyproject.toml",
    line: int = 1,
    metadata: dict[str, Any] | None = None,
    metadata_json: str | None = None,
) -> None:
    connection.execute(
        "INSERT INTO normalized_declarations VALUES "
        "(?, ?, ?, ?, NULL, ?, 'pep508', NULL, ?, ?, 1, 'runtime', 'direct',"
        " NULL, ?)",
        (
            project_id,
            ecosystem,
            package,
            display_name if display_name is not None else package,
            constraint,
            source_path,
            line,
            metadata_json if metadata_json is not None else json.dumps(metadata or {}),
        ),
    )


def _resolved(
    connection: sqlite3.Connection,
    package: str,
    *,
    project_id: str = "p1",
    ecosystem: str = "PyPI",
    display_name: str | None = None,
    version: str = "1.0",
) -> None:
    connection.execute(
        "INSERT INTO resolved_dependencies VALUES "
        "(?, ?, ?, ?, NULL, ?, 'uv.lock', 1, 1, 1, NULL, NULL, '{}', '{}')",
        (
            project_id,
            ecosystem,
            package,
            display_name if display_name is not None else package,
            version,
        ),
    )


def _usage(
    connection: sqlite3.Connection,
    package: str,
    reference: str,
    *,
    project_id: str = "p1",
    ecosystem: str = "PyPI",
    source_path: str = "main.py",
    line: int = 1,
) -> None:
    connection.execute(
        "INSERT INTO usages VALUES "
        "(?, 'python', ?, ?, ?, 1, 'runtime', 'import', ?, ?, ?, NULL,"
        " 'high', NULL)",
        (project_id, reference, source_path, line, ecosystem, package, package),
    )


def _finding(
    connection: sqlite3.Connection,
    code: str,
    package: str,
    *,
    details: dict[str, Any] | None = None,
    details_json: str | None = None,
) -> None:
    connection.execute(
        "INSERT INTO findings(code, package, severity, message, locations_json,"
        " details_json) VALUES (?, ?, 'warning', ?, '[]', ?)",
        (
            code,
            package,
            f"{code} for {package}",
            details_json if details_json is not None else json.dumps(details or {}),
        ),
    )


def _inventory(
    connection: sqlite3.Connection, **overrides: Any
) -> list[dict[str, Any]]:
    arguments: dict[str, Any] = {
        "search": None,
        "package": None,
        "ecosystem": None,
        "project_id": None,
        "limit": 100,
        "offset": 0,
    }
    arguments.update(overrides)
    return dependency_inventory(connection, **arguments)


def test_target_finding_beyond_first_10000_global_findings_is_returned() -> None:
    connection = _connection()
    _project(connection)
    _declaration(connection, "target-pkg")
    _declaration(connection, "legacy-pkg")
    # Fillers sort ahead of both target findings, pushing each target past
    # the old whole-index 10,000-finding truncation point.
    connection.executemany(
        "INSERT INTO findings(code, package, severity, message, locations_json,"
        " details_json) VALUES ('a.filler', ?, 'warning', 'filler', '[]', ?)",
        [
            (
                f"filler-{index:05d}",
                json.dumps({"project_id": "p1", "ecosystem": "PyPI"}),
            )
            for index in range(10_000)
        ],
    )
    _finding(
        connection,
        "z.target",
        "target-pkg",
        details={"project_id": "p1", "ecosystem": "PyPI"},
    )
    _finding(connection, "z.legacy", "legacy-pkg")

    (target,) = _inventory(
        connection, package="target-pkg", ecosystem="PyPI", project_id="p1"
    )
    assert [finding["code"] for finding in target["findings"]] == ["z.target"]

    (legacy,) = _inventory(
        connection, package="legacy-pkg", ecosystem="PyPI", project_id="p1"
    )
    assert [finding["code"] for finding in legacy["findings"]] == ["z.legacy"]


def test_paged_inventory_only_assembles_page_evidence() -> None:
    connection = _connection()
    _project(connection)
    _declaration(connection, "aaa")
    # Evidence belonging to records outside the requested page must not be
    # read or parsed at all.
    _declaration(connection, "zzz-other", metadata_json="{invalid")
    _finding(connection, "a.other", "zzz-other", details_json="{invalid")

    (record,) = _inventory(connection, limit=1, offset=0)
    assert record["package"] == "aaa"
    assert record["findings"] == []

    (searched,) = _inventory(connection, search="aaa", limit=1, offset=0)
    assert searched["package"] == "aaa"


def test_inventory_pages_keep_order_and_duplicate_declarations() -> None:
    connection = _connection()
    _project(connection, "p1")
    _project(connection, "p2")
    for project_id in ("p2", "p1"):
        for package in ("delta", "alpha", "charlie", "bravo"):
            _declaration(connection, package, project_id=project_id)
    # Repeated declarations of one package stay distinct evidence entries.
    _declaration(connection, "alpha", constraint=">=2", source_path="setup.cfg", line=3)
    _declaration(connection, "alpha", constraint=">=1", line=2)
    _resolved(connection, "alpha", version="2.0")
    _resolved(connection, "alpha", version="1.0")
    _usage(connection, "alpha", "alpha", line=5)
    _usage(connection, "alpha", "alpha", line=4)

    full = _inventory(connection, limit=100)
    paged = [
        record
        for offset in range(0, len(full), 3)
        for record in _inventory(connection, limit=3, offset=offset)
    ]
    assert paged == full
    assert [(r["project_id"], r["package"]) for r in full] == [
        ("p1", "alpha"),
        ("p1", "bravo"),
        ("p1", "charlie"),
        ("p1", "delta"),
        ("p2", "alpha"),
        ("p2", "bravo"),
        ("p2", "charlie"),
        ("p2", "delta"),
    ]
    alpha = full[0]
    assert len(alpha["declarations"]) == 3
    assert alpha["resolved_versions"] == ["1.0", "2.0"]
    assert alpha["resolved_version"] is None
    assert [usage["location"]["line"] for usage in alpha["usages"]] == [4, 5]


def test_inventory_package_normalization_by_ecosystem() -> None:
    connection = _connection()
    _project(connection)
    _declaration(connection, "Foo_Bar", ecosystem="PyPI")
    _declaration(connection, "SharedTool", ecosystem="CMake")
    _declaration(connection, "Foo", ecosystem="npm")

    (pypi,) = _inventory(connection, package="foo-bar", ecosystem="pypi")
    assert pypi["package"] == "Foo_Bar"
    (cmake,) = _inventory(connection, package="sharedtool", ecosystem="cmake")
    assert cmake["package"] == "SharedTool"
    # Ecosystems without a normalization rule keep exact package matching.
    assert _inventory(connection, package="foo", ecosystem="npm") == []
    (npm,) = _inventory(connection, package="Foo", ecosystem="npm")
    assert npm["package"] == "Foo"
    # Without an ecosystem filter each row uses its own ecosystem's rule.
    assert [r["package"] for r in _inventory(connection, package="foo-bar")] == [
        "Foo_Bar"
    ]
    assert [r["package"] for r in _inventory(connection, package="sharedtool")] == [
        "SharedTool"
    ]


def test_inventory_search_aliases_references_and_cross_page_order() -> None:
    connection = _connection()
    _project(connection)
    _declaration(
        connection,
        "real-pkg",
        ecosystem="npm",
        metadata={"yarn_kind": "lock-record", "installation_name": "alias-name"},
    )
    _declaration(
        connection,
        "example:lib",
        ecosystem="Gradle",
        metadata={
            "gradle_kind": "catalog-library",
            "gradle_catalog_alias": "libs-example",
            "bundles": [{"alias": "bundle-alias"}],
        },
    )
    for index in range(5):
        package = f"match-{index}"
        _declaration(connection, package)
        _usage(connection, package, "shared_reference", line=index + 1)
    _declaration(connection, "unrelated")

    assert [r["package"] for r in _inventory(connection, search="alias-name")] == [
        "real-pkg"
    ]
    assert [r["package"] for r in _inventory(connection, search="libs-example")] == [
        "example:lib"
    ]
    assert [r["package"] for r in _inventory(connection, search="bundle-alias")] == [
        "example:lib"
    ]

    full = _inventory(connection, search="shared_reference", limit=100)
    paged = [
        record
        for offset in range(0, len(full), 2)
        for record in _inventory(
            connection, search="shared_reference", limit=2, offset=offset
        )
    ]
    assert paged == full
    assert [r["package"] for r in full] == [f"match-{index}" for index in range(5)]
    # A search hit still carries the record's complete evidence.
    assert full[0]["declarations"] and full[0]["usages"]


def test_inventory_search_uses_first_seen_display_name() -> None:
    connection = _connection()
    _project(connection)
    _declaration(connection, "pkg", display_name="Declared Name")
    _resolved(connection, "pkg", display_name="ResolvedOnly Name")

    assert _inventory(connection, search="resolvedonly") == []
    assert [r["package"] for r in _inventory(connection, search="declared")] == ["pkg"]


def test_inventory_findings_stay_scoped_to_project_and_identity() -> None:
    connection = _connection()
    _project(connection, "p1")
    _project(connection, "p2")
    _declaration(connection, "shared", project_id="p1")
    _declaration(connection, "shared", project_id="p2")
    _finding(
        connection,
        "dependency.unused",
        "shared",
        details={"project_id": "p2", "ecosystem": "PyPI"},
    )
    _finding(connection, "dependency.legacy", "shared")

    first, second = _inventory(connection, package="shared", ecosystem="PyPI")
    # p1 has no identity finding, so the legacy finding applies; p2's
    # identity finding takes precedence over the legacy one.
    assert [f["code"] for f in first["findings"]] == ["dependency.legacy"]
    assert [f["code"] for f in second["findings"]] == ["dependency.unused"]
