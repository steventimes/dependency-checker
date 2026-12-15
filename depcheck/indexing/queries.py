"""Read-only SQLite projections; connection lifetime remains owned by IndexStore."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Any

from packaging.utils import canonicalize_name

from depcheck.evidence.input import parse_evidence_json


def findings(
    connection: sqlite3.Connection, *, package: str | None = None, limit: int = 100
) -> list[dict[str, Any]]:
    if limit < 1:
        raise ValueError("limit must be positive")
    sql = (
        "SELECT code, package, severity, message, locations_json, details_json "
        "FROM findings"
    )
    parameters: list[Any] = []
    if package is not None:
        sql += " WHERE package = ?"
        parameters.append(package)
    sql += " ORDER BY code, package, message LIMIT ?"
    parameters.append(limit)
    rows = connection.execute(sql, parameters)
    return [
        {
            "code": str(row["code"]),
            "package": str(row["package"]),
            "severity": str(row["severity"]),
            "message": str(row["message"]),
            "locations": json.loads(str(row["locations_json"])),
            "details": json.loads(str(row["details_json"])),
        }
        for row in rows
    ]


def projects(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    capabilities: dict[str, dict[str, dict[str, Any]]] = {}
    for row in connection.execute(
        """
        SELECT project_id, name, complete, state, reason
        FROM capabilities
        ORDER BY project_id, name
        """
    ):
        capabilities.setdefault(str(row["project_id"]), {})[str(row["name"])] = {
            "complete": bool(row["complete"]),
            "state": str(row["state"]),
            "reason": row["reason"],
        }
    source_files: dict[str, list[str]] = {}
    for row in connection.execute(
        """
        SELECT project_id, source_path
        FROM normalized_source_files
        ORDER BY project_id, source_path
        """
    ):
        source_files.setdefault(str(row["project_id"]), []).append(
            str(row["source_path"])
        )
    rows = connection.execute(
        """
        SELECT project_id, project_root, language, ecosystem, manager
        FROM projects
        ORDER BY project_id
        """
    )
    return [
        {
            "project_id": str(row["project_id"]),
            "root": str(row["project_root"]),
            "language": str(row["language"]),
            "ecosystem": str(row["ecosystem"]),
            "manager": str(row["manager"]),
            "capabilities": capabilities.get(str(row["project_id"]), {}),
            "source_file_count": len(source_files.get(str(row["project_id"]), [])),
            "source_files": source_files.get(str(row["project_id"]), []),
        }
        for row in rows
    ]


def ecosystem_summary(connection: sqlite3.Connection) -> dict[str, dict[str, int]]:
    rows = connection.execute(
        """
        SELECT p.ecosystem,
               COUNT(*) AS project_count,
               SUM(COALESCE(d.total, 0)) AS declaration_count,
               SUM(COALESCE(u.total, 0)) AS usage_count,
               SUM(COALESCE(s.total, 0)) AS source_file_count
        FROM projects AS p
        LEFT JOIN (
            SELECT project_id, COUNT(*) AS total
            FROM normalized_declarations GROUP BY project_id
        ) AS d
          ON d.project_id = p.project_id
        LEFT JOIN (
            SELECT project_id, COUNT(*) AS total
            FROM usages GROUP BY project_id
        ) AS u
          ON u.project_id = p.project_id
        LEFT JOIN (
            SELECT project_id, COUNT(*) AS total
            FROM normalized_source_files GROUP BY project_id
        ) AS s
          ON s.project_id = p.project_id
        GROUP BY p.ecosystem
        ORDER BY lower(p.ecosystem)
        """
    )
    return {
        str(row["ecosystem"]): {
            "project_count": int(row["project_count"]),
            "declaration_count": int(row["declaration_count"]),
            "usage_count": int(row["usage_count"]),
            "source_file_count": int(row["source_file_count"]),
        }
        for row in rows
    }


def dependency_graph(connection: sqlite3.Connection, project_id: str) -> dict[str, Any]:
    nodes = [
        dict(row)
        for row in connection.execute(
            "SELECT ecosystem, package, version, instance_id, direct "
            "FROM resolved_dependencies WHERE project_id=? "
            "ORDER BY ecosystem, package, version, instance_id LIMIT 20001",
            (project_id,),
        )
    ]
    edges = [
        dict(row)
        for row in connection.execute(
            "SELECT * FROM dependency_edges WHERE project_id=? "
            "ORDER BY parent_ecosystem, parent_package, parent_version, parent_instance_id, "
            "child_ecosystem, child_package, child_version, child_instance_id LIMIT 100001",
            (project_id,),
        )
    ]
    declarations = [
        dict(row)
        for row in connection.execute(
            "SELECT ecosystem, package, source_path, line, column_number "
            "FROM normalized_declarations WHERE project_id=? AND declaration_kind='direct' "
            "ORDER BY ecosystem, package, source_path, line LIMIT 20001",
            (project_id,),
        )
    ]
    resolution = connection.execute(
        "SELECT complete FROM capabilities WHERE project_id=? AND name='resolution'",
        (project_id,),
    ).fetchone()
    return {
        "nodes": nodes[:20000],
        "edges": edges[:100000],
        "declarations": declarations[:20000],
        "resolution_complete": bool(resolution and resolution[0]),
        "truncated": len(nodes) > 20000
        or len(edges) > 100000
        or len(declarations) > 20000,
    }


def dependency_inventory(
    connection: sqlite3.Connection,
    *,
    search: str | None,
    package: str | None,
    ecosystem: str | None,
    project_id: str | None,
    limit: int,
    offset: int,
) -> list[dict[str, Any]]:
    if limit < 1:
        raise ValueError("limit must be positive")
    if offset < 0:
        raise ValueError("offset must be non-negative")
    _register_inventory_functions(connection)
    needle = (search or "").strip().lower()
    if not needle:
        keys = _inventory_candidate_keys(
            connection,
            needle="",
            package=package,
            ecosystem=ecosystem,
            project_id=project_id,
            limit=limit,
            offset=offset,
        )
        records = _assemble_inventory_records(connection, keys)
        _attach_inventory_findings(connection, records)
        return records

    # Search candidates are a superset of the matching records: a display
    # name or purl from a later evidence row can nominate a record whose
    # first-seen display name or purl does not match. Assemble candidates
    # in page-sized chunks and verify each record exactly, so evidence is
    # only built for candidates up to the end of the requested page.
    candidates = _inventory_candidate_keys(
        connection,
        needle=needle,
        package=package,
        ecosystem=ecosystem,
        project_id=project_id,
        limit=None,
        offset=0,
    )
    results: list[dict[str, Any]] = []
    skipped = 0
    index = 0
    while index < len(candidates) and len(results) < limit:
        remaining = (offset - skipped) + (limit - len(results))
        chunk = candidates[index : index + remaining]
        index += len(chunk)
        for record in _assemble_inventory_records(connection, chunk):
            if not _normalized_record_matches(record, needle):
                continue
            if skipped < offset:
                skipped += 1
                continue
            results.append(record)
            if len(results) == limit:
                break
    _attach_inventory_findings(connection, results)
    return results


# Declaration metadata aliases are searchable only for the record kinds
# that define them. The json_valid/json_type guards keep malformed or
# non-array metadata from aborting the candidate scan; assembling a
# matching record still parses its metadata exactly as before.
_ALIAS_SEARCH_SQL = """
CASE WHEN json_valid(item.metadata_json) THEN (
    (json_extract(item.metadata_json, '$.yarn_kind') = 'lock-record' AND (
        depcheck_contains(
            json_extract(item.metadata_json, '$.installation_name'), ?)
        OR depcheck_contains(
            json_extract(item.metadata_json, '$.descriptor'), ?)))
    OR
    (json_extract(item.metadata_json, '$.gradle_kind') = 'catalog-library' AND (
        depcheck_contains(
            json_extract(item.metadata_json, '$.gradle_catalog_alias'), ?)
        OR depcheck_contains(
            json_extract(item.metadata_json, '$.accessor_path'), ?)
        OR depcheck_contains(
            json_extract(item.metadata_json, '$.catalog_file'), ?)
        OR EXISTS (
            SELECT 1 FROM json_each(
                CASE WHEN json_type(item.metadata_json, '$.bundles') = 'array'
                     THEN item.metadata_json ELSE '{}' END,
                '$.bundles')
            WHERE depcheck_contains(json_extract(value, '$.alias'), ?))))
) ELSE 0 END
"""


def _register_inventory_functions(connection: sqlite3.Connection) -> None:
    """Expose exact Python normalization to SQL candidate filtering.

    SQLite's built-in lower() is ASCII-only and it has no equivalent of
    PyPI canonicalization or Unicode case folding, so pushing those
    conditions into SQL without these functions would change which
    packages match. Registration is connection-local and read-only.
    """
    connection.create_function("depcheck_lower", 1, _lower_text, deterministic=True)
    connection.create_function(
        "depcheck_canonical", 1, _canonical_text, deterministic=True
    )
    connection.create_function(
        "depcheck_casefold", 1, _casefold_text, deterministic=True
    )
    connection.create_function(
        "depcheck_contains", 2, _contains_lower, deterministic=True
    )


def _lower_text(value: Any) -> str | None:
    return None if value is None else str(value).lower()


def _canonical_text(value: Any) -> str | None:
    return None if value is None else str(canonicalize_name(str(value)))


def _casefold_text(value: Any) -> str | None:
    return None if value is None else str(value).casefold()


def _contains_lower(value: Any, needle: str) -> int:
    return int(bool(value) and needle in str(value).lower())


def _inventory_candidate_keys(
    connection: sqlite3.Connection,
    *,
    needle: str,
    package: str | None,
    ecosystem: str | None,
    project_id: str | None,
    limit: int | None,
    offset: int,
) -> list[tuple[str, str, str]]:
    """Distinct record identities matching the filters, in inventory order.

    Project, ecosystem, package (with per-ecosystem normalization) and
    search conditions are evaluated in SQL over identity columns only;
    detailed evidence is assembled afterwards for the selected keys.
    A record identity is (project_id, lower(ecosystem), package), which
    keeps case variants of a package as distinct records.
    """
    sources = (
        (
            "normalized_declarations",
            "depcheck_lower(item.ecosystem)",
            "item.package",
            "item.display_name",
            "item.purl",
            _ALIAS_SEARCH_SQL,
            6,
            "",
        ),
        (
            "resolved_dependencies",
            "depcheck_lower(item.ecosystem)",
            "item.package",
            "item.display_name",
            "item.purl",
            "",
            0,
            "",
        ),
        (
            "usages",
            "COALESCE(depcheck_lower(item.mapped_ecosystem), 'none')",
            "item.mapped_package",
            "COALESCE(item.mapped_display_name, 'None')",
            "item.mapped_purl",
            "depcheck_contains(item.reference, ?)",
            1,
            "item.mapped_package IS NOT NULL",
        ),
    )
    selects: list[str] = []
    parameters: list[Any] = []
    for (
        table,
        ecosystem_sql,
        package_sql,
        display_sql,
        purl_sql,
        extra_sql,
        extra_count,
        base,
    ) in sources:
        conditions = [base] if base else []
        if project_id is not None:
            conditions.append("item.project_id = ?")
            parameters.append(project_id)
        if ecosystem is not None:
            conditions.append(f"{ecosystem_sql} = ?")
            parameters.append(ecosystem.lower())
        if package is not None:
            conditions.append(
                f"CASE {ecosystem_sql}"
                f" WHEN 'pypi' THEN depcheck_canonical({package_sql}) = ?"
                f" WHEN 'cmake' THEN depcheck_casefold({package_sql}) = ?"
                f" ELSE {package_sql} = ? END"
            )
            parameters.extend(
                (str(canonicalize_name(package)), package.casefold(), package)
            )
        if needle:
            searchable = [
                f"depcheck_contains({package_sql}, ?)",
                f"depcheck_contains({display_sql}, ?)",
                f"depcheck_contains({purl_sql}, ?)",
            ]
            parameters.extend((needle, needle, needle))
            if extra_sql:
                searchable.append(extra_sql)
                parameters.extend([needle] * extra_count)
            conditions.append("(" + " OR ".join(searchable) + ")")
        where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
        selects.append(
            f"SELECT item.project_id AS project_id,"
            f" {ecosystem_sql} AS ecosystem_lower,"
            f" {package_sql} AS package"
            f" FROM {table} AS item"
            f" JOIN projects AS project"
            f" ON project.project_id = item.project_id"
            f"{where}"
        )
    sql = (
        "SELECT project_id, ecosystem_lower, package FROM ("
        + " UNION ".join(selects)
        + ") ORDER BY project_id, ecosystem_lower, package"
    )
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        parameters.extend((limit, offset))
    return [
        (str(row["project_id"]), str(row["ecosystem_lower"]), str(row["package"]))
        for row in connection.execute(sql, parameters)
    ]


def _chunks(values: list[Any], size: int) -> list[list[Any]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


def _assemble_inventory_records(
    connection: sqlite3.Connection, keys: list[tuple[str, str, str]]
) -> list[dict[str, Any]]:
    """Build complete evidence records for exactly the selected keys."""
    records: dict[tuple[str, str, str], dict[str, Any]] = {}
    for chunk in _chunks(keys, 400):
        chunk_keys = set(chunk)
        project_ids = sorted({key[0] for key in chunk})
        placeholders = ", ".join("?" * len(project_ids))
        projects = {
            str(row["project_id"]): row
            for row in connection.execute(
                "SELECT project_id, ecosystem, manager FROM projects"
                f" WHERE project_id IN ({placeholders})",
                project_ids,
            )
        }
        coverage: dict[str, dict[str, bool]] = {}
        for row in connection.execute(
            "SELECT project_id, name, complete FROM capabilities"
            f" WHERE project_id IN ({placeholders})",
            project_ids,
        ):
            coverage.setdefault(str(row["project_id"]), {})[str(row["name"])] = bool(
                row["complete"]
            )
        error_projects = {
            str(row["project_id"])
            for row in connection.execute(
                "SELECT DISTINCT project_id FROM normalized_diagnostics"
                f" WHERE severity='error' AND project_id IN ({placeholders})",
                project_ids,
            )
        }

        def record_for(
            row: sqlite3.Row,
            *,
            ecosystem_key: str = "ecosystem",
            package_key: str = "package",
            display_key: str = "display_name",
            purl_key: str = "purl",
        ) -> dict[str, Any] | None:
            row_project_id = str(row["project_id"])
            row_ecosystem = str(row[ecosystem_key])
            row_package = str(row[package_key])
            key = (row_project_id, row_ecosystem.lower(), row_package)
            if key not in chunk_keys:
                return None
            states = coverage.get(row_project_id, {})
            return records.setdefault(
                key,
                {
                    "project_id": row_project_id,
                    "ecosystem": row_ecosystem,
                    "manager": str(projects[row_project_id]["manager"]),
                    "package": row_package,
                    "display_name": str(row[display_key]),
                    "purl": row[purl_key],
                    "declared": False,
                    "imported": False,
                    "resolved_version": None,
                    "resolved_versions": [],
                    "declarations": [],
                    "usages": [],
                    "imports": [],
                    "findings": [],
                    "evidence_complete": bool(states)
                    and all(states.values())
                    and row_project_id not in error_projects,
                    "usage_complete": all(
                        states.get(name, False) for name in ("usage", "mapping")
                    ),
                },
            )

        pairs = sorted({(key[0], key[2]) for key in chunk})
        pair_values = ", ".join("(?, ?)" for _ in pairs)
        pair_conditions = f"(item.project_id, item.package) IN (VALUES {pair_values})"
        pair_parameters = [value for pair in pairs for value in pair]
        declaration_rows = connection.execute(
            f"""
            SELECT item.project_id, item.ecosystem, item.package,
                   item.display_name, item.purl,
                   item.constraint_raw, item.constraint_scheme,
                   item.constraint_normalized,
                   item.source_path, item.line, item.column_number, item.scope,
                   item.declaration_kind, item.marker, item.metadata_json
            FROM normalized_declarations AS item
            WHERE {pair_conditions}
            ORDER BY item.project_id, item.ecosystem, item.package,
                     item.source_path, item.line, item.rowid
            """,
            pair_parameters,
        )
        for row in declaration_rows:
            record = record_for(row)
            if record is None:
                continue
            record["declarations"].append(
                {
                    "constraint": {
                        "raw": str(row["constraint_raw"]),
                        "scheme": str(row["constraint_scheme"]),
                        "normalized": row["constraint_normalized"],
                    },
                    "scope": str(row["scope"]),
                    "kind": str(row["declaration_kind"]),
                    "marker": row["marker"],
                    "metadata": json.loads(str(row["metadata_json"])),
                    "location": _row_location(row, "source_path"),
                }
            )

        resolved_rows = connection.execute(
            f"""
            SELECT item.project_id, item.ecosystem, item.package,
                   item.display_name, item.purl, item.version,
                   item.source_path, item.line, item.column_number, item.direct,
                   item.integrity, item.instance_id,
                   item.origin_json, item.metadata_json
            FROM resolved_dependencies AS item
            WHERE {pair_conditions}
            ORDER BY item.project_id, item.ecosystem, item.package,
                     item.version, item.rowid
            """,
            pair_parameters,
        )
        for row in resolved_rows:
            record = record_for(row)
            if record is not None:
                record["resolved_versions"].append(str(row["version"]))
                origin = json.loads(row["origin_json"])
                record.setdefault("resolutions", []).append(
                    {
                        "version": row["version"],
                        "instance": row["instance_id"],
                        "purl": row["purl"],
                        "origin": origin,
                        "metadata": parse_evidence_json(
                            str(row["metadata_json"]).encode("utf-8")
                        ),
                        "location": _row_location(row, "source_path"),
                    }
                )
                if origin.get("public") is False:
                    record["purl"] = None

        usage_pair_conditions = (
            f"(item.project_id, item.mapped_package) IN (VALUES {pair_values})"
        )
        usage_rows = connection.execute(
            f"""
            SELECT item.project_id, item.language, item.reference,
                   item.source_path, item.line,
                   item.column_number, item.scope, item.usage_kind,
                   item.mapped_ecosystem,
                   item.mapped_package, item.mapped_display_name,
                   item.mapped_purl,
                   item.mapping_confidence, item.mapping_reason
            FROM usages AS item
            WHERE item.mapped_package IS NOT NULL AND ({usage_pair_conditions})
            ORDER BY item.project_id, item.mapped_ecosystem, item.mapped_package,
                     item.source_path, item.line, item.rowid
            """,
            pair_parameters,
        )
        for row in usage_rows:
            record = record_for(
                row,
                ecosystem_key="mapped_ecosystem",
                package_key="mapped_package",
                display_key="mapped_display_name",
                purl_key="mapped_purl",
            )
            if record is None:
                continue
            usage = {
                "language": str(row["language"]),
                "reference": str(row["reference"]),
                "scope": str(row["scope"]),
                "kind": str(row["usage_kind"]),
                "mapping_confidence": str(row["mapping_confidence"]),
                "mapping_reason": row["mapping_reason"],
                "location": _row_location(row, "source_path"),
            }
            record["usages"].append(usage)
            if usage["kind"] not in {"tool", "command", "configuration"}:
                record["imports"].append(usage)

    results: list[dict[str, Any]] = []
    for key in keys:
        record = records.get(key)
        if record is None:
            continue
        versions = sorted(set(record["resolved_versions"]))
        record["resolved_versions"] = versions
        record["resolved_version"] = versions[0] if len(versions) == 1 else None
        record["declared"] = bool(record["declarations"])
        record["imported"] = bool(record["imports"])
        results.append(record)
    return results


def _attach_inventory_findings(
    connection: sqlite3.Connection, records: list[dict[str, Any]]
) -> None:
    """Attach every finding for the selected records' packages.

    Findings are fetched by package only after the inventory page is
    known, so a target package's findings are never crowded out by
    unrelated findings elsewhere in a large index. Project/ecosystem
    association and the legacy PyPI fallback keep their prior meaning.
    """
    if not records:
        return
    findings_by_identity: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    legacy_python_findings: dict[str, list[dict[str, Any]]] = {}
    packages = sorted({str(record["package"]) for record in records})
    for chunk in _chunks(packages, 400):
        placeholders = ", ".join("?" * len(chunk))
        rows = connection.execute(
            "SELECT code, package, severity, message, locations_json, details_json"
            f" FROM findings WHERE package IN ({placeholders})"
            " ORDER BY code, package, message, id",
            chunk,
        )
        for row in rows:
            finding = {
                "code": str(row["code"]),
                "package": str(row["package"]),
                "severity": str(row["severity"]),
                "message": str(row["message"]),
                "locations": json.loads(str(row["locations_json"])),
                "details": json.loads(str(row["details_json"])),
            }
            details = finding["details"]
            finding_project = details.get("project_id")
            finding_ecosystem = details.get("ecosystem")
            if finding_project and finding_ecosystem:
                key = (
                    str(finding_project),
                    str(finding_ecosystem).lower(),
                    finding["package"],
                )
                findings_by_identity.setdefault(key, []).append(finding)
            else:
                legacy_python_findings.setdefault(finding["package"], []).append(
                    finding
                )
    for record in records:
        key = (
            str(record["project_id"]),
            str(record["ecosystem"]).lower(),
            str(record["package"]),
        )
        record["findings"] = findings_by_identity.get(key, [])
        if not record["findings"] and str(record["ecosystem"]).lower() == "pypi":
            record["findings"] = legacy_python_findings.get(
                str(record["package"]),
                [],
            )


def _normalized_record_matches(record: Mapping[str, Any], needle: str) -> bool:
    searchable = [
        record.get("package"),
        record.get("display_name"),
        record.get("purl"),
        *(
            usage.get("reference")
            for usage in record.get("usages", [])
            if isinstance(usage, Mapping)
        ),
    ]
    for declaration in record.get("declarations", []):
        metadata = declaration.get("metadata", {})
        if metadata.get("yarn_kind") == "lock-record":
            searchable.extend(
                metadata.get(key) for key in ("installation_name", "descriptor")
            )
        if metadata.get("gradle_kind") == "catalog-library":
            searchable.extend(
                metadata.get(key)
                for key in ("gradle_catalog_alias", "accessor_path", "catalog_file")
            )
            searchable.extend(
                bundle.get("alias") for bundle in metadata.get("bundles", [])
            )
    return any(needle in str(value).lower() for value in searchable if value)


def _row_location(row: sqlite3.Row, path_key: str) -> dict[str, Any]:
    location: dict[str, Any] = {"path": str(row[path_key])}
    if row["line"] is not None:
        location["line"] = int(row["line"])
    if row["column_number"] is not None:
        location["column"] = int(row["column_number"])
    return location
