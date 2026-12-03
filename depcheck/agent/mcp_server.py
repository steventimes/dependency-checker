from __future__ import annotations

import argparse
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import url2pathname

from .paging import bounded_response
from .service import DependencyAgentService

try:
    from mcp.server.fastmcp import Context, FastMCP
    from mcp.types import ToolAnnotations
except ModuleNotFoundError:  # MCP HTTP/ASGI dependencies are optional for the CLI.
    FastMCP = None  # type: ignore[assignment,misc]
    Context = Any  # type: ignore[assignment,misc]


@dataclass(frozen=True, slots=True)
class RootPolicy:
    """Restrict MCP file access to the canonical root chosen at startup."""

    allowed_roots: tuple[Path, ...]

    def __init__(self, allowed_roots: Sequence[Path]) -> None:
        normalized = tuple(
            dict.fromkeys(Path(path).resolve() for path in allowed_roots)
        )
        if not normalized:
            raise ValueError("at least one allowed root is required")
        object.__setattr__(self, "allowed_roots", normalized)

    def resolve(self, value: str) -> Path:
        raw = Path(value)
        candidate = (
            raw.resolve()
            if raw.is_absolute()
            else (self.allowed_roots[0] / raw).resolve()
        )
        if any(
            candidate == root or root in candidate.parents
            for root in self.allowed_roots
        ):
            if not candidate.is_dir():
                raise ValueError(f"project root is not a directory: {candidate}")
            return candidate
        raise PermissionError(f"project root is outside the MCP allowlist: {candidate}")


def create_server(
    *,
    allowed_roots: Sequence[Path] | None = None,
    max_results: int = 50,
) -> Any:
    """Create a read-first FastMCP server; callers choose stdio or test transport."""
    if FastMCP is None:
        raise RuntimeError(
            "MCP support is not installed; install the 'depcheck[agent]' extra"
        )
    if max_results < 1 or max_results > 200:
        raise ValueError("max_results must be between 1 and 200")
    fixed_policy = RootPolicy(tuple(allowed_roots)) if allowed_roots else None
    server = FastMCP(
        "depcheck",
        instructions=(
            "Index and query multi-ecosystem dependency evidence. Tools never modify source "
            "or dependency manifests; update tools return previews only."
        ),
    )
    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
    cache_refresh = ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=True,  # Replaces derived index data, never source files.
        idempotentHint=True,
        openWorldHint=False,
    )

    async def service(
        project_root: str,
        context: Context,
    ) -> DependencyAgentService:
        policy = fixed_policy or await _client_root_policy(context)
        root = policy.resolve(project_root)
        return DependencyAgentService(
            root,
            max_results=max_results,
            authorized_root=next(
                p for p in policy.allowed_roots if root == p or p in root.parents
            ),
        )

    @server.tool(annotations=read_only)
    async def backend_info() -> dict[str, Any]:
        """Identify this running backend without reading repositories or caches."""
        from depcheck.reporting.contracts import backend_info as identity

        return identity()

    @server.tool(annotations=cache_refresh)
    async def index_repository(
        project_root: str = ".",
        context: Context = None,
    ) -> dict[str, Any]:
        """Refresh the local .depcheck cache; never modify source or manifests."""
        return bounded_response(
            (await service(project_root, context)).index_repository()
        )

    @server.tool(annotations=cache_refresh)
    async def scan_repository(
        project_root: str = ".",
        context: Context = None,
    ) -> dict[str, Any]:
        """Scan offline hygiene and refresh .depcheck cache; security is skipped."""
        return bounded_response(
            (await service(project_root, context)).scan_repository()
        )

    @server.tool(annotations=read_only)
    async def repository_context(
        project_root: str = ".",
        context: Context = None,
    ) -> dict[str, Any]:
        """Return index freshness, completeness, Git HEAD, and evidence counts."""
        return bounded_response(
            (await service(project_root, context)).repository_context()
        )

    @server.tool(annotations=read_only)
    async def query_dependencies(
        query: str | None = None,
        project_root: str = ".",
        limit: int = 20,
        ecosystem: str | None = None,
        project_id: str | None = None,
        offset: int = 0,
        evidence_limit: int = 20,
        evidence_offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Search inventory; follow next_offset for more matches without changing filters."""
        return (await service(project_root, context)).query_dependencies(
            query,
            ecosystem=ecosystem,
            project_id=project_id,
            evidence_limit=evidence_limit,
            evidence_offset=evidence_offset,
            limit=limit,
            offset=offset,
        )

    @server.tool(annotations=read_only)
    async def explain_dependency(
        package: str,
        project_root: str = ".",
        ecosystem: str | None = None,
        project_id: str | None = None,
        origin_limit: int = 20,
        origin_depth: int = 32,
        evidence_limit: int = 20,
        evidence_offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Explain declarations, usages and bounded direct-owner paths (1..100 paths, depth 1..64)."""
        return (await service(project_root, context)).explain_dependency(
            package,
            ecosystem=ecosystem,
            project_id=project_id,
            evidence_limit=evidence_limit,
            evidence_offset=evidence_offset,
            origin_limit=origin_limit,
            origin_depth=origin_depth,
        )

    @server.tool(annotations=read_only)
    async def dependency_impact(
        package: str,
        project_root: str = ".",
        ecosystem: str | None = None,
        project_id: str | None = None,
        origin_limit: int = 20,
        origin_depth: int = 32,
        evidence_limit: int = 20,
        evidence_offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """List affected usages/findings and bounded owner paths; unknown graph coverage stays qualified."""
        return (await service(project_root, context)).dependency_impact(
            package,
            ecosystem=ecosystem,
            project_id=project_id,
            evidence_limit=evidence_limit,
            evidence_offset=evidence_offset,
            origin_limit=origin_limit,
            origin_depth=origin_depth,
        )

    @server.tool(annotations=read_only)
    async def plan_dependency_updates(
        updates: dict[str, str],
        project_root: str = ".",
        add_missing: bool = False,
        target_file: str | None = None,
        group: str | None = None,
        ecosystem: str | None = None,
        project_id: str | None = None,
        context: Context = None,
    ) -> dict[str, Any]:
        """Preview requirements or explicit pyproject groups without writing manifests."""
        return bounded_response(
            (await service(project_root, context)).plan_dependency_updates(
                updates,
                add_missing=add_missing,
                target_file=target_file,
                group=group,
                ecosystem=ecosystem,
                project_id=project_id,
            )
        )

    @server.tool(annotations=read_only)
    async def compare_dependency_snapshots(
        before_file: str,
        after_file: str,
        project_root: str = ".",
        limit: int = 20,
        offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Compare relative canonical scan JSON files; follow next_offset for each change collection. No remediation is verified."""
        return bounded_response(
            (await service(project_root, context)).compare_dependency_snapshots(
                before_file, after_file, limit=limit, offset=offset
            )
        )

    @server.tool(annotations=read_only)
    async def inspect_dependency_sbom(
        sbom_file: str,
        project_root: str = ".",
        limit: int = 20,
        offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Inspect a relative CycloneDX JSON file; follow next_offset. SBOM assertions do not establish source usage or security."""
        return bounded_response(
            (await service(project_root, context)).inspect_dependency_sbom(
                sbom_file, limit=limit, offset=offset
            )
        )

    @server.tool(annotations=read_only)
    async def inspect_cmake_model(
        index_file: str,
        project_root: str = ".",
        configuration: str | None = None,
        target: str | None = None,
        limit: int = 20,
        offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Inspect an explicit relative CMake File API index without configuring/building. Select configuration and optional target id; follow next_offset for every table. Paths and commands remain unexecuted assertions, not package identities."""
        return bounded_response(
            (await service(project_root, context)).inspect_cmake_model(
                index_file,
                configuration=configuration,
                target=target,
                limit=limit,
                offset=offset,
            )
        )

    @server.tool(annotations=read_only)
    async def inspect_evidence(
        evidence_file: str,
        kind: str,
        project_root: str = ".",
        artifact_file: str | None = None,
        limit: int = 20,
        offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Inspect explicit relative cve/cwe/vex/attestation/callgraph/govulncheck/runtime/component-matches/behavior/abi/deps-dev/scorecard/pip-inspect/pip-install-report data. Installation reports may be dry-runs, not successful installation evidence. All remain external assertions; no finding suppression, execution, keys or network. artifact_file selects an attestation digest comparison only; follow next_offset for all tables."""
        return bounded_response(
            (await service(project_root, context)).inspect_evidence(
                evidence_file,
                kind,
                artifact_file=artifact_file,
                limit=limit,
                offset=offset,
            )
        )

    @server.tool(annotations=read_only)
    async def reevaluate_vulnerabilities(
        inventory_file: str,
        advisory_file: str,
        project_root: str = ".",
        limit: int = 20,
        offset: int = 0,
        kev_file: str | None = None,
        epss_file: str | None = None,
        previous_kev_file: str | None = None,
        previous_epss_file: str | None = None,
        risk_as_of: str | None = None,
        risk_max_age_days: int | None = None,
        context: Context = None,
    ) -> dict[str, Any]:
        """Reevaluate relative inventory/OSV JSON; optional KEV JSON and EPSS CSV/gzip add independent CVE context. Explicit previous files allow stale fallback; risk_as_of/risk_max_age_days only govern that context. No network/cache writes or finding/severity changes. Missing signals do not mean safe. Follow next_offset."""
        return bounded_response(
            (await service(project_root, context)).reevaluate_vulnerabilities(
                inventory_file,
                advisory_file,
                limit=limit,
                offset=offset,
                kev_file=kev_file,
                epss_file=epss_file,
                previous_kev_file=previous_kev_file,
                previous_epss_file=previous_epss_file,
                risk_as_of=risk_as_of,
                risk_max_age_days=risk_max_age_days,
            )
        )

    @server.tool(annotations=read_only)
    async def analyze_python_calls(
        analysis_file: str,
        project_root: str = ".",
        limit: int = 20,
        offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Analyze sources, module ownership and entries explicitly selected in a relative depcheck.python-call-analysis.v1 file. Static callable candidates include aliases/callbacks/returns; dynamic dispatch and native calls remain incomplete. No imports, execution, network or cache writes. Follow next_offset for all tables."""
        return bounded_response(
            (await service(project_root, context)).analyze_python_calls(
                analysis_file, limit=limit, offset=offset
            )
        )

    @server.tool(annotations=read_only)
    async def export_evidence(
        snapshot_file: str,
        kind: str,
        project_root: str = ".",
        input_files: list[str] | None = None,
        configuration_file: str | None = None,
        context: Context = None,
    ) -> dict[str, Any]:
        """Export kind provenance (unsigned in-toto statement) or policy (unevaluated input). Hash only explicitly supplied relative inputs/configuration. No signatures, keys, evaluator, network or writes; captured hashes do not prove historical scan freshness."""
        return bounded_response(
            (await service(project_root, context)).export_evidence(
                snapshot_file,
                kind,
                input_files=tuple(input_files or ()),
                configuration_file=configuration_file,
            )
        )

    @server.tool(annotations=read_only)
    async def compare_inventories(
        before_file: str,
        after_file: str,
        project_root: str = ".",
        limit: int = 20,
        offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Compare relative scan/CycloneDX inventories by explicit coordinates and multiplicity. Differences do not establish false positives/negatives; scope/path/instance alignment stays unknown. Follow next_offset."""
        return bounded_response(
            (await service(project_root, context)).compare_inventories(
                before_file, after_file, limit=limit, offset=offset
            )
        )

    @server.tool(annotations=read_only)
    async def compare_package_behavior(
        before_file: str,
        after_file: str,
        project_root: str = ".",
        limit: int = 20,
        offset: int = 0,
        context: Context = None,
    ) -> dict[str, Any]:
        """Compare relative npm package JSON metadata and script capability candidates. Commands remain unexecuted configuration; shell/dataflow coverage and maliciousness are unknown. Follow next_offset."""
        return bounded_response(
            (await service(project_root, context)).compare_package_behavior(
                before_file, after_file, limit=limit, offset=offset
            )
        )

    @server.tool(annotations=read_only)
    async def compare_package_names(
        package: str,
        references: list[str],
        ecosystem: str,
        project_root: str = ".",
        context: Context = None,
    ) -> dict[str, Any]:
        """Compare explicit reference names for bounded typo/scope-omission signals. No registry requests, identity merges, replacements or maliciousness conclusions."""
        return bounded_response(
            (await service(project_root, context)).compare_package_names(
                package, references, ecosystem
            )
        )

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
    async def verify_registry_package(
        ecosystem: str,
        package: str,
        project_root: str = ".",
        version: str | None = None,
        allow_network: bool = False,
        context: Context = None,
    ) -> dict[str, Any]:
        """Explicit public PyPI/npm existence check; requires allow_network=true. Sends the supplied public package name/version to that fixed registry only. Do not use private or unknown-source names. No credentials, redirects, installation or safety/trust conclusions; 404 means not found at queried source."""
        return bounded_response(
            (await service(project_root, context)).verify_registry_package(
                ecosystem, package, version=version, allow_network=allow_network
            )
        )

    return server


async def _client_root_policy(context: Context) -> RootPolicy:
    if context is None:
        raise PermissionError("the MCP client did not provide repository roots")
    result = await context.request_context.session.list_roots()
    roots: list[Path] = []
    for root in result.roots:
        parsed = urlsplit(str(root.uri))
        if parsed.scheme != "file" or parsed.netloc not in {"", "localhost"}:
            continue
        candidate = Path(url2pathname(parsed.path))
        if candidate.is_dir():
            roots.append(candidate)
    if not roots:
        raise PermissionError("the MCP client did not provide a local repository root")
    return RootPolicy(tuple(roots))


def _environment_roots() -> tuple[Path, ...]:
    value = os.environ.get("DEPCHECK_ALLOWED_ROOTS", "")
    if not value.strip():
        return ()
    return tuple(Path(item) for item in value.split(os.pathsep) if item.strip())


def cli(argv: Sequence[str] | None = None) -> None:
    """Run MCP over stdio; the official SDK keeps ordinary output off protocol stdout."""
    parser = argparse.ArgumentParser(
        prog="depcheck-mcp",
        description="Serve depcheck's read-only multi-ecosystem tools over MCP stdio.",
    )
    parser.add_argument(
        "--allow-root",
        action="append",
        default=[],
        help="Allow access to this repository root; may be repeated",
    )
    parser.add_argument("--max-results", type=int, default=50)
    args = parser.parse_args(argv)
    roots = (
        tuple(Path(item) for item in args.allow_root)
        if args.allow_root
        else _environment_roots()
    )
    try:
        server = create_server(
            allowed_roots=roots or None, max_results=args.max_results
        )
    except (RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    server.run(transport="stdio")


if __name__ == "__main__":
    cli()
