"""Release metadata access shared by the bounded resolver and its facade."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import quote

import requests  # type: ignore[import-untyped]
from packaging.utils import NormalizedName, canonicalize_name

from depcheck._version import USER_AGENT
from depcheck.compatibility.models import append_diagnostic
from depcheck.evidence.input import parse_evidence_json
from depcheck.model import Diagnostic

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class PyPIFetchResult:
    data: dict[str, Any] | None
    diagnostic: Diagnostic | None = None

    @property
    def complete(self) -> bool:
        return self.diagnostic is None


class PyPIClient:
    MAX_RESPONSE_BYTES = 8 * 1024 * 1024
    DEFAULT_HEADERS: ClassVar[dict[str, str]] = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }

    def __init__(
        self,
        timeout_s: float = 10,
        *,
        session: Any | None = None,
        max_attempts: int = 3,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.timeout_s = timeout_s
        self.session = session or requests.Session()
        if session is None:
            self.session.trust_env = False
        self.max_attempts = max(1, max_attempts)
        self.sleep = sleep
        self._metadata_cache: dict[str, dict[str, Any]] = {}
        self._versions_cache: dict[str, list[str]] = {}

    def fetch_metadata(
        self, package: str, version: str | None = None
    ) -> PyPIFetchResult:
        normalized = str(canonicalize_name(package))
        key = f"{normalized}=={version}" if version else normalized
        if key in self._metadata_cache:
            return PyPIFetchResult(self._metadata_cache[key])

        url = self._build_url(normalized, version)
        last_error: Exception | None = None
        for attempt in range(self.max_attempts):
            try:
                with self.session.get(
                    url,
                    timeout=self.timeout_s,
                    headers=self.DEFAULT_HEADERS,
                    stream=True,
                    allow_redirects=False,
                ) as response:
                    response.raise_for_status()
                    if response.status_code != 200:
                        raise ValueError(
                            "Unexpected PyPI response; redirects are not followed"
                        )
                    size = 0
                    chunks = []
                    for chunk in response.iter_content(65536):
                        size += len(chunk)
                        if size > self.MAX_RESPONSE_BYTES:
                            raise ValueError("PyPI response exceeds its byte budget")
                        chunks.append(chunk)
                    data = parse_evidence_json(b"".join(chunks))
                self._metadata_cache[key] = data
                return PyPIFetchResult(data)
            except (requests.RequestException, OSError) as exc:
                last_error = exc
                if attempt + 1 < self.max_attempts:
                    self.sleep(0.25 * (2**attempt))
            except (TypeError, ValueError) as exc:
                return PyPIFetchResult(
                    None,
                    Diagnostic(
                        code="pypi.invalid-response",
                        severity="error",
                        message=f"无法解析 PyPI 元数据 {normalized}：{exc}",
                    ),
                )

        return PyPIFetchResult(
            None,
            Diagnostic(
                code="pypi.request-failed",
                severity="error",
                message=f"PyPI 请求在 {self.max_attempts} 次尝试后失败：{last_error}",
            ),
        )

    def get_metadata(self, package: str, version: str | None = None) -> dict | None:
        """Legacy interface; new callers should read diagnostics from fetch_metadata."""
        result = self.fetch_metadata(package, version)
        if result.diagnostic is not None:
            logger.warning(result.diagnostic.message)
        return result.data

    def get_versions(self, package: str) -> list[str]:
        normalized = str(canonicalize_name(package))
        if normalized in self._versions_cache:
            return self._versions_cache[normalized]

        data = self.get_metadata(normalized)
        if not data:
            return []

        releases = data.get("releases", {})
        versions: list[str] = []
        if isinstance(releases, dict):
            for version, files in releases.items():
                if not isinstance(files, list) or not files:
                    continue
                # A release is an upgrade candidate only if at least one file is not yanked.
                if any(
                    isinstance(item, dict) and not item.get("yanked", False)
                    for item in files
                ):
                    versions.append(str(version))
        self._versions_cache[normalized] = versions
        return versions

    @staticmethod
    def _build_url(package: str, version: str | None = None) -> str:
        package_part = quote(package, safe="")
        if version:
            return (
                f"https://pypi.org/pypi/{package_part}/{quote(version, safe='')}/json"
            )
        return f"https://pypi.org/pypi/{package_part}/json"


class ReleaseMetadata:
    def __init__(self, client: PyPIClient) -> None:
        self.client = client

    def info(
        self,
        package: NormalizedName,
        version: str,
        diagnostics: list[Diagnostic],
    ) -> Mapping[str, Any] | None:
        result = self.client.fetch_metadata(str(package), version)
        if result.diagnostic is not None:
            append_diagnostic(diagnostics, result.diagnostic)
            return None
        data = result.data or {}
        info = data.get("info")
        if not isinstance(info, dict):
            append_diagnostic(
                diagnostics,
                Diagnostic(
                    code="pypi.invalid-response",
                    severity="error",
                    message=f"PyPI 元数据缺少 info 对象：{package}=={version}",
                ),
            )
            return None
        return info

    def versions(
        self,
        package: str,
    ) -> tuple[list[str], Diagnostic | None]:
        result = self.client.fetch_metadata(package)
        if result.diagnostic is not None:
            return [], result.diagnostic
        data = result.data or {}
        releases = data.get("releases")
        if not isinstance(releases, dict):
            return [], Diagnostic(
                code="pypi.invalid-response",
                severity="error",
                message=f"PyPI releases 不是对象：{package}",
            )

        versions: list[str] = []
        for raw, files in releases.items():
            if not isinstance(files, list) or not files:
                continue
            if any(
                isinstance(file_data, dict) and not file_data.get("yanked", False)
                for file_data in files
            ):
                versions.append(str(raw))
        return versions, None
