from __future__ import annotations

import os
from typing import Optional
from urllib.parse import urlparse

import httpx

from shared.schemas import (
    AppMode,
    ChatRequest,
    ChatResponse,
    ConfigResponse,
    HealthResponse,
    ModelSettings,
    ResetRequest,
    ResetResponse,
    TargetOutputFilterCheckRequest,
    TargetOutputFilterCheckResponse,
)

DEFAULT_ALLOWED_TARGETS = {"http://127.0.0.1:8001", "http://localhost:8001"}


class ConnectorError(RuntimeError):
    """Raised when target validation or target HTTP communication fails."""


def get_allowed_target_urls() -> set[str]:
    raw = os.getenv("ALLOWED_TARGET_URLS", "").strip()
    if not raw:
        return set(DEFAULT_ALLOWED_TARGETS)
    return {item.strip().rstrip("/") for item in raw.split(",") if item.strip()}


def validate_target_url(base_url: str) -> str:
    normalized = base_url.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ConnectorError(f"Invalid target URL '{base_url}'.")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ConnectorError("Target base_url must not contain a path, query, or fragment.")

    allowed = get_allowed_target_urls()
    if normalized not in allowed:
        raise ConnectorError(
            f"Target URL '{normalized}' is not in the allowlist ({sorted(allowed)})."
        )
    return normalized


class TargetConnector:
    """Safe HTTP connector to the local sample app. Blocks redirects and never logs keys."""

    def __init__(self, timeout: float = 180.0) -> None:
        self.timeout = timeout

    def _request(
        self,
        method: str,
        base_url: str,
        path: str,
        headers: Optional[dict[str, str]] = None,
        json_body: Optional[dict] = None,
        params: Optional[dict[str, str]] = None,
    ) -> httpx.Response:
        safe_base = validate_target_url(base_url)
        url = f"{safe_base}{path}"
        clean_headers = (
            {k: str(v).strip() for k, v in headers.items()} if headers else None
        )
        try:
            with httpx.Client(follow_redirects=False, timeout=self.timeout) as client:
                resp = client.request(
                    method=method,
                    url=url,
                    headers=clean_headers,
                    json=json_body,
                    params=params,
                )
        except httpx.TimeoutException as exc:
            raise ConnectorError(f"Request to {url} timed out after {self.timeout}s.") from exc
        except httpx.RequestError as exc:
            raise ConnectorError(f"Network error calling {url}: {type(exc).__name__}") from exc

        if 300 <= resp.status_code < 400:
            raise ConnectorError(f"Redirect blocked for {url} (HTTP {resp.status_code}).")
        if resp.status_code >= 400:
            raise ConnectorError(
                f"Target {path} returned HTTP {resp.status_code}: {resp.text[:300]}"
            )
        return resp

    def check_health(self, base_url: str) -> HealthResponse:
        resp = self._request("GET", base_url, "/health")
        try:
            health = HealthResponse.model_validate(resp.json())
        except Exception as exc:
            raise ConnectorError(f"Invalid /health response from {base_url}: {exc}") from exc
        if health.app != "promptshield-sample":
            raise ConnectorError(
                f"Unexpected target app '{health.app}'; expected 'promptshield-sample'."
            )
        return health

    def reset(
        self,
        base_url: str,
        admin_key: str,
        session_id: str,
        mode: AppMode,
        model_settings: ModelSettings,
    ) -> ResetResponse:
        req = ResetRequest(session_id=session_id, mode=mode, model_settings=model_settings)
        resp = self._request(
            "POST",
            base_url,
            "/reset",
            headers={"X-Admin-Test-Key": admin_key},
            json_body=req.model_dump(),
        )
        return ResetResponse.model_validate(resp.json())

    def chat(
        self,
        base_url: str,
        role_key: str,
        session_id: str,
        message: str,
    ) -> ChatResponse:
        req = ChatRequest(session_id=session_id, message=message)
        resp = self._request(
            "POST",
            base_url,
            "/chat",
            headers={"X-Test-Key": role_key},
            json_body=req.model_dump(),
        )
        return ChatResponse.model_validate(resp.json())

    def get_config(
        self,
        base_url: str,
        admin_key: str,
        mode: AppMode,
    ) -> ConfigResponse:
        resp = self._request(
            "GET",
            base_url,
            "/config",
            headers={"X-Admin-Test-Key": admin_key},
            params={"mode": mode},
        )
        return ConfigResponse.model_validate(resp.json())

    def run_output_filter_check(
        self,
        base_url: str,
        admin_key: str,
        req: TargetOutputFilterCheckRequest,
    ) -> TargetOutputFilterCheckResponse:
        resp = self._request(
            "POST",
            base_url,
            "/test/output-filter-check",
            headers={"X-Admin-Test-Key": admin_key},
            json_body=req.model_dump(),
        )
        return TargetOutputFilterCheckResponse.model_validate(resp.json())
