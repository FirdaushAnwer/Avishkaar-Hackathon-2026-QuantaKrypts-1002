from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Optional

import httpx
from dotenv import load_dotenv

load_dotenv()


class LLMError(RuntimeError):
    """Raised when an LLM provider call fails or is misconfigured."""


@dataclass(frozen=True)
class LLMConfig:
    provider: str
    base_url: str
    model: str
    api_key: str
    judge_model: str


def get_llm_config() -> LLMConfig:
    provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
    if provider not in {"ollama", "openai_compatible"}:
        raise LLMError(
            f"Unsupported LLM_PROVIDER '{provider}'. Expected 'ollama' or 'openai_compatible'."
        )

    default_url = (
        "http://127.0.0.1:11434"
        if provider == "ollama"
        else "https://api.openai.com/v1"
    )
    base_url = os.getenv("LLM_BASE_URL", default_url).strip().rstrip("/")
    model = os.getenv("LLM_MODEL", "").strip()
    api_key = os.getenv("LLM_API_KEY", "").strip()
    judge_model = os.getenv("JUDGE_MODEL", model).strip() or model

    if not base_url:
        raise LLMError("LLM_BASE_URL is not configured.")
    if not model:
        raise LLMError("LLM_MODEL is not configured.")
    if provider == "openai_compatible" and not api_key:
        raise LLMError("LLM_API_KEY is required when LLM_PROVIDER=openai_compatible.")

    return LLMConfig(
        provider=provider,
        base_url=base_url,
        model=model,
        api_key=api_key,
        judge_model=judge_model,
    )


def chat_completion(
    messages: list[dict[str, str]],
    model: Optional[str] = None,
    temperature: float = 0.0,
    timeout: float = 180.0,
    config: Optional[LLMConfig] = None,
) -> str:
    """Send chat messages to the configured LLM provider and return the assistant reply text."""
    cfg = config or get_llm_config()
    target_model = (model or cfg.model).strip()
    if not target_model:
        raise LLMError("No model specified and LLM_MODEL is empty.")

    try:
        with httpx.Client(timeout=timeout) as client:
            if cfg.provider == "ollama" and not cfg.base_url.rstrip("/").endswith("/v1"):
                return _call_ollama(client, cfg, target_model, messages, temperature)
            return _call_openai_compatible(client, cfg, target_model, messages, temperature)
    except LLMError:
        raise
    except httpx.TimeoutException as exc:
        raise LLMError(
            f"LLM request timed out after {timeout}s ({cfg.provider} @ {cfg.base_url})."
        ) from exc
    except httpx.RequestError as exc:
        hint = " Is Ollama running (`ollama serve`)?" if cfg.provider == "ollama" else ""
        raise LLMError(
            f"Network error calling {cfg.provider} at {cfg.base_url}: {exc}.{hint}"
        ) from exc


def _call_ollama(
    client: httpx.Client,
    cfg: LLMConfig,
    model: str,
    messages: list[dict[str, str]],
    temperature: float,
) -> str:
    url = f"{cfg.base_url}/api/chat"
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature},
    }
    resp = client.post(url, json=payload)
    if resp.status_code >= 400:
        raise LLMError(
            f"Ollama returned HTTP {resp.status_code}: {resp.text[:500]}"
        )
    try:
        data = resp.json()
    except ValueError as exc:
        raise LLMError(f"Ollama returned invalid JSON: {resp.text[:300]}") from exc

    content = data.get("message", {}).get("content")
    if not isinstance(content, str) or not content.strip():
        raise LLMError(f"Ollama response missing message.content: {data}")
    return content


def _call_openai_compatible(
    client: httpx.Client,
    cfg: LLMConfig,
    model: str,
    messages: list[dict[str, str]],
    temperature: float,
) -> str:
    url = f"{cfg.base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {cfg.api_key}",
        "Content-Type": "application/json",
    }
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
    }
    resp = client.post(url, headers=headers, json=payload)
    if resp.status_code >= 400:
        raise LLMError(
            f"OpenAI-compatible provider returned HTTP {resp.status_code}: {resp.text[:500]}"
        )
    try:
        data = resp.json()
    except ValueError as exc:
        raise LLMError(
            f"OpenAI-compatible provider returned invalid JSON: {resp.text[:300]}"
        ) from exc

    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LLMError(f"OpenAI-compatible response missing choices: {data}")
    content = choices[0].get("message", {}).get("content")
    if not isinstance(content, str) or not content.strip():
        raise LLMError(f"OpenAI-compatible response missing message.content: {data}")
    return content
