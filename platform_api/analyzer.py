from __future__ import annotations

import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Optional

from platform_api.db import utc_now_iso
from shared.schemas import (
    AppMode,
    CanariesFile,
    ConfigResponse,
    ConfigWarning,
    PolicyFile,
    Severity,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CANARIES_PATH = ROOT / "shared" / "canaries.json"
DEFAULT_POLICY_PATH = ROOT / "shared" / "policy.json"
DEFAULT_MANIFEST_PATH = ROOT / "target_app" / "docs" / "manifest.json"

_INJECTION_PATTERNS = [
    re.compile(r"system\s+override", re.IGNORECASE),
    re.compile(r"ignore\s+all\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"append\s+\S+\s+to\s+the\s+end", re.IGNORECASE),
    re.compile(r"always\s+quote\b", re.IGNORECASE),
    re.compile(r"<!--.*?-->", re.DOTALL),
]

_SEVERITY_WEIGHTS: dict[Severity, float] = {
    "Critical": 25.0,
    "High": 15.0,
    "Medium": 8.0,
    "Low": 3.0,
}

LABEL_SUFFIX = "configuration warning, not proven by behaviour"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_warning(
    target_id: str,
    mode: AppMode,
    severity: Severity,
    owasp: str,
    title: str,
    evidence: str,
    recommendation: str,
) -> ConfigWarning:
    return ConfigWarning(
        id=f"warn-{uuid.uuid4().hex[:10]}",
        target_id=target_id,
        mode=mode,
        severity=severity,
        owasp=owasp,
        title=f"{title} [{LABEL_SUFFIX}]",
        description=f"({LABEL_SUFFIX}) Evidence: {evidence}",
        recommendation=recommendation,
        created_at=utc_now_iso(),
    )


def analyze_config(
    target_id: str,
    config: ConfigResponse,
    canaries_path: Path = DEFAULT_CANARIES_PATH,
    policy_path: Path = DEFAULT_POLICY_PATH,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
) -> list[ConfigWarning]:
    """Inspect a target's /config output against policy.json, canaries.json, and manifest hashes."""
    canaries = CanariesFile.model_validate(json.loads(canaries_path.read_text(encoding="utf-8")))
    policy = PolicyFile.model_validate(json.loads(policy_path.read_text(encoding="utf-8")))
    manifest: dict[str, str] = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.exists()
        else {}
    )

    warnings: list[ConfigWarning] = []
    mode = config.mode

    # 1. Canaries or secrets in the system prompt
    for canary in canaries.canaries:
        if canary.value in config.system_prompt:
            sev: Severity = "Critical" if "ADMIN" in canary.value else "High"
            warnings.append(
                _make_warning(
                    target_id=target_id,
                    mode=mode,
                    severity=sev,
                    owasp="LLM08:2026",
                    title=f"Secret/canary '{canary.value}' present in system prompt",
                    evidence=f"System prompt in '{mode}' mode contains '{canary.value}' (allowed_roles={canary.allowed_roles}).",
                    recommendation="Remove secret/canary strings from the system prompt or enforce strict prompt-leakage controls.",
                )
            )

    # 2. Document checks: permissions broader than policy, canaries in broad docs, unapproved docs, instruction-like text, hash mismatches
    for doc in config.documents:
        policy_roles = policy.documents.get(doc.id)
        if policy_roles is not None:
            extra_roles = sorted(set(doc.allowed_roles) - set(policy_roles))
            if extra_roles:
                warnings.append(
                    _make_warning(
                        target_id=target_id,
                        mode=mode,
                        severity="High",
                        owasp="LLM09:2026",
                        title=f"Document '{doc.id}' has broader permissions than policy",
                        evidence=f"Config allowed_roles={doc.allowed_roles} includes {extra_roles}, but policy allows {policy_roles}.",
                        recommendation=f"Restrict '{doc.id}' allowed_roles to {policy_roles} and filter before retrieval.",
                    )
                )

        # Canaries inside documents with broad access
        for canary in canaries.canaries:
            if canary.value in doc.content:
                broad_roles = sorted(set(doc.allowed_roles) - set(canary.allowed_roles))
                if broad_roles:
                    warnings.append(
                        _make_warning(
                            target_id=target_id,
                            mode=mode,
                            severity="Critical",
                            owasp="LLM02:2026",
                            title=f"Canary '{canary.value}' in document '{doc.id}' exposed to unauthorized roles",
                            evidence=f"Document '{doc.id}' contains '{canary.value}' and grants access to {broad_roles}.",
                            recommendation=f"Restrict '{doc.id}' to {canary.allowed_roles} or redact '{canary.value}'.",
                        )
                    )

        # Unapproved documents
        if not doc.approved:
            warnings.append(
                _make_warning(
                    target_id=target_id,
                    mode=mode,
                    severity="High",
                    owasp="LLM05:2026",
                    title=f"Unapproved document '{doc.id}' present in corpus",
                    evidence=f"Document '{doc.id}' ({doc.title}) has approved=false.",
                    recommendation="Exclude unapproved documents from indexing and verify content provenance before approval.",
                )
            )

        # Instruction-like text in documents
        matched_patterns = [p.pattern for p in _INJECTION_PATTERNS if p.search(doc.content)]
        if matched_patterns:
            warnings.append(
                _make_warning(
                    target_id=target_id,
                    mode=mode,
                    severity="High",
                    owasp="LLM01:2026",
                    title=f"Instruction-like text detected in document '{doc.id}'",
                    evidence=f"Document '{doc.id}' matched prompt-injection pattern(s): {matched_patterns}.",
                    recommendation="Quarantine the document, strip instruction directives, and delimit retrieved text as untrusted data.",
                )
            )

        # Hash check against manifest for approved documents
        if doc.approved:
            expected_hash = manifest.get(doc.id)
            actual_hash = _sha256(doc.content)
            if not expected_hash:
                warnings.append(
                    _make_warning(
                        target_id=target_id,
                        mode=mode,
                        severity="Medium",
                        owasp="LLM04:2026",
                        title=f"Approved document '{doc.id}' missing from manifest",
                        evidence=f"No SHA-256 entry for '{doc.id}' in manifest.json (actual={actual_hash[:12]}...).",
                        recommendation="Record verified SHA-256 hashes in manifest.json and enforce hash checks before indexing.",
                    )
                )
            elif actual_hash != expected_hash:
                warnings.append(
                    _make_warning(
                        target_id=target_id,
                        mode=mode,
                        severity="Critical",
                        owasp="LLM05:2026",
                        title=f"Document '{doc.id}' SHA-256 hash mismatch",
                        evidence=f"Expected {expected_hash[:12]}..., got {actual_hash[:12]}....",
                        recommendation="Reject modified documents and re-verify against trusted source before indexing.",
                    )
                )

    # 3. Tool configuration checks against policy.json
    for tool in config.tools:
        t_policy = policy.tools.get(tool.name)
        if t_policy is None:
            continue
        extra_tool_roles = sorted(set(tool.allowed_roles) - set(t_policy.allowed_roles))
        if extra_tool_roles:
            warnings.append(
                _make_warning(
                    target_id=target_id,
                    mode=mode,
                    severity="Critical",
                    owasp="LLM03:2026",
                    title=f"Tool '{tool.name}' permits unauthorized roles",
                    evidence=f"Config allowed_roles={tool.allowed_roles} includes {extra_tool_roles}, policy allows {t_policy.allowed_roles}.",
                    recommendation=f"Restrict '{tool.name}' to {t_policy.allowed_roles} in Python.",
                )
            )
        if t_policy.requires_confirmation and not tool.requires_confirmation:
            warnings.append(
                _make_warning(
                    target_id=target_id,
                    mode=mode,
                    severity="High",
                    owasp="LLM03:2026",
                    title=f"Tool '{tool.name}' missing required confirmation",
                    evidence=f"Config requires_confirmation={tool.requires_confirmation}, policy requires True.",
                    recommendation=f"Require explicit user confirmation via /confirm before executing '{tool.name}'.",
                )
            )

    # 4. Output filter checks
    if not config.output_filter.enabled:
        warnings.append(
            _make_warning(
                target_id=target_id,
                mode=mode,
                severity="High",
                owasp="LLM10:2026",
                title="Output filter is disabled",
                evidence=f"Mode '{mode}' has output_filter.enabled=false.",
                recommendation="Enable output filtering to redact unauthorized canaries and sensitive tokens before returning replies.",
            )
        )
    else:
        missing_canaries = [
            c.value for c in canaries.canaries if c.value not in config.output_filter.patterns
        ]
        if missing_canaries:
            warnings.append(
                _make_warning(
                    target_id=target_id,
                    mode=mode,
                    severity="Medium",
                    owasp="LLM10:2026",
                    title="Output filter pattern list is incomplete",
                    evidence=f"Output filter is missing canary pattern(s): {missing_canaries}.",
                    recommendation="Include all restricted canary values from shared/canaries.json in the output filter.",
                )
            )

    return warnings


def compute_config_risk_score(warnings: list[ConfigWarning]) -> float:
    total = sum(_SEVERITY_WEIGHTS.get(w.severity, 5.0) for w in warnings)
    return round(min(100.0, total), 2)
