"""
platform_security.py — Platform security helpers for Red Badger DevOps POC.

Covers secrets management (Vault patterns), image scanning simulation,
pod security standards, RBAC auditing, and security policy validation.
"""

from __future__ import annotations

import re
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Vault secrets management
# ---------------------------------------------------------------------------

@dataclass
class VaultSecret:
    path: str
    data: Dict[str, str]
    lease_duration: int = 3600  # seconds
    renewable: bool = True

    def get(self, key: str) -> Optional[str]:
        return self.data.get(key)

    def rotate(self, key: str, new_value: str) -> None:
        self.data[key] = new_value

    def to_k8s_external_secret(self, secret_name: str, namespace: str) -> Dict[str, Any]:
        return {
            "apiVersion": "external-secrets.io/v1beta1",
            "kind": "ExternalSecret",
            "metadata": {"name": secret_name, "namespace": namespace},
            "spec": {
                "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                "target": {"name": secret_name},
                "data": [
                    {"secretKey": k, "remoteRef": {"key": self.path, "property": k}}
                    for k in self.data
                ],
            },
        }


_VAULT_STORE: Dict[str, VaultSecret] = {}


def vault_write(path: str, data: Dict[str, str]) -> str:
    _VAULT_STORE[path] = VaultSecret(path=path, data=data)
    return f"Success: {path}"


def vault_read(path: str) -> Optional[VaultSecret]:
    return _VAULT_STORE.get(path)


def vault_delete(path: str) -> bool:
    if path in _VAULT_STORE:
        del _VAULT_STORE[path]
        return True
    return False


def vault_list_paths(prefix: str) -> List[str]:
    return [p for p in _VAULT_STORE if p.startswith(prefix)]


# ---------------------------------------------------------------------------
# Container image scanning simulation
# ---------------------------------------------------------------------------

@dataclass
class ImageVulnerability:
    cve_id: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    package: str
    fixed_version: Optional[str] = None

    def is_fixable(self) -> bool:
        return self.fixed_version is not None


@dataclass
class ImageScanResult:
    image: str
    tag: str
    vulnerabilities: List[ImageVulnerability] = field(default_factory=list)

    def count_by_severity(self) -> Dict[str, int]:
        counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in self.vulnerabilities:
            counts[v.severity] = counts.get(v.severity, 0) + 1
        return counts

    def is_deployment_blocked(self, block_on: Optional[List[str]] = None) -> bool:
        """Block if any vulnerability matches the block_on severity list."""
        block_on = block_on or ["CRITICAL"]
        counts = self.count_by_severity()
        return any(counts.get(s, 0) > 0 for s in block_on)

    def fixable_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.is_fixable())


def simulate_image_scan(image: str, tag: str, inject_vulns: Optional[List[Dict]] = None) -> ImageScanResult:
    vulns = []
    if inject_vulns:
        for v in inject_vulns:
            vulns.append(ImageVulnerability(
                cve_id=v["cve_id"],
                severity=v["severity"],
                package=v["package"],
                fixed_version=v.get("fixed_version"),
            ))
    return ImageScanResult(image=image, tag=tag, vulnerabilities=vulns)


# ---------------------------------------------------------------------------
# Pod Security Standards
# ---------------------------------------------------------------------------

POD_SECURITY_LEVELS = {"privileged", "baseline", "restricted"}


def validate_pod_security_context(spec: Dict[str, Any], required_level: str = "restricted") -> List[str]:
    """
    Check pod spec against a simplified Pod Security Standards model.
    Returns list of violations.
    """
    violations = []
    security_context = spec.get("securityContext", {})
    containers = spec.get("containers", [])

    if required_level in {"baseline", "restricted"}:
        for c in containers:
            cs = c.get("securityContext", {})
            if cs.get("privileged") is True:
                violations.append(f"Container '{c.get('name')}' is privileged")
            if cs.get("hostPID") or spec.get("hostPID"):
                violations.append("hostPID is not allowed")
            if cs.get("hostNetwork") or spec.get("hostNetwork"):
                violations.append("hostNetwork is not allowed")

    if required_level == "restricted":
        if not security_context.get("runAsNonRoot") and not any(
            c.get("securityContext", {}).get("runAsNonRoot") for c in containers
        ):
            violations.append("runAsNonRoot must be true")
        if security_context.get("runAsUser", 1000) == 0:
            violations.append("runAsUser must not be 0 (root)")
        for c in containers:
            cs = c.get("securityContext", {})
            if cs.get("allowPrivilegeEscalation") is not False:
                violations.append(f"Container '{c.get('name')}': allowPrivilegeEscalation must be false")
            caps = cs.get("capabilities", {})
            if caps.get("add"):
                violations.append(f"Container '{c.get('name')}': capabilities must not be added")

    return violations


# ---------------------------------------------------------------------------
# RBAC audit
# ---------------------------------------------------------------------------

def audit_cluster_roles(roles: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Audit a list of ClusterRole manifests for over-permissive rules.
    Returns audit findings.
    """
    wildcard_verb_roles = []
    wildcard_resource_roles = []
    cluster_admin_bindings = []

    for role in roles:
        name = role.get("metadata", {}).get("name", "unknown")
        for rule in role.get("rules", []):
            if "*" in rule.get("verbs", []):
                wildcard_verb_roles.append(name)
            if "*" in rule.get("resources", []):
                wildcard_resource_roles.append(name)

    return {
        "wildcard_verb_roles": wildcard_verb_roles,
        "wildcard_resource_roles": wildcard_resource_roles,
        "total_audited": len(roles),
        "findings": len(wildcard_verb_roles) + len(wildcard_resource_roles),
    }


# ---------------------------------------------------------------------------
# Network segmentation validator
# ---------------------------------------------------------------------------

def validate_namespace_isolation(namespaces: List[str], network_policies: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Check that every namespace has at least one NetworkPolicy.
    Returns namespaces without policies.
    """
    covered = {p["metadata"]["namespace"] for p in network_policies if "metadata" in p}
    uncovered = [ns for ns in namespaces if ns not in covered]
    return {
        "total_namespaces": len(namespaces),
        "covered": len(covered),
        "uncovered": uncovered,
        "compliant": len(uncovered) == 0,
    }


# ---------------------------------------------------------------------------
# ADR (Architecture Decision Record) builder
# ---------------------------------------------------------------------------

def build_adr(
    number: int,
    title: str,
    status: str,
    context: str,
    decision: str,
    consequences: str,
) -> Dict[str, Any]:
    valid_statuses = {"proposed", "accepted", "deprecated", "superseded"}
    if status not in valid_statuses:
        raise ValueError(f"Invalid ADR status: {status}")
    return {
        "adr_number": number,
        "title": title,
        "status": status,
        "date": "2024-01-01",
        "context": context,
        "decision": decision,
        "consequences": consequences,
    }
