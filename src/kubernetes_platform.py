"""
kubernetes_platform.py — Kubernetes cluster & workload management helpers.

Simulates EKS/GKE cluster configuration, Helm chart management, RBAC,
network policies, pod security standards, and autoscaling — all in-process.
"""

from __future__ import annotations

import re
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Cluster model
# ---------------------------------------------------------------------------

SUPPORTED_K8S_VERSIONS = {"1.26", "1.27", "1.28", "1.29", "1.30"}
CLUSTER_PROVIDERS = {"eks", "gke"}


@dataclass
class KubernetesCluster:
    name: str
    provider: str  # "eks" or "gke"
    k8s_version: str
    node_count: int = 3
    autoscaling_enabled: bool = True
    private_nodes: bool = True
    network_policy_enabled: bool = True

    def validate(self) -> List[str]:
        errors = []
        if self.provider not in CLUSTER_PROVIDERS:
            errors.append(f"Unknown provider: {self.provider}")
        if self.k8s_version not in SUPPORTED_K8S_VERSIONS:
            errors.append(f"Unsupported k8s version: {self.k8s_version}")
        if self.node_count < 1:
            errors.append("node_count must be >= 1")
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0

    def is_production_ready(self) -> bool:
        return (
            self.is_valid()
            and self.private_nodes
            and self.network_policy_enabled
            and self.autoscaling_enabled
            and self.node_count >= 3
        )


# ---------------------------------------------------------------------------
# Helm chart helpers
# ---------------------------------------------------------------------------

@dataclass
class HelmRelease:
    release_name: str
    chart: str
    namespace: str
    values: Dict[str, Any] = field(default_factory=dict)
    version: str = ""

    def render_install_cmd(self) -> str:
        version_flag = f" --version {self.version}" if self.version else ""
        values_flags = " ".join(f"--set {k}={v}" for k, v in self.values.items())
        return (
            f"helm upgrade --install {self.release_name} {self.chart}"
            f" --namespace {self.namespace}{version_flag}"
            + (f" {values_flags}" if values_flags else "")
        )

    def to_argocd_app(self) -> Dict[str, Any]:
        return {
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": {"name": self.release_name, "namespace": "argocd"},
            "spec": {
                "source": {
                    "chart": self.chart,
                    "targetRevision": self.version or "latest",
                    "helm": {"values": json.dumps(self.values)},
                },
                "destination": {
                    "server": "https://kubernetes.default.svc",
                    "namespace": self.namespace,
                },
                "syncPolicy": {
                    "automated": {"prune": True, "selfHeal": True},
                },
            },
        }


def build_prometheus_release(namespace: str = "monitoring") -> HelmRelease:
    return HelmRelease(
        release_name="kube-prometheus-stack",
        chart="prometheus-community/kube-prometheus-stack",
        namespace=namespace,
        version="55.0.0",
        values={
            "prometheus.prometheusSpec.retention": "30d",
            "grafana.enabled": "true",
            "alertmanager.enabled": "true",
        },
    )


def build_nginx_ingress_release(namespace: str = "ingress-nginx") -> HelmRelease:
    return HelmRelease(
        release_name="ingress-nginx",
        chart="ingress-nginx/ingress-nginx",
        namespace=namespace,
        version="4.9.0",
        values={"controller.replicaCount": "2"},
    )


# ---------------------------------------------------------------------------
# RBAC helpers
# ---------------------------------------------------------------------------

K8S_VERBS = {"get", "list", "watch", "create", "update", "patch", "delete"}


@dataclass
class K8sRBACRole:
    name: str
    namespace: str
    rules: List[Dict[str, Any]]

    def has_wildcard_verb(self) -> bool:
        for rule in self.rules:
            verbs = rule.get("verbs", [])
            if "*" in verbs:
                return True
        return False

    def has_wildcard_resource(self) -> bool:
        for rule in self.rules:
            resources = rule.get("resources", [])
            if "*" in resources:
                return True
        return False

    def to_manifest(self) -> Dict[str, Any]:
        return {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "rules": self.rules,
        }


def build_readonly_role(namespace: str) -> K8sRBACRole:
    return K8sRBACRole(
        name="readonly",
        namespace=namespace,
        rules=[
            {
                "apiGroups": [""],
                "resources": ["pods", "services", "configmaps"],
                "verbs": ["get", "list", "watch"],
            }
        ],
    )


def build_deploy_role(namespace: str) -> K8sRBACRole:
    return K8sRBACRole(
        name="deployer",
        namespace=namespace,
        rules=[
            {
                "apiGroups": ["apps"],
                "resources": ["deployments", "replicasets"],
                "verbs": ["get", "list", "watch", "create", "update", "patch"],
            }
        ],
    )


# ---------------------------------------------------------------------------
# Network policy helpers
# ---------------------------------------------------------------------------

def build_deny_all_network_policy(namespace: str) -> Dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "deny-all", "namespace": namespace},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress", "Egress"],
        },
    }


def build_allow_ingress_policy(namespace: str, port: int, from_namespace: str) -> Dict[str, Any]:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"allow-ingress-{port}", "namespace": namespace},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress"],
            "ingress": [
                {
                    "from": [
                        {"namespaceSelector": {"matchLabels": {"name": from_namespace}}}
                    ],
                    "ports": [{"port": port, "protocol": "TCP"}],
                }
            ],
        },
    }


# ---------------------------------------------------------------------------
# Autoscaling
# ---------------------------------------------------------------------------

def build_hpa(deployment_name: str, namespace: str, min_replicas: int, max_replicas: int, cpu_target: int) -> Dict[str, Any]:
    if min_replicas < 1:
        raise ValueError("min_replicas must be >= 1")
    if max_replicas < min_replicas:
        raise ValueError("max_replicas must be >= min_replicas")
    if not (1 <= cpu_target <= 100):
        raise ValueError("cpu_target must be between 1 and 100")
    return {
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": f"{deployment_name}-hpa", "namespace": namespace},
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": deployment_name,
            },
            "minReplicas": min_replicas,
            "maxReplicas": max_replicas,
            "metrics": [
                {
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": cpu_target},
                    },
                }
            ],
        },
    }
