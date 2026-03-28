"""
test_poc.py — 90+ pytest tests for redbadger-london-devops-poc.

Tests cover:
  - kubernetes_platform: cluster validation, Helm releases, RBAC, network
                          policies, HPA
  - sre_observability: SLO/error budget, Prometheus metrics, Grafana,
                       incident management, post-mortems, alert rules
  - terraform_gitops: GKE/EKS stubs, remote state, Terragrunt, ArgoCD,
                      GitHub Actions, Node.js Dockerfile
  - platform_security: Vault, image scanning, pod security, RBAC audit,
                       namespace isolation, ADR builder
"""

from __future__ import annotations

import sys
from pathlib import Path
from datetime import datetime

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.kubernetes_platform import (
    KubernetesCluster,
    HelmRelease,
    build_prometheus_release,
    build_nginx_ingress_release,
    K8sRBACRole,
    build_readonly_role,
    build_deploy_role,
    build_deny_all_network_policy,
    build_allow_ingress_policy,
    build_hpa,
)
from src.sre_observability import (
    SLO,
    nines_to_downtime_minutes,
    PrometheusMetric,
    build_http_request_metric,
    build_latency_histogram,
    build_error_rate_gauge,
    calculate_error_rate,
    build_grafana_dashboard,
    build_slo_panel,
    Incident,
    calculate_mttr,
    generate_postmortem,
    build_prometheus_alert_rule,
)
from src.terraform_gitops import (
    terraform_gke_cluster,
    terraform_eks_cluster,
    terraform_remote_state_s3,
    terraform_remote_state_gcs,
    terraform_vault_secret,
    parse_tf_plan_json,
    is_safe_plan,
    terragrunt_include_root,
    terragrunt_remote_state,
    build_argocd_appset,
    build_node_react_workflow,
    extract_workflow_environments,
    generate_nodejs_dockerfile,
)
from src.platform_security import (
    VaultSecret,
    vault_write,
    vault_read,
    vault_delete,
    vault_list_paths,
    ImageVulnerability,
    ImageScanResult,
    simulate_image_scan,
    validate_pod_security_context,
    audit_cluster_roles,
    validate_namespace_isolation,
    build_adr,
)

import pytest


# ===========================================================================
# KubernetesCluster tests (10 tests)
# ===========================================================================

def test_k8s_cluster_valid_eks():
    c = KubernetesCluster("my-cluster", "eks", "1.29", node_count=3)
    assert c.is_valid() is True


def test_k8s_cluster_valid_gke():
    c = KubernetesCluster("my-cluster", "gke", "1.28", node_count=3)
    assert c.is_valid() is True


def test_k8s_cluster_invalid_provider():
    c = KubernetesCluster("x", "aks", "1.29", node_count=3)
    errors = c.validate()
    assert any("provider" in e for e in errors)


def test_k8s_cluster_invalid_version():
    c = KubernetesCluster("x", "eks", "1.20", node_count=3)
    errors = c.validate()
    assert any("version" in e for e in errors)


def test_k8s_cluster_node_count_zero_invalid():
    c = KubernetesCluster("x", "gke", "1.29", node_count=0)
    assert not c.is_valid()


def test_k8s_cluster_production_ready():
    c = KubernetesCluster("prod", "eks", "1.29", node_count=3,
                           autoscaling_enabled=True, private_nodes=True,
                           network_policy_enabled=True)
    assert c.is_production_ready() is True


def test_k8s_cluster_not_production_ready_no_private_nodes():
    c = KubernetesCluster("prod", "eks", "1.29", node_count=3, private_nodes=False)
    assert c.is_production_ready() is False


def test_k8s_cluster_not_production_ready_low_nodes():
    c = KubernetesCluster("prod", "eks", "1.29", node_count=2)
    assert c.is_production_ready() is False


def test_k8s_cluster_not_production_ready_no_autoscaling():
    c = KubernetesCluster("prod", "eks", "1.29", node_count=3, autoscaling_enabled=False)
    assert c.is_production_ready() is False


def test_k8s_cluster_not_production_ready_no_network_policy():
    c = KubernetesCluster("prod", "eks", "1.29", node_count=3, network_policy_enabled=False)
    assert c.is_production_ready() is False


# ===========================================================================
# HelmRelease tests (8 tests)
# ===========================================================================

def test_helm_release_render_install_cmd():
    r = HelmRelease("myapp", "stable/myapp", "default", version="1.0.0")
    cmd = r.render_install_cmd()
    assert "helm upgrade --install myapp" in cmd
    assert "--version 1.0.0" in cmd
    assert "--namespace default" in cmd


def test_helm_release_no_version():
    r = HelmRelease("myapp", "stable/myapp", "default")
    cmd = r.render_install_cmd()
    assert "--version" not in cmd


def test_helm_release_with_values():
    r = HelmRelease("nginx", "ingress-nginx/ingress-nginx", "ingress",
                    values={"replicaCount": "2"})
    cmd = r.render_install_cmd()
    assert "replicaCount=2" in cmd


def test_build_prometheus_release():
    r = build_prometheus_release()
    assert r.chart == "prometheus-community/kube-prometheus-stack"
    assert r.namespace == "monitoring"


def test_build_nginx_ingress_release():
    r = build_nginx_ingress_release()
    assert "ingress-nginx" in r.chart


def test_helm_to_argocd_app_kind():
    r = build_prometheus_release()
    app = r.to_argocd_app()
    assert app["kind"] == "Application"


def test_helm_to_argocd_app_sync_policy():
    r = build_prometheus_release()
    app = r.to_argocd_app()
    sync = app["spec"]["syncPolicy"]
    assert sync["automated"]["prune"] is True
    assert sync["automated"]["selfHeal"] is True


def test_helm_to_argocd_app_destination_namespace():
    r = build_prometheus_release("monitoring")
    app = r.to_argocd_app()
    assert app["spec"]["destination"]["namespace"] == "monitoring"


# ===========================================================================
# RBAC tests (6 tests)
# ===========================================================================

def test_readonly_role_no_wildcard_verb():
    role = build_readonly_role("default")
    assert role.has_wildcard_verb() is False


def test_readonly_role_no_wildcard_resource():
    role = build_readonly_role("default")
    assert role.has_wildcard_resource() is False


def test_deploy_role_manifest_kind():
    role = build_deploy_role("apps")
    manifest = role.to_manifest()
    assert manifest["kind"] == "Role"


def test_admin_role_wildcard_detected():
    role = K8sRBACRole("admin", "default", rules=[
        {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}
    ])
    assert role.has_wildcard_verb() is True
    assert role.has_wildcard_resource() is True


def test_role_manifest_namespace():
    role = build_readonly_role("production")
    assert role.to_manifest()["metadata"]["namespace"] == "production"


def test_role_manifest_api_version():
    role = build_deploy_role("staging")
    assert role.to_manifest()["apiVersion"] == "rbac.authorization.k8s.io/v1"


# ===========================================================================
# Network policy tests (5 tests)
# ===========================================================================

def test_deny_all_policy_kind():
    np = build_deny_all_network_policy("default")
    assert np["kind"] == "NetworkPolicy"


def test_deny_all_policy_types():
    np = build_deny_all_network_policy("default")
    types = np["spec"]["policyTypes"]
    assert "Ingress" in types
    assert "Egress" in types


def test_allow_ingress_policy_port():
    np = build_allow_ingress_policy("backend", 8080, "frontend")
    ports = np["spec"]["ingress"][0]["ports"]
    assert any(p["port"] == 8080 for p in ports)


def test_allow_ingress_policy_from_namespace():
    np = build_allow_ingress_policy("api", 3000, "gateway")
    from_selector = np["spec"]["ingress"][0]["from"][0]["namespaceSelector"]
    assert from_selector["matchLabels"]["name"] == "gateway"


def test_deny_all_policy_empty_pod_selector():
    np = build_deny_all_network_policy("test")
    assert np["spec"]["podSelector"] == {}


# ===========================================================================
# HPA tests (5 tests)
# ===========================================================================

def test_hpa_structure():
    hpa = build_hpa("webapp", "production", 2, 10, 70)
    assert hpa["kind"] == "HorizontalPodAutoscaler"
    assert hpa["spec"]["minReplicas"] == 2
    assert hpa["spec"]["maxReplicas"] == 10


def test_hpa_cpu_target():
    hpa = build_hpa("api", "staging", 1, 5, 80)
    metric = hpa["spec"]["metrics"][0]
    assert metric["resource"]["target"]["averageUtilization"] == 80


def test_hpa_invalid_min_replicas():
    with pytest.raises(ValueError):
        build_hpa("app", "default", 0, 5, 70)


def test_hpa_invalid_max_less_than_min():
    with pytest.raises(ValueError):
        build_hpa("app", "default", 5, 2, 70)


def test_hpa_invalid_cpu_target():
    with pytest.raises(ValueError):
        build_hpa("app", "default", 1, 5, 150)


# ===========================================================================
# SLO / error budget tests (8 tests)
# ===========================================================================

def test_slo_error_budget_minutes_99_9():
    slo = SLO("api", "availability", 99.9, window_days=30)
    # 30 days * 24h * 60m * 0.001 = 43.2 minutes
    assert abs(slo.error_budget_minutes() - 43.2) < 0.1


def test_slo_not_exhausted():
    slo = SLO("api", "availability", 99.9, window_days=30)
    assert slo.is_exhausted(20.0) is False


def test_slo_exhausted():
    slo = SLO("api", "availability", 99.9, window_days=30)
    assert slo.is_exhausted(50.0) is True


def test_slo_burn_rate():
    slo = SLO("api", "availability", 99.9, window_days=30)
    budget = slo.error_budget_minutes()
    rate = slo.burn_rate(budget / 2)
    assert abs(rate - 0.5) < 0.01


def test_slo_remaining_budget_pct_full():
    slo = SLO("svc", "availability", 99.0, window_days=30)
    assert slo.remaining_budget_pct(0.0) == 100.0


def test_slo_remaining_budget_pct_empty():
    slo = SLO("svc", "availability", 99.9, window_days=30)
    budget = slo.error_budget_minutes()
    assert slo.remaining_budget_pct(budget) == 0.0


def test_nines_downtime_99_9():
    mins = nines_to_downtime_minutes(99.9, window_days=30)
    assert abs(mins - 43.2) < 0.1


def test_slo_100_percent_no_budget():
    slo = SLO("svc", "availability", 100.0, window_days=30)
    assert slo.error_budget_minutes() == 0.0


# ===========================================================================
# Prometheus metric tests (6 tests)
# ===========================================================================

def test_http_request_metric_type():
    m = build_http_request_metric()
    assert m.metric_type == "counter"


def test_http_request_metric_labels():
    m = build_http_request_metric()
    assert "method" in m.labels
    assert "status_code" in m.labels


def test_latency_histogram_type():
    m = build_latency_histogram()
    assert m.metric_type == "histogram"


def test_error_rate_gauge_type():
    m = build_error_rate_gauge()
    assert m.metric_type == "gauge"


def test_metric_exposition_with_labels():
    m = build_http_request_metric()
    line = m.to_exposition({"method": "GET", "status_code": "200", "path": "/api"}, 42.0)
    assert "http_requests_total" in line
    assert "42.0" in line


def test_calculate_error_rate():
    rate = calculate_error_rate(1000, 50)
    assert abs(rate - 0.05) < 0.0001


# ===========================================================================
# Grafana / alert rule tests (5 tests)
# ===========================================================================

def test_grafana_dashboard_title():
    d = build_grafana_dashboard("SLO Dashboard", [])
    assert d["title"] == "SLO Dashboard"


def test_grafana_dashboard_empty_title_raises():
    with pytest.raises(ValueError):
        build_grafana_dashboard("", [])


def test_slo_panel_type():
    panel = build_slo_panel("api-service", 99.9)
    assert panel["type"] == "stat"


def test_prometheus_alert_rule_structure():
    rule = build_prometheus_alert_rule(
        "HighErrorRate", 'rate(errors_total[5m]) > 0.05', "critical",
        "Error rate is above 5%"
    )
    assert rule["alert"] == "HighErrorRate"
    assert rule["labels"]["severity"] == "critical"


def test_prometheus_alert_rule_runbook_url():
    rule = build_prometheus_alert_rule("TestAlert", "up == 0", "warning", "Instance down")
    assert "runbooks.redbadger.com" in rule["annotations"]["runbook_url"]


# ===========================================================================
# Incident / post-mortem tests (7 tests)
# ===========================================================================

def test_incident_creation():
    inc = Incident("INC-001", "DB outage", "P1")
    assert inc.severity == "P1"
    assert inc.state == "open"


def test_incident_invalid_severity():
    with pytest.raises(ValueError):
        Incident("INC-002", "Test", "P5")


def test_incident_invalid_state():
    with pytest.raises(ValueError):
        Incident("INC-003", "Test", "P2", state="closed")


def test_incident_time_to_resolve():
    inc = Incident("INC-004", "Outage", "P1",
                   opened_at=datetime(2024, 1, 1, 10, 0),
                   resolved_at=datetime(2024, 1, 1, 11, 30),
                   state="resolved")
    assert inc.time_to_resolve_minutes() == 90.0


def test_incident_not_resolved():
    inc = Incident("INC-005", "Degraded", "P2")
    assert inc.time_to_resolve_minutes() is None


def test_calculate_mttr():
    incidents = [
        Incident("INC-A", "x", "P1",
                 opened_at=datetime(2024, 1, 1, 10, 0),
                 resolved_at=datetime(2024, 1, 1, 10, 30),
                 state="resolved"),
        Incident("INC-B", "y", "P2",
                 opened_at=datetime(2024, 1, 1, 12, 0),
                 resolved_at=datetime(2024, 1, 1, 13, 30),
                 state="resolved"),
    ]
    mttr = calculate_mttr(incidents)
    assert mttr > 0


def test_generate_postmortem_blameless():
    inc = Incident("INC-C", "Outage", "P1", state="resolved",
                   resolved_at=datetime(2024, 1, 1, 13, 0))
    pm = generate_postmortem(inc, "Database deadlock", ["Add connection pooling"])
    assert pm["blameless"] is True
    assert len(pm["action_items"]) == 1


# ===========================================================================
# Terraform / Terragrunt tests (8 tests)
# ===========================================================================

def test_terraform_gke_cluster_contains_resource():
    hcl = terraform_gke_cluster("prod", "prod-cluster", "europe-west2")
    assert 'resource "google_container_cluster"' in hcl


def test_terraform_gke_cluster_node_pool():
    hcl = terraform_gke_cluster("prod", "prod-cluster", "europe-west2", node_count=5)
    assert "node_count = 5" in hcl


def test_terraform_eks_cluster_encryption():
    hcl = terraform_eks_cluster("eks", "my-eks", "eu-west-2")
    assert "encryption_config" in hcl


def test_terraform_remote_state_s3():
    hcl = terraform_remote_state_s3("my-bucket", "env/prod/terraform.tfstate")
    assert 'backend "s3"' in hcl
    assert "encrypt        = true" in hcl


def test_terraform_remote_state_gcs():
    hcl = terraform_remote_state_gcs("my-gcs-bucket", "prod")
    assert 'backend "gcs"' in hcl


def test_parse_tf_plan_json_counts():
    plan = {
        "resource_changes": [
            {"change": {"actions": ["create"]}},
            {"change": {"actions": ["update"]}},
            {"change": {"actions": ["create"]}},
        ]
    }
    result = parse_tf_plan_json(plan)
    assert result["create"] == 2
    assert result["update"] == 1
    assert result["delete"] == 0


def test_is_safe_plan_no_deletes():
    assert is_safe_plan({"create": 3, "update": 1, "delete": 0}) is True


def test_is_safe_plan_with_deletes():
    assert is_safe_plan({"create": 0, "update": 0, "delete": 2}) is False


# ===========================================================================
# ArgoCD / GitOps tests (5 tests)
# ===========================================================================

def test_argocd_appset_kind():
    appset = build_argocd_appset("myapp", "https://github.com/org/repo", "envs/{{env}}", ["dev", "prod"])
    assert appset["kind"] == "ApplicationSet"


def test_argocd_appset_generators():
    appset = build_argocd_appset("app", "https://github.com/org/repo", "k8s/{{env}}", ["dev", "staging"])
    gens = appset["spec"]["generators"]
    elements = gens[0]["list"]["elements"]
    envs = [e["env"] for e in elements]
    assert "dev" in envs
    assert "staging" in envs


def test_argocd_appset_sync_policy():
    appset = build_argocd_appset("app", "https://github.com/x/y", "charts/{{env}}", ["prod"])
    sync = appset["spec"]["template"]["spec"]["syncPolicy"]
    assert sync["automated"]["prune"] is True


def test_node_react_workflow_has_test_job():
    wf = build_node_react_workflow("dev")
    assert "test" in wf["jobs"]


def test_extract_workflow_environments():
    wf = build_node_react_workflow("staging")
    envs = extract_workflow_environments(wf)
    assert "staging" in envs


# ===========================================================================
# Node.js Dockerfile tests (4 tests)
# ===========================================================================

def test_nodejs_dockerfile_multi_stage():
    df = generate_nodejs_dockerfile()
    assert df.count("FROM node:") >= 3  # deps, builder, production


def test_nodejs_dockerfile_healthcheck():
    df = generate_nodejs_dockerfile()
    assert "HEALTHCHECK" in df


def test_nodejs_dockerfile_non_root_user():
    df = generate_nodejs_dockerfile()
    assert "USER appuser" in df


def test_nodejs_dockerfile_port():
    df = generate_nodejs_dockerfile(port=4000)
    assert "EXPOSE 4000" in df


# ===========================================================================
# Vault secrets tests (6 tests)
# ===========================================================================

def test_vault_write_and_read():
    vault_write("secret/db", {"password": "secret123"})
    secret = vault_read("secret/db")
    assert secret is not None
    assert secret.get("password") == "secret123"


def test_vault_read_nonexistent():
    assert vault_read("secret/doesnotexist") is None


def test_vault_delete():
    vault_write("secret/temp", {"key": "val"})
    assert vault_delete("secret/temp") is True
    assert vault_read("secret/temp") is None


def test_vault_delete_nonexistent():
    assert vault_delete("secret/phantom") is False


def test_vault_list_paths():
    vault_write("secret/app/db", {"user": "admin"})
    vault_write("secret/app/api", {"token": "xyz"})
    paths = vault_list_paths("secret/app/")
    assert len(paths) >= 2


def test_vault_to_k8s_external_secret():
    s = VaultSecret("secret/myapp", {"db_pass": "s3cr3t"})
    es = s.to_k8s_external_secret("myapp-secret", "production")
    assert es["kind"] == "ExternalSecret"
    assert es["metadata"]["namespace"] == "production"


# ===========================================================================
# Image scanning tests (6 tests)
# ===========================================================================

def test_scan_no_vulns_not_blocked():
    result = simulate_image_scan("myapp", "latest")
    assert result.is_deployment_blocked() is False


def test_scan_critical_vuln_blocks():
    result = simulate_image_scan("myapp", "1.0", inject_vulns=[
        {"cve_id": "CVE-2024-001", "severity": "CRITICAL", "package": "openssl", "fixed_version": "3.0.8"}
    ])
    assert result.is_deployment_blocked() is True


def test_scan_high_only_not_blocked_by_default():
    result = simulate_image_scan("myapp", "1.0", inject_vulns=[
        {"cve_id": "CVE-2024-002", "severity": "HIGH", "package": "libssl"}
    ])
    # default block_on is only CRITICAL
    assert result.is_deployment_blocked() is False


def test_scan_count_by_severity():
    result = simulate_image_scan("myapp", "1.0", inject_vulns=[
        {"cve_id": "CVE-001", "severity": "CRITICAL", "package": "a"},
        {"cve_id": "CVE-002", "severity": "HIGH", "package": "b"},
        {"cve_id": "CVE-003", "severity": "HIGH", "package": "c"},
    ])
    counts = result.count_by_severity()
    assert counts["CRITICAL"] == 1
    assert counts["HIGH"] == 2


def test_scan_fixable_count():
    result = simulate_image_scan("myapp", "2.0", inject_vulns=[
        {"cve_id": "CVE-A", "severity": "HIGH", "package": "x", "fixed_version": "2.0.1"},
        {"cve_id": "CVE-B", "severity": "MEDIUM", "package": "y"},  # no fix
    ])
    assert result.fixable_count() == 1


def test_scan_custom_block_severity():
    result = simulate_image_scan("myapp", "3.0", inject_vulns=[
        {"cve_id": "CVE-003", "severity": "HIGH", "package": "curl"}
    ])
    assert result.is_deployment_blocked(block_on=["HIGH"]) is True


# ===========================================================================
# Pod security tests (6 tests)
# ===========================================================================

def test_pod_security_passes_restricted():
    spec = {
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
        "containers": [
            {
                "name": "app",
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"drop": ["ALL"]},
                },
            }
        ],
    }
    violations = validate_pod_security_context(spec, "restricted")
    assert violations == []


def test_pod_security_fails_privileged_container():
    spec = {
        "containers": [{"name": "app", "securityContext": {"privileged": True}}],
    }
    violations = validate_pod_security_context(spec, "baseline")
    assert any("privileged" in v for v in violations)


def test_pod_security_fails_run_as_root():
    spec = {
        "securityContext": {"runAsNonRoot": False, "runAsUser": 0},
        "containers": [{"name": "app", "securityContext": {}}],
    }
    violations = validate_pod_security_context(spec, "restricted")
    assert any("root" in v.lower() for v in violations)


def test_pod_security_fails_privilege_escalation():
    spec = {
        "securityContext": {"runAsNonRoot": True},
        "containers": [
            {"name": "app", "securityContext": {"allowPrivilegeEscalation": True}}
        ],
    }
    violations = validate_pod_security_context(spec, "restricted")
    assert any("allowPrivilegeEscalation" in v for v in violations)


def test_pod_security_baseline_allows_no_user():
    # baseline doesn't require runAsNonRoot
    spec = {
        "containers": [{"name": "app", "securityContext": {}}],
    }
    violations = validate_pod_security_context(spec, "baseline")
    assert not any("privileged" in v for v in violations)


def test_pod_security_fails_capabilities_add():
    spec = {
        "securityContext": {"runAsNonRoot": True},
        "containers": [
            {
                "name": "app",
                "securityContext": {
                    "allowPrivilegeEscalation": False,
                    "capabilities": {"add": ["NET_ADMIN"]},
                },
            }
        ],
    }
    violations = validate_pod_security_context(spec, "restricted")
    assert any("capabilities" in v for v in violations)


# ===========================================================================
# RBAC audit tests (4 tests)
# ===========================================================================

def test_audit_cluster_roles_finds_wildcard():
    roles = [
        {
            "metadata": {"name": "super-admin"},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
        }
    ]
    result = audit_cluster_roles(roles)
    assert "super-admin" in result["wildcard_verb_roles"]
    assert result["findings"] > 0


def test_audit_cluster_roles_clean():
    roles = [
        {
            "metadata": {"name": "pod-reader"},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}],
        }
    ]
    result = audit_cluster_roles(roles)
    assert result["findings"] == 0


def test_audit_cluster_roles_total_count():
    roles = [
        {"metadata": {"name": "r1"}, "rules": [{"verbs": ["get"]}]},
        {"metadata": {"name": "r2"}, "rules": [{"verbs": ["*"]}]},
    ]
    result = audit_cluster_roles(roles)
    assert result["total_audited"] == 2


def test_audit_empty_roles():
    result = audit_cluster_roles([])
    assert result["findings"] == 0
    assert result["total_audited"] == 0


# ===========================================================================
# Namespace isolation tests (4 tests)
# ===========================================================================

def test_namespace_isolation_compliant():
    namespaces = ["default", "monitoring"]
    policies = [
        {"metadata": {"name": "deny-all", "namespace": "default"}, "spec": {}},
        {"metadata": {"name": "deny-all", "namespace": "monitoring"}, "spec": {}},
    ]
    result = validate_namespace_isolation(namespaces, policies)
    assert result["compliant"] is True


def test_namespace_isolation_uncovered():
    namespaces = ["default", "monitoring"]
    policies = [
        {"metadata": {"name": "deny-all", "namespace": "default"}, "spec": {}},
    ]
    result = validate_namespace_isolation(namespaces, policies)
    assert result["compliant"] is False
    assert "monitoring" in result["uncovered"]


def test_namespace_isolation_no_policies():
    result = validate_namespace_isolation(["production"], [])
    assert result["compliant"] is False


def test_namespace_isolation_counts():
    namespaces = ["a", "b", "c"]
    policies = [{"metadata": {"name": "np", "namespace": "a"}, "spec": {}}]
    result = validate_namespace_isolation(namespaces, policies)
    assert result["total_namespaces"] == 3
    assert result["covered"] == 1


# ===========================================================================
# ADR builder tests (4 tests)
# ===========================================================================

def test_adr_build_valid():
    adr = build_adr(1, "Use Terraform for IaC", "accepted",
                    "Need repeatable infra", "Adopt Terraform", "Faster provisioning")
    assert adr["adr_number"] == 1
    assert adr["status"] == "accepted"


def test_adr_invalid_status():
    with pytest.raises(ValueError):
        build_adr(2, "Test ADR", "pending", "ctx", "dec", "cons")


def test_adr_title_preserved():
    adr = build_adr(3, "Adopt ArgoCD for GitOps", "proposed", "ctx", "dec", "cons")
    assert adr["title"] == "Adopt ArgoCD for GitOps"


def test_adr_decision_preserved():
    adr = build_adr(4, "Use GKE Autopilot", "accepted", "ctx",
                    "Deploy on GKE Autopilot for reduced ops overhead", "cons")
    assert "GKE Autopilot" in adr["decision"]


# ===========================================================================
# Integration-style tests (4 tests)
# ===========================================================================

def test_cluster_to_helm_integration():
    cluster = KubernetesCluster("redbadger-prod", "eks", "1.29", node_count=3)
    assert cluster.is_production_ready()
    prom = build_prometheus_release()
    cmd = prom.render_install_cmd()
    assert "kube-prometheus-stack" in cmd


def test_slo_incident_integration():
    slo = SLO("checkout", "availability", 99.9, window_days=30)
    budget = slo.error_budget_minutes()
    inc = Incident("INC-X", "Checkout degraded", "P1",
                   opened_at=datetime(2024, 2, 1, 9, 0),
                   resolved_at=datetime(2024, 2, 1, 9, 30),
                   state="resolved")
    consumed = inc.time_to_resolve_minutes()
    assert consumed < budget


def test_terraform_and_argo_integration():
    hcl = terraform_gke_cluster("prod", "rb-prod", "europe-west2", node_count=3)
    assert "google_container_cluster" in hcl
    appset = build_argocd_appset("services", "https://github.com/redbadger/services",
                                  "k8s/{{env}}", ["dev", "staging", "production"])
    assert len(appset["spec"]["generators"][0]["list"]["elements"]) == 3


def test_vault_and_pod_security_integration():
    vault_write("secret/prod/db", {"password": "strongpass"})
    secret = vault_read("secret/prod/db")
    assert secret is not None
    es = secret.to_k8s_external_secret("db-creds", "production")
    assert es["kind"] == "ExternalSecret"
    spec = {
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
        "containers": [
            {"name": "api", "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {}}}
        ],
    }
    violations = validate_pod_security_context(spec, "restricted")
    assert len(violations) == 0
