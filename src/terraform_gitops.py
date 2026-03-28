"""
terraform_gitops.py — Terraform IaC patterns and GitOps/ArgoCD helpers.

Covers modular Terraform config generation, remote state config, Terragrunt
patterns, ArgoCD ApplicationSet, GitHub Actions pipeline authoring.
"""

from __future__ import annotations

import re
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Terraform module stubs
# ---------------------------------------------------------------------------

def terraform_gke_cluster(
    resource_name: str,
    cluster_name: str,
    region: str,
    node_count: int = 3,
    machine_type: str = "e2-standard-4",
) -> str:
    return f"""resource "google_container_cluster" "{resource_name}" {{
  name     = "{cluster_name}"
  location = "{region}"

  remove_default_node_pool = true
  initial_node_count       = 1

  workload_identity_config {{
    workload_pool = "${{var.project_id}}.svc.id.goog"
  }}

  network_policy {{
    enabled = true
  }}
}}

resource "google_container_node_pool" "{resource_name}_nodes" {{
  name       = "{cluster_name}-nodes"
  cluster    = google_container_cluster.{resource_name}.name
  location   = "{region}"
  node_count = {node_count}

  node_config {{
    machine_type = "{machine_type}"
    oauth_scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }}

  autoscaling {{
    min_node_count = 1
    max_node_count = 10
  }}
}}"""


def terraform_eks_cluster(resource_name: str, cluster_name: str, region: str) -> str:
    return f"""resource "aws_eks_cluster" "{resource_name}" {{
  name     = "{cluster_name}"
  role_arn = aws_iam_role.eks_role.arn
  version  = "1.29"

  vpc_config {{
    subnet_ids              = var.private_subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = false
  }}

  encryption_config {{
    provider {{
      key_arn = aws_kms_key.eks.arn
    }}
    resources = ["secrets"]
  }}
}}"""


def terraform_remote_state_s3(bucket: str, key: str, region: str = "eu-west-2") -> str:
    return f"""terraform {{
  backend "s3" {{
    bucket         = "{bucket}"
    key            = "{key}"
    region         = "{region}"
    encrypt        = true
    dynamodb_table = "terraform-state-lock"
  }}
}}"""


def terraform_remote_state_gcs(bucket: str, prefix: str) -> str:
    return f"""terraform {{
  backend "gcs" {{
    bucket = "{bucket}"
    prefix = "{prefix}"
  }}
}}"""


def terraform_vault_secret(resource_name: str, path: str, field: str) -> str:
    return f"""data "vault_generic_secret" "{resource_name}" {{
  path = "{path}"
}}

output "{resource_name}_{field}" {{
  value     = data.vault_generic_secret.{resource_name}.data["{field}"]
  sensitive = true
}}"""


# ---------------------------------------------------------------------------
# Terraform plan parsing
# ---------------------------------------------------------------------------

def parse_tf_plan_json(plan_json: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parse a simplified terraform plan JSON (resource_changes format).
    Returns counts per action type.
    """
    counts: Dict[str, int] = {"create": 0, "update": 0, "delete": 0, "no-op": 0}
    for change in plan_json.get("resource_changes", []):
        actions = change.get("change", {}).get("actions", [])
        for action in actions:
            if action in counts:
                counts[action] += 1
    return counts


def is_safe_plan(plan_summary: Dict[str, int]) -> bool:
    return plan_summary.get("delete", 0) == 0


# ---------------------------------------------------------------------------
# Terragrunt config builder
# ---------------------------------------------------------------------------

def terragrunt_include_root() -> str:
    return """include "root" {
  path = find_in_parent_folders()
}"""


def terragrunt_remote_state(bucket: str, key_prefix: str) -> str:
    return f"""remote_state {{
  backend = "s3"
  generate = {{
    path      = "backend.tf"
    if_exists = "overwrite_terragrunt"
  }}
  config = {{
    bucket         = "{bucket}"
    key            = "{key_prefix}/${{path_relative_to_include()}}/terraform.tfstate"
    region         = "eu-west-2"
    encrypt        = true
    dynamodb_table = "terraform-state-lock"
  }}
}}"""


# ---------------------------------------------------------------------------
# ArgoCD ApplicationSet
# ---------------------------------------------------------------------------

def build_argocd_appset(
    name: str,
    repo_url: str,
    path_template: str,
    environments: List[str],
) -> Dict[str, Any]:
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "ApplicationSet",
        "metadata": {"name": name, "namespace": "argocd"},
        "spec": {
            "generators": [
                {
                    "list": {
                        "elements": [{"env": e} for e in environments]
                    }
                }
            ],
            "template": {
                "metadata": {"name": f"{name}-{{{{env}}}}"},
                "spec": {
                    "source": {
                        "repoURL": repo_url,
                        "targetRevision": "HEAD",
                        "path": path_template,
                    },
                    "destination": {
                        "server": "https://kubernetes.default.svc",
                        "namespace": "{{env}}",
                    },
                    "syncPolicy": {
                        "automated": {"prune": True, "selfHeal": True},
                        "syncOptions": ["CreateNamespace=true"],
                    },
                },
            },
        },
    }


# ---------------------------------------------------------------------------
# GitHub Actions workflow (Red Badger patterns)
# ---------------------------------------------------------------------------

def build_node_react_workflow(environment: str) -> Dict[str, Any]:
    if environment not in {"dev", "staging", "production"}:
        raise ValueError(f"Invalid environment: {environment}")
    return {
        "name": f"Deploy Node/React to {environment}",
        "on": {
            "push": {"branches": ["main"]} if environment == "production" else {"branches": [environment]},
            "workflow_dispatch": {},
        },
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {"uses": "actions/checkout@v3"},
                    {"name": "Setup Node", "uses": "actions/setup-node@v3",
                     "with": {"node-version": "20"}},
                    {"name": "Install", "run": "npm ci"},
                    {"name": "Test", "run": "npm test -- --coverage"},
                    {"name": "Lint", "run": "npm run lint"},
                ],
            },
            "docker-build": {
                "needs": "test",
                "runs-on": "ubuntu-latest",
                "steps": [
                    {"uses": "actions/checkout@v3"},
                    {"name": "Build image",
                     "run": "docker build --target production -t app:${{ github.sha }} ."},
                    {"name": "Scan image",
                     "uses": "aquasecurity/trivy-action@master",
                     "with": {"image-ref": "app:${{ github.sha }}", "severity": "CRITICAL,HIGH"}},
                ],
            },
            "deploy": {
                "needs": "docker-build",
                "runs-on": "ubuntu-latest",
                "environment": environment,
                "steps": [
                    {"name": "Deploy via Helm",
                     "run": f"helm upgrade --install app charts/app --namespace {environment} --set image.tag=${{{{ github.sha }}}}"},
                ],
            },
        },
    }


def extract_workflow_environments(workflow: Dict[str, Any]) -> List[str]:
    """Return list of environment names referenced in jobs."""
    envs = []
    for job in workflow.get("jobs", {}).values():
        env = job.get("environment")
        if env and env not in envs:
            envs.append(env)
    return envs


# ---------------------------------------------------------------------------
# Docker multi-stage for Node.js
# ---------------------------------------------------------------------------

def generate_nodejs_dockerfile(node_version: str = "20", port: int = 3000) -> str:
    return f"""# Dependencies stage
FROM node:{node_version}-alpine AS deps
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production

# Build stage
FROM node:{node_version}-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# Production stage
FROM node:{node_version}-alpine AS production
WORKDIR /app
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
COPY --from=deps /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
USER appuser
EXPOSE {port}
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://localhost:{port}/health || exit 1
CMD ["node", "dist/index.js"]
"""
