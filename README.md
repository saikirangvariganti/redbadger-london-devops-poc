# redbadger-london-devops-poc

A proof-of-concept demonstrating Kubernetes platform engineering, SRE practices
(SLO/error budgets/incidents), Terraform IaC for AWS/GCP, GitOps with ArgoCD,
and platform security — aligned to the Red Badger DevOps Engineer role.

## Tech Stack (from JD)

- **Cloud:** AWS (EKS), GCP (GKE, GKE Autopilot, Cloud Armor)
- **Kubernetes:** EKS/GKE, Helm, RBAC, network policies, pod security standards, HPA
- **IaC:** Terraform (modular), remote state (S3/GCS), Terragrunt
- **CI/CD:** GitHub Actions (complex workflow authoring, environment protection)
- **Observability:** Prometheus, Grafana, distributed tracing patterns
- **SRE:** SLO/SLA/error budget, incident management, blameless post-mortems, MTTR
- **GitOps:** ArgoCD, ApplicationSets, Flux patterns
- **Security:** HashiCorp Vault, image scanning (Trivy patterns), pod security standards,
  RBAC auditing, network segmentation
- **Containers:** Docker multi-stage builds (Node.js/React), image security
- **Scripting:** Python (this POC), Bash
- **Delivery artefacts:** Architecture Decision Records (ADRs), runbooks

## Project Structure

```
redbadger-london-devops-poc/
├── README.md
├── requirements.txt            # pytest only
├── src/
│   ├── __init__.py
│   ├── kubernetes_platform.py  # Cluster model, Helm, RBAC, network policies, HPA
│   ├── sre_observability.py    # SLO/error budget, Prometheus, Grafana, incidents, post-mortems
│   ├── terraform_gitops.py     # Terraform stubs (GKE/EKS), remote state, Terragrunt, ArgoCD, GHA
│   └── platform_security.py   # Vault, image scanning, pod security, RBAC audit, ADRs
└── tests/
    ├── (no __init__.py — avoids pytest-asyncio collection bug)
    └── test_poc.py             # 90+ standalone pytest tests
```

## Setup

```bash
pip install -r requirements.txt
```

## Run Tests

```bash
pytest tests/ -v
```

Expected output: **90+ tests passing**.

## Key Modules

| Module | What It Demonstrates |
|--------|---------------------|
| `kubernetes_platform.py` | KubernetesCluster validation (EKS/GKE), HelmRelease + ArgoCD Application generation, K8s RBAC Role model & manifest, NetworkPolicy builder, HPA config |
| `sre_observability.py` | SLO error budget calculation, burn rate, Prometheus metric model, Grafana dashboard/panel stubs, Incident lifecycle, MTTR calculation, blameless post-mortem generator, Prometheus alert rule builder |
| `terraform_gitops.py` | Terraform HCL stubs for GKE cluster, EKS cluster, S3/GCS remote state, Vault data source; plan JSON parser; Terragrunt config; ArgoCD ApplicationSet; GitHub Actions Node/React workflow; multi-stage Node.js Dockerfile |
| `platform_security.py` | HashiCorp Vault CRUD simulation, ExternalSecret manifest builder, container image vulnerability model & scan simulator, Kubernetes Pod Security Standards validator, ClusterRole wildcard auditor, namespace network isolation checker, ADR builder |
