"""
sre_observability.py — SRE practices: SLO/SLA/error budgets, incident management,
Prometheus metrics, Grafana dashboard configs, and post-mortem templates.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# SLO / SLA / Error budget
# ---------------------------------------------------------------------------

@dataclass
class SLO:
    service_name: str
    slo_type: str  # "availability", "latency", "error_rate"
    target_pct: float  # e.g. 99.9
    window_days: int = 30

    def error_budget_minutes(self) -> float:
        total_minutes = self.window_days * 24 * 60
        allowed_downtime_pct = 100.0 - self.target_pct
        return round(total_minutes * (allowed_downtime_pct / 100), 2)

    def is_exhausted(self, consumed_minutes: float) -> bool:
        return consumed_minutes >= self.error_budget_minutes()

    def burn_rate(self, consumed_minutes: float) -> float:
        budget = self.error_budget_minutes()
        if budget == 0:
            return float("inf")
        return round(consumed_minutes / budget, 4)

    def remaining_budget_pct(self, consumed_minutes: float) -> float:
        budget = self.error_budget_minutes()
        if budget == 0:
            return 0.0
        remaining = max(0.0, budget - consumed_minutes)
        return round(remaining / budget * 100, 2)


def nines_to_downtime_minutes(nines: float, window_days: int = 30) -> float:
    availability = nines / 100.0
    total_minutes = window_days * 24 * 60
    return round(total_minutes * (1 - availability), 2)


# ---------------------------------------------------------------------------
# Prometheus metric helpers
# ---------------------------------------------------------------------------

METRIC_TYPES = {"counter", "gauge", "histogram", "summary"}


@dataclass
class PrometheusMetric:
    name: str
    metric_type: str
    help_text: str
    labels: List[str] = field(default_factory=list)

    def validate(self) -> List[str]:
        errors = []
        if not re.match_metric_name(self.name):
            errors.append(f"Invalid metric name: {self.name}")
        if self.metric_type not in METRIC_TYPES:
            errors.append(f"Invalid metric type: {self.metric_type}")
        return errors

    def to_exposition(self, label_values: Dict[str, str], value: float) -> str:
        label_str = ",".join(f'{k}="{v}"' for k, v in label_values.items())
        if label_str:
            return f'{self.name}{{{label_str}}} {value}'
        return f"{self.name} {value}"


import re as _re

class re:
    @staticmethod
    def match_metric_name(name: str) -> bool:
        return bool(_re.match(r'^[a-zA-Z_:][a-zA-Z0-9_:]*$', name))


def build_http_request_metric() -> PrometheusMetric:
    return PrometheusMetric(
        name="http_requests_total",
        metric_type="counter",
        help_text="Total HTTP requests",
        labels=["method", "status_code", "path"],
    )


def build_latency_histogram() -> PrometheusMetric:
    return PrometheusMetric(
        name="http_request_duration_seconds",
        metric_type="histogram",
        help_text="HTTP request duration in seconds",
        labels=["method", "path"],
    )


def build_error_rate_gauge() -> PrometheusMetric:
    return PrometheusMetric(
        name="service_error_rate",
        metric_type="gauge",
        help_text="Current error rate as a ratio",
        labels=["service"],
    )


def calculate_error_rate(total_requests: int, failed_requests: int) -> float:
    if total_requests <= 0:
        return 0.0
    return round(failed_requests / total_requests, 6)


# ---------------------------------------------------------------------------
# Grafana dashboard stub
# ---------------------------------------------------------------------------

def build_grafana_dashboard(title: str, panels: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not title:
        raise ValueError("Dashboard title is required")
    return {
        "title": title,
        "schemaVersion": 38,
        "version": 1,
        "panels": panels,
        "time": {"from": "now-1h", "to": "now"},
        "refresh": "30s",
    }


def build_slo_panel(service: str, slo_target: float) -> Dict[str, Any]:
    return {
        "type": "stat",
        "title": f"{service} Availability SLO ({slo_target}%)",
        "targets": [
            {
                "expr": f'sum(rate(http_requests_total{{service="{service}",status_code!~"5.."}}[5m])) / sum(rate(http_requests_total{{service="{service}"}}[5m])) * 100',
                "legendFormat": "Availability %",
            }
        ],
        "thresholds": [
            {"color": "red", "value": 0},
            {"color": "yellow", "value": slo_target - 0.5},
            {"color": "green", "value": slo_target},
        ],
    }


# ---------------------------------------------------------------------------
# Incident management
# ---------------------------------------------------------------------------

SEVERITY_LEVELS = {"P1", "P2", "P3", "P4"}
INCIDENT_STATES = {"open", "investigating", "mitigated", "resolved"}


@dataclass
class Incident:
    incident_id: str
    title: str
    severity: str
    state: str = "open"
    opened_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    affected_services: List[str] = field(default_factory=list)
    timeline: List[Dict[str, str]] = field(default_factory=list)

    def __post_init__(self):
        if self.severity not in SEVERITY_LEVELS:
            raise ValueError(f"Invalid severity: {self.severity}")
        if self.state not in INCIDENT_STATES:
            raise ValueError(f"Invalid state: {self.state}")
        if self.opened_at is None:
            self.opened_at = datetime(2024, 1, 1, 12, 0, 0)

    def time_to_resolve_minutes(self) -> Optional[float]:
        if self.resolved_at is None:
            return None
        delta = self.resolved_at - self.opened_at
        return round(delta.total_seconds() / 60, 2)

    def add_timeline_entry(self, timestamp: str, note: str) -> None:
        self.timeline.append({"timestamp": timestamp, "note": note})

    def is_resolved(self) -> bool:
        return self.state == "resolved"


def calculate_mttr(incidents: List[Incident]) -> float:
    """Mean Time To Resolve in minutes."""
    resolved = [i for i in incidents if i.is_resolved() and i.time_to_resolve_minutes() is not None]
    if not resolved:
        return 0.0
    return round(sum(i.time_to_resolve_minutes() for i in resolved) / len(resolved), 2)


# ---------------------------------------------------------------------------
# Post-mortem template
# ---------------------------------------------------------------------------

def generate_postmortem(incident: Incident, root_cause: str, action_items: List[str]) -> Dict[str, Any]:
    return {
        "incident_id": incident.incident_id,
        "title": f"Post-mortem: {incident.title}",
        "severity": incident.severity,
        "affected_services": incident.affected_services,
        "timeline": incident.timeline,
        "root_cause": root_cause,
        "contributing_factors": [],
        "action_items": [{"item": a, "owner": "TBD", "due": "TBD"} for a in action_items],
        "blameless": True,
    }


# ---------------------------------------------------------------------------
# Alert rule builder
# ---------------------------------------------------------------------------

def build_prometheus_alert_rule(
    alert_name: str,
    expr: str,
    severity: str,
    summary: str,
    duration: str = "5m",
) -> Dict[str, Any]:
    return {
        "alert": alert_name,
        "expr": expr,
        "for": duration,
        "labels": {"severity": severity},
        "annotations": {
            "summary": summary,
            "runbook_url": f"https://runbooks.redbadger.com/{alert_name.lower()}",
        },
    }
