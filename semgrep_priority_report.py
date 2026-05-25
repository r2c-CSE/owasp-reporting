#!/usr/bin/env python3
"""
Semgrep Project Findings Report Generator
===========================================
Generates a PDF report of priority findings for a specified project/repository
using the Semgrep API v2 IssuesService.

Priority finding definitions
-----------------------------
  Secrets  : open/reviewing/to-fix status, critical or high severity,
             validation = CONFIRMED_VALID, not auto-triaged as false-positive.
  Code     : open/reviewing/to-fix status, critical or high severity,
             high confidence, not auto-triaged as false-positive.
  Supply Chain: open/reviewing/to-fix status, critical or high severity,
             reachability = always_reachable or reachable.

Report sections
---------------
  1. Summary table         – finding count by scan product × severity
  2. Per-product tables    – count by status × severity (one table per product)
  3. OWASP category table  – code finding count by OWASP category × severity
  4. Finding details       – all findings, sorted by severity then scan product

Usage
-----
  python semgrep_priority_report.py --project my-org/my-repo [options]

  Options:
    --deployment-id  Semgrep org/deployment ID
                     (or set SEMGREP_DEPLOYMENT_ID env var; auto-detected if omitted)
    --project        Repository name to filter, e.g. "my-org/my-repo"
    --output         Output PDF path (default: semgrep_priority_report.pdf)

  Required env vars:
    SEMGREP_APP_TOKEN  Web API token (Settings → Tokens, Web API scope)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import textwrap
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

import requests
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

API_BASE = "https://semgrep.dev"
PAGE_LIMIT = 100  # max findings per API page

PRODUCT_LABELS: dict[str, str] = {
    "ISSUE_TYPE_SAST": "Code",
    "ISSUE_TYPE_SCA": "Supply Chain",
    "ISSUE_TYPE_SECRETS": "Secrets",
}
PRODUCT_ORDER = ["ISSUE_TYPE_SECRETS", "ISSUE_TYPE_SAST", "ISSUE_TYPE_SCA"]

# Used for sort order and full column display (all tables except summary total)
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_LABELS: dict[str, str] = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
}
# Only these count toward the "priority" total in the summary table
PRIORITY_SEVERITIES = ["CRITICAL", "HIGH"]

STATUS_ORDER = ["OPEN", "REVIEWING", "FIXING"]
STATUS_LABELS: dict[str, str] = {
    "OPEN": "Open",
    "REVIEWING": "Reviewing",
    "FIXING": "To Fix",
}

# OWASP Top 10 2025 — fixed row order for the category table
OWASP_2025: list[str] = [
    "A01:2025 - Broken Access Control",
    "A02:2025 - Security Misconfiguration",
    "A03:2025 - Software Supply Chain Failures",
    "A04:2025 - Cryptographic Failures",
    "A05:2025 - Injection",
    "A06:2025 - Insecure Design",
    "A07:2025 - Authentication Failures",
    "A08:2025 - Software or Data Integrity Failures",
    "A09:2025 - Security Logging and Alerting Failures",
    "A10:2025 - Mishandling of Exceptional Conditions",
]

# Keyword/code → 2025 category mapping (longest/most-specific first)
# Handles both 2021-numbered Semgrep rule names and direct keyword matches.
_OWASP_MAP: list[tuple[str, str]] = [
    # Direct 2025 code matches
    ("a01:2025", "A01:2025 - Broken Access Control"),
    ("a02:2025", "A02:2025 - Security Misconfiguration"),
    ("a03:2025", "A03:2025 - Software Supply Chain Failures"),
    ("a04:2025", "A04:2025 - Cryptographic Failures"),
    ("a05:2025", "A05:2025 - Injection"),
    ("a06:2025", "A06:2025 - Insecure Design"),
    ("a07:2025", "A07:2025 - Authentication Failures"),
    ("a08:2025", "A08:2025 - Software or Data Integrity Failures"),
    ("a09:2025", "A09:2025 - Security Logging and Alerting Failures"),
    ("a10:2025", "A10:2025 - Mishandling of Exceptional Conditions"),
    # 2021 code → 2025 equivalent (numbers shifted in 2025)
    ("a01:2021", "A01:2025 - Broken Access Control"),
    ("a02:2021", "A04:2025 - Cryptographic Failures"),
    ("a03:2021", "A05:2025 - Injection"),
    ("a04:2021", "A06:2025 - Insecure Design"),
    ("a05:2021", "A02:2025 - Security Misconfiguration"),
    ("a06:2021", "A03:2025 - Software Supply Chain Failures"),
    ("a07:2021", "A07:2025 - Authentication Failures"),
    ("a08:2021", "A08:2025 - Software or Data Integrity Failures"),
    ("a09:2021", "A09:2025 - Security Logging and Alerting Failures"),
    ("a10:2021", "A10:2025 - Mishandling of Exceptional Conditions"),
    # Description keywords (most specific first)
    ("broken access control",                   "A01:2025 - Broken Access Control"),
    ("security misconfiguration",               "A02:2025 - Security Misconfiguration"),
    ("supply chain",                            "A03:2025 - Software Supply Chain Failures"),
    ("vulnerable and outdated",                 "A03:2025 - Software Supply Chain Failures"),
    ("cryptographic failure",                   "A04:2025 - Cryptographic Failures"),
    ("cryptographic",                           "A04:2025 - Cryptographic Failures"),
    ("injection",                               "A05:2025 - Injection"),
    ("insecure design",                         "A06:2025 - Insecure Design"),
    ("identification and authentication",       "A07:2025 - Authentication Failures"),
    ("authentication failure",                  "A07:2025 - Authentication Failures"),
    ("authentication",                          "A07:2025 - Authentication Failures"),
    ("software and data integrity",             "A08:2025 - Software or Data Integrity Failures"),
    ("software or data integrity",              "A08:2025 - Software or Data Integrity Failures"),
    ("data integrity",                          "A08:2025 - Software or Data Integrity Failures"),
    ("logging and monitoring",                  "A09:2025 - Security Logging and Alerting Failures"),
    ("logging and alerting",                    "A09:2025 - Security Logging and Alerting Failures"),
    ("security logging",                        "A09:2025 - Security Logging and Alerting Failures"),
    ("server-side request forgery",             "A10:2025 - Mishandling of Exceptional Conditions"),
    ("ssrf",                                    "A10:2025 - Mishandling of Exceptional Conditions"),
    ("exceptional condition",                   "A10:2025 - Mishandling of Exceptional Conditions"),
]


def map_to_owasp_2025(name: str) -> str:
    """Map an OWASP category name (2021 or 2025 format) to its OWASP 2025 label."""
    lower = name.lower()
    for keyword, cat in _OWASP_MAP:
        if keyword in lower:
            return cat
    return "Other"


# PDF palette
C_HEADER_BG = colors.HexColor("#1a2540")
C_HEADER_FG = colors.white
C_ALT_ROW = colors.HexColor("#f0f4f8")
C_TOTAL_ROW = colors.HexColor("#dce3ec")
C_BORDER = colors.HexColor("#c0ccd8")
C_CRITICAL_BG = colors.HexColor("#ffe0e0")
C_CRITICAL_FG = colors.HexColor("#7a0000")
C_HIGH_BG = colors.HexColor("#fff0e0")
C_HIGH_FG = colors.HexColor("#8b3300")
C_SECTION_LINE = colors.HexColor("#3a5f9f")


# ---------------------------------------------------------------------------
# API client
# ---------------------------------------------------------------------------

class SemgrepClient:
    """Thin wrapper around the Semgrep API v2 IssuesService."""

    def __init__(self, token: str, deployment_id: str) -> None:
        self.deployment_id = deployment_id
        self._session = requests.Session()
        self._session.headers.update(
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        )

    # --- deployment lookup -------------------------------------------------

    @classmethod
    def detect_deployment_id(cls, token: str) -> str | None:
        """Fetch the first deployment ID from the v1 deployments endpoint."""
        resp = requests.get(
            f"{API_BASE}/api/v1/deployments",
            headers={"Authorization": f"Bearer {token}"},
            timeout=30,
        )
        resp.raise_for_status()
        deployments = resp.json().get("deployments", [])
        if deployments:
            return str(deployments[0]["id"])
        return None

    # --- findings ----------------------------------------------------------

    def list_issues(
        self,
        issue_types: list[str],
        extra_filter: dict[str, Any],
        repo_name: str | None = None,
        branch: str | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch all matching issues, transparently handling cursor pagination."""
        base_filter: dict[str, Any] = {
            "aggregateIssueStates": ["OPEN", "REVIEWING", "FIXING"],
        }
        if repo_name:
            base_filter["repositoryNames"] = [repo_name]
        # Branch filter is required by the API for deduplicated results.
        # Use the specific branch if provided, otherwise target the primary branch.
        if branch:
            base_filter["refs"] = [branch]
        else:
            base_filter["onPrimaryBranch"] = True
        base_filter.update(extra_filter)

        url = f"{API_BASE}/api/agent/deployments/{self.deployment_id}/issues"
        cursor = ""
        all_issues: list[dict[str, Any]] = []

        while True:
            payload = {
                "issueTypes": issue_types,
                "limit": PAGE_LIMIT,
                "cursor": cursor,
                "sortBy": "SORT_BY_SEVERITY",
                "sortDirection": "SORT_DIRECTION_DESC",
                "filter": base_filter,
            }
            resp = self._session.post(url, json=payload, timeout=60)
            resp.raise_for_status()
            data = resp.json()

            page_issues = data.get("issues", [])
            # The API wraps each finding: {"issue": {...fields...}, "aiSilencedCount": …}
            # Unwrap to the inner issue object so all field access works uniformly.
            for item in page_issues:
                inner = item.get("issue")
                all_issues.append(inner if isinstance(inner, dict) else item)

            cursor = data.get("cursor", "")
            if not cursor or not page_issues:
                break

        return all_issues


# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------

def _norm_severity(raw: str) -> str:
    """Normalise 'SEVERITY_HIGH' or 'HIGH' → 'HIGH'."""
    return raw.upper().removeprefix("SEVERITY_")


def get_severity(finding: dict) -> str:
    # The API may use different field names; try the most common variants.
    raw = (
        finding.get("severity")
        or finding.get("severityLabel")
        or finding.get("severity_label")
        or finding.get("level")
        or ""
    )
    return _norm_severity(str(raw))


_AGGREGATE_STATE_MAP = {
    # API returns values with AGGREGATE_ISSUE_STATE_ prefix
    "AGGREGATE_ISSUE_STATE_OPEN":                          "OPEN",
    "AGGREGATE_ISSUE_STATE_REVIEWING":                     "REVIEWING",
    "AGGREGATE_ISSUE_STATE_FIXING":                        "FIXING",
    "AGGREGATE_ISSUE_STATE_FIXED":                         "FIXED",
    "AGGREGATE_ISSUE_STATE_REMOVED":                       "REMOVED",
    "AGGREGATE_ISSUE_STATE_IGNORED_APP":                   "IGNORED",
    "AGGREGATE_ISSUE_STATE_IGNORED_CODE":                  "IGNORED",
    "AGGREGATE_ISSUE_STATE_PROVISIONALLY_IGNORED_APP":     "IGNORED",
    "AGGREGATE_ISSUE_STATE_UNKNOWN":                       "OPEN",
    # raw status field variants
    "ISSUE_STATUS_UNRESOLVED": "OPEN",
    "ISSUE_STATUS_MUTED":      "IGNORED",
    "ISSUE_STATUS_FIXED":      "FIXED",
    "ISSUE_STATUS_REMOVED":    "REMOVED",
}

# These are the only statuses we include in the report
ACTIVE_STATUSES = {"OPEN", "REVIEWING", "FIXING"}


def _norm_validation(raw: str) -> str:
    """Normalize 'VALIDATION_STATE_CONFIRMED_VALID' → 'CONFIRMED_VALID'."""
    return raw.upper().removeprefix("VALIDATION_STATE_")


def _norm_reachability(raw: str) -> str:
    """Normalize 'REACHABILITY_ALWAYS_REACHABLE' → 'ALWAYS_REACHABLE'."""
    return raw.upper().removeprefix("REACHABILITY_")


def _is_priority(product: str, finding: dict) -> bool:
    """Return True if this finding meets all priority criteria for its product.

    Priority definition (applied client-side to guard against silently-ignored
    server-side filters):
      All products : critical or high severity
      Secrets      : validationState == CONFIRMED_VALID
      Code (SAST)  : high confidence (enforced via server-side filter)
      Supply Chain : reachability in {ALWAYS_REACHABLE, REACHABLE}

    API values use prefixes (VALIDATION_STATE_*, REACHABILITY_*) stripped by
    the normalization helpers before comparison.
    """
    if get_severity(finding) not in PRIORITY_SEVERITIES:
        return False
    if product == "ISSUE_TYPE_SECRETS":
        attrs = finding.get("secretsAttributes") or {}
        vs = _norm_validation(str(attrs.get("validationState", "")))
        if vs != "CONFIRMED_VALID":
            return False
    elif product == "ISSUE_TYPE_SCA":
        attrs = finding.get("scaAttributes") or {}
        reach = _norm_reachability(str(attrs.get("reachability", "")))
        if reach not in {"ALWAYS_REACHABLE", "REACHABLE"}:
            return False
    return True


def get_status(finding: dict) -> str:
    """Return normalised status: OPEN | REVIEWING | FIXING | FIXED | IGNORED | REMOVED."""
    agg = finding.get("aggregateState") or finding.get("aggregate_state", "")
    raw = finding.get("status") or finding.get("triageState") or ""
    candidate = agg or raw
    return _AGGREGATE_STATE_MAP.get(candidate, candidate.removeprefix("AGGREGATE_ISSUE_STATE_") or "OPEN")


def get_owasp_2025_categories(finding: dict) -> list[str]:
    """Return deduplicated OWASP 2025 categories for this finding."""
    names = finding.get("ruleOwaspNames") or []
    if not names:
        return []
    mapped = dict.fromkeys(map_to_owasp_2025(n) for n in names)  # preserve order, deduplicate
    return list(mapped)


def get_cwe_names(finding: dict) -> str:
    names = finding.get("ruleCweNames") or []
    return ", ".join(names[:2]) if names else ""


def get_sca_details(finding: dict) -> str:
    """Return a compact SCA summary: CVE + dependency + reachability."""
    attrs = finding.get("scaAttributes") or {}
    parts: list[str] = []
    vuln_id = attrs.get("vulnDatabaseIdentifier", "")
    if vuln_id:
        parts.append(vuln_id)
    dep = attrs.get("foundDependency") or {}
    dep_name = dep.get("package") or dep.get("name", "")
    dep_ver = dep.get("version", "")
    if dep_name:
        parts.append(f"{dep_name}@{dep_ver}" if dep_ver else dep_name)
    reach_raw = attrs.get("reachability", "")
    if reach_raw:
        # Strip REACHABILITY_ prefix, then title-case for display
        reach_norm = _norm_reachability(reach_raw)
        parts.append(reach_norm.replace("_", " ").title())
    return " | ".join(parts)


def get_secrets_details(finding: dict) -> str:
    """Return secret type + normalized validation state."""
    attrs = finding.get("secretsAttributes") or {}
    secret_type = attrs.get("secretType", "")
    validation_raw = attrs.get("validationState", "")
    validation = _norm_validation(validation_raw).replace("_", " ").title() if validation_raw else ""
    parts = [p for p in [secret_type, validation] if p]
    return " | ".join(parts)


def get_sast_details(finding: dict) -> str:
    """Return OWASP 2025 category + CWE."""
    cats = get_owasp_2025_categories(finding)
    owasp_str = cats[0] if cats else ""
    cwe = get_cwe_names(finding)
    parts = [p for p in [owasp_str, cwe] if p and p != "Other"]
    return " | ".join(parts)


def get_details_cell(product: str, finding: dict) -> str:
    """Return the product-appropriate detail string."""
    if product == "ISSUE_TYPE_SECRETS":
        return get_secrets_details(finding)
    if product == "ISSUE_TYPE_SCA":
        return get_sca_details(finding)
    return get_sast_details(finding)


def shorten_rule(rule_id: str, max_len: int = 45) -> str:
    if len(rule_id) <= max_len:
        return rule_id
    parts = rule_id.split(".")
    if len(parts) > 1:
        short = ".".join(parts[-2:])
        return short if len(short) <= max_len else short[-max_len:]
    return "…" + rule_id[-(max_len - 1):]


def shorten_path(path: str, max_len: int = 50) -> str:
    if len(path) <= max_len:
        return path
    return "…" + path[-(max_len - 1):]


def shorten_repo(name: str, max_len: int = 30) -> str:
    if len(name) <= max_len:
        return name
    # keep org/repo format, truncating the repo part
    if "/" in name:
        org, repo = name.rsplit("/", 1)
        avail = max_len - len(org) - 4
        if avail > 4:
            return f"{org}/…{repo[-avail:]}"
    return "…" + name[-(max_len - 1):]


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

def aggregate_summary(
    findings_by_product: dict[str, list[dict]],
) -> dict[str, dict[str, int]]:
    """Returns {product: {severity: count, 'TOTAL': count}}."""
    summary: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for product, findings in findings_by_product.items():
        for f in findings:
            sev = get_severity(f)
            summary[product][sev] += 1
            summary[product]["TOTAL"] += 1
    return dict(summary)


def aggregate_status_severity(
    findings: list[dict],
) -> dict[str, dict[str, int]]:
    """Returns {status: {severity: count, 'TOTAL': count}, 'TOTAL': {…}}."""
    tbl: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for f in findings:
        sev = get_severity(f)
        status = get_status(f)
        tbl[status][sev] += 1
        tbl[status]["TOTAL"] += 1
        tbl["TOTAL"][sev] += 1
        tbl["TOTAL"]["TOTAL"] += 1
    return dict(tbl)


def aggregate_owasp(
    sast_findings: list[dict],
) -> dict[str, dict[str, int]]:
    """Returns {owasp_2025_category: {severity: count, 'TOTAL': count}}.

    All 10 OWASP 2025 categories are always present (with zero counts if unused).
    Findings with no OWASP tag land in 'Uncategorized'.
    """
    tbl: dict[str, dict[str, int]] = {cat: defaultdict(int) for cat in OWASP_2025}
    tbl["Uncategorized"] = defaultdict(int)

    for f in sast_findings:
        sev = get_severity(f)
        cats = get_owasp_2025_categories(f)
        if not cats:
            tbl["Uncategorized"][sev] += 1
            tbl["Uncategorized"]["TOTAL"] += 1
        else:
            for cat in cats:
                if cat not in tbl:
                    tbl[cat] = defaultdict(int)  # handles 'Other' bucket
                tbl[cat][sev] += 1
                tbl[cat]["TOTAL"] += 1

    return tbl


# ---------------------------------------------------------------------------
# PDF helpers
# ---------------------------------------------------------------------------

def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    extra: list[ParagraphStyle] = [
        ParagraphStyle(
            "RPT_Title",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=28,
            spaceAfter=6,
            textColor=C_HEADER_BG,
            alignment=TA_LEFT,
        ),
        ParagraphStyle(
            "RPT_Meta",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#555555"),
        ),
        ParagraphStyle(
            "RPT_H1",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=18,
            spaceBefore=18,
            spaceAfter=6,
            textColor=C_HEADER_BG,
            borderPad=0,
        ),
        ParagraphStyle(
            "RPT_H2",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=15,
            spaceBefore=12,
            spaceAfter=5,
            textColor=colors.HexColor("#2a4070"),
        ),
        ParagraphStyle(
            "RPT_Cell",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=7,
            leading=9,
            wordWrap="CJK",
        ),
        ParagraphStyle(
            "RPT_CellBold",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=7,
            leading=9,
        ),
        # Finding detail list styles
        ParagraphStyle(
            "RPT_FindingLine1",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=11,
            spaceBefore=7,
            spaceAfter=1,
        ),
        ParagraphStyle(
            "RPT_FindingLine2",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=7.5,
            leading=10,
            spaceAfter=1,
            leftIndent=10,
            textColor=colors.HexColor("#444444"),
        ),
    ]
    result = {}
    for s in extra:
        result[s.name] = s
    return result


def _base_table_style(
    n_rows: int,
    col_align_right: list[int] | None = None,
    has_total_row: bool = True,
) -> list[tuple]:
    cmds: list[tuple] = [
        # Header
        ("BACKGROUND", (0, 0), (-1, 0), C_HEADER_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), C_HEADER_FG),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("ALIGN", (0, 0), (-1, 0), "CENTER"),
        # Grid
        ("GRID", (0, 0), (-1, -1), 0.4, C_BORDER),
        ("LINEBELOW", (0, 0), (-1, 0), 1.2, C_SECTION_LINE),
        # Body
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        # Padding
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]
    # Alternating rows
    for i in range(2, n_rows, 2):  # skip header row (0) and first data row (1)
        cmds.append(("BACKGROUND", (0, i), (-1, i), C_ALT_ROW))
    # Total row
    if has_total_row and n_rows > 1:
        cmds += [
            ("BACKGROUND", (0, -1), (-1, -1), C_TOTAL_ROW),
            ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
            ("LINEABOVE", (0, -1), (-1, -1), 0.8, C_BORDER),
        ]
    # Right-align numeric columns
    for col in (col_align_right or []):
        cmds.append(("ALIGN", (col, 1), (col, -1), "RIGHT"))
    return cmds


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------

def _section_summary(
    findings_by_product: dict[str, list[dict]],
    summary: dict[str, dict[str, int]],
    S: dict[str, ParagraphStyle],
) -> list:
    elements: list = [Paragraph("Priority Findings Summary", S["RPT_H1"])]

    # All fetched findings are already filtered to Critical + High severity
    header = ["Product", "Critical", "High", "Total"]
    rows: list[list] = [header]
    grand: dict[str, int] = defaultdict(int)

    for prod in PRODUCT_ORDER:
        if prod not in findings_by_product:
            continue
        d = summary.get(prod, {})
        row = [PRODUCT_LABELS.get(prod, prod)]
        for sev in PRIORITY_SEVERITIES:
            n = d.get(sev, 0)
            row.append(str(n))
            grand[sev] += n
        priority_total = sum(d.get(s, 0) for s in PRIORITY_SEVERITIES)
        row.append(str(priority_total))
        grand["TOTAL"] += priority_total
        rows.append(row)

    total_row = (
        ["Total"]
        + [str(grand[s]) for s in PRIORITY_SEVERITIES]
        + [str(grand["TOTAL"])]
    )
    rows.append(total_row)

    col_w = [2.0 * inch, 1.1 * inch, 1.1 * inch, 1.7 * inch]
    cmds = _base_table_style(len(rows), col_align_right=[1, 2, 3])
    cmds.append(("FONTNAME", (0, 1), (0, -2), "Helvetica"))

    t = Table(rows, colWidths=col_w)
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


def _section_per_product(
    findings_by_product: dict[str, list[dict]],
    S: dict[str, ParagraphStyle],
) -> list:
    elements: list = [Paragraph("Findings by Status and Severity", S["RPT_H1"])]

    for prod in PRODUCT_ORDER:
        findings = findings_by_product.get(prod)
        if not findings:
            continue

        label = PRODUCT_LABELS.get(prod, prod)
        elements.append(Paragraph(f"{label} Findings", S["RPT_H2"]))

        tbl = aggregate_status_severity(findings)

        # All four severities — this table covers all findings, not just priority
        header = ["Status", "Critical", "High", "Medium", "Low", "Total"]
        rows: list[list] = [header]

        for status in STATUS_ORDER:
            d = tbl.get(status, {})
            if not d:
                continue
            row = [STATUS_LABELS.get(status, status)]
            for sev in SEVERITY_ORDER:
                row.append(str(d.get(sev, 0)))
            row.append(str(d.get("TOTAL", 0)))
            rows.append(row)

        tot = tbl.get("TOTAL", {})
        rows.append(
            ["Total"]
            + [str(tot.get(s, 0)) for s in SEVERITY_ORDER]
            + [str(tot.get("TOTAL", 0))]
        )

        col_w = [1.7 * inch, 0.85 * inch, 0.85 * inch, 0.85 * inch, 0.85 * inch, 0.85 * inch]
        cmds = _base_table_style(len(rows), col_align_right=[1, 2, 3, 4, 5])
        t = Table(rows, colWidths=col_w)
        t.setStyle(TableStyle(cmds))
        elements.append(t)
        elements.append(Spacer(1, 0.1 * inch))

    return elements


def _section_owasp(
    sast_findings: list[dict],
    S: dict[str, ParagraphStyle],
) -> list:
    elements: list = [Paragraph("Code Findings by OWASP 2025 Top 10 Category", S["RPT_H1"])]

    if not sast_findings:
        elements.append(Paragraph("No code findings in scope.", S["RPT_Meta"]))
        return elements

    owasp = aggregate_owasp(sast_findings)

    # Fixed row order: all 10 OWASP 2025 categories, then overflow buckets
    display_cats = OWASP_2025 + [c for c in ["Other", "Uncategorized"] if owasp.get(c, {}).get("TOTAL", 0) > 0]

    header = ["OWASP 2025 Category", "Critical", "High", "Medium", "Low", "Total"]
    rows: list[list] = [header]
    grand: dict[str, int] = defaultdict(int)

    for cat in display_cats:
        d = owasp.get(cat, {})
        row = [cat]
        for sev in SEVERITY_ORDER:
            n = d.get(sev, 0)
            row.append(str(n))
            grand[sev] += n
        total = d.get("TOTAL", 0)
        row.append(str(total))
        grand["TOTAL"] += total
        rows.append(row)

    rows.append(
        ["Total"]
        + [str(grand[s]) for s in SEVERITY_ORDER]
        + [str(grand["TOTAL"])]
    )

    col_w = [3.0 * inch, 0.7 * inch, 0.7 * inch, 0.7 * inch, 0.7 * inch, 0.7 * inch]
    cmds = _base_table_style(len(rows), col_align_right=[1, 2, 3, 4, 5])
    t = Table(rows, colWidths=col_w)
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


def _esc(s: str) -> str:
    """Escape XML special characters for ReportLab Paragraph markup."""
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


_SEV_FG_HEX: dict[str, str] = {
    "CRITICAL": "#7a0000",
    "HIGH":     "#8b3300",
    "MEDIUM":   "#5c4000",
    "LOW":      "#1a3a5c",
}


def _section_details(
    findings_by_product: dict[str, list[dict]],
    S: dict[str, ParagraphStyle],
) -> list:
    elements: list = [PageBreak(), Paragraph("Priority Finding Details", S["RPT_H1"])]

    # Combine, filter to priority severities only, and sort: critical first, then by product order
    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    prod_rank = {p: i for i, p in enumerate(PRODUCT_ORDER)}

    combined: list[tuple[str, dict]] = []
    for prod in PRODUCT_ORDER:
        for f in findings_by_product.get(prod, []):
            if get_severity(f) in PRIORITY_SEVERITIES:
                combined.append((prod, f))

    combined.sort(
        key=lambda x: (
            sev_rank.get(get_severity(x[1]), 99),
            prod_rank.get(x[0], 99),
        )
    )

    if not combined:
        elements.append(Paragraph("No critical or high severity priority findings found.", S["RPT_Meta"]))
        return elements

    for idx, (prod, f) in enumerate(combined, start=1):
        sev        = get_severity(f)
        status     = get_status(f)
        sev_label  = SEVERITY_LABELS.get(sev, sev).upper()
        prod_label = PRODUCT_LABELS.get(prod, prod)
        status_label = STATUS_LABELS.get(status, status)
        fg_hex     = _SEV_FG_HEX.get(sev, "#333333")

        # Rule — prefer human-readable path over numeric DB id
        rule = (
            f.get("rulePath") or f.get("rule_path")
            or f.get("ruleId") or f.get("rule_id")
            or f.get("checkId") or f.get("check_id") or ""
        )

        # Repository
        repo_obj = f.get("repository") or f.get("repo") or {}
        repo_name = (
            repo_obj.get("name") or repo_obj.get("full_name")
            or f.get("repositoryName") or f.get("repo_name") or ""
        )

        # File and line
        loc = f.get("location") or {}
        file_path = (
            f.get("filePath") or f.get("file_path") or f.get("path")
            or loc.get("path") or loc.get("file_path") or ""
        )
        line_raw = (
            f.get("line") or f.get("lineNumber") or f.get("line_number")
            or loc.get("line") or loc.get("start_line")
            or (loc.get("start") or {}).get("line") or ""
        )
        line_no   = str(line_raw) if line_raw else ""
        file_line = f"{file_path}:{line_no}" if file_path and line_no else file_path

        details = get_details_cell(prod, f)

        # ── Line 1: #N  SEVERITY  Product  |  Status  |  Rule ───────────────
        line1 = (
            f'<font size="8">'
            f'<b>#{idx}</b>  '
            f'<font color="{fg_hex}"><b>{_esc(sev_label)}</b></font>'
            f'  {_esc(prod_label)}'
            f' | {_esc(status_label)}'
            f' | <font name="Courier" size="7">{_esc(rule)}</font>'
            f'</font>'
        )
        elements.append(Paragraph(line1, S["RPT_FindingLine1"]))

        # ── Line 2: Repository  |  File : Line ───────────────────────────────
        loc_parts: list[str] = []
        if repo_name:
            loc_parts.append(_esc(repo_name))
        if file_line:
            loc_parts.append(_esc(file_line))
        if loc_parts:
            line2 = " | ".join(loc_parts)
            elements.append(Paragraph(line2, S["RPT_FindingLine2"]))

        # ── Line 3: Details (product-specific) ───────────────────────────────
        if details:
            elements.append(Paragraph(_esc(details), S["RPT_FindingLine2"]))

        # Thin separator between findings
        if idx < len(combined):
            elements.append(
                HRFlowable(width="100%", thickness=0.3, color=C_BORDER,
                           spaceBefore=4, spaceAfter=0)
            )

    return elements


# ---------------------------------------------------------------------------
# Page footer callback
# ---------------------------------------------------------------------------

def _make_footer(project_name: str | None, total: int):
    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#888888"))
        width, _ = letter
        footer_y = 0.45 * inch
        left = doc.leftMargin
        right = width - doc.rightMargin
        left_text = f"Semgrep Project Findings Report"
        if project_name:
            left_text += f"  |  {project_name}"
        canvas.drawString(left, footer_y, left_text)
        page_text = f"Page {doc.page}  |  {total} findings"
        canvas.drawRightString(right, footer_y, page_text)
        canvas.setStrokeColor(C_BORDER)
        canvas.line(left, footer_y + 10, right, footer_y + 10)
        canvas.restoreState()

    return on_page


# ---------------------------------------------------------------------------
# Main report generator
# ---------------------------------------------------------------------------

def generate_report(
    findings_by_product: dict[str, list[dict]],
    priority_findings_by_product: dict[str, list[dict]],
    output_path: str,
    project_name: str | None = None,
    branch: str | None = None,
) -> None:
    all_total = sum(len(v) for v in findings_by_product.values())
    priority_total = sum(len(v) for v in priority_findings_by_product.values())
    print(f"  Building PDF ({all_total} total findings, {priority_total} priority) …")

    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=0.75 * inch,
        leftMargin=0.75 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.65 * inch,
        title="Semgrep Project Findings Report",
        author="Semgrep",
        subject=f"Priority Findings{f' – {project_name}' if project_name else ''}",
    )

    S = _styles()
    elements: list = []

    # ── Title block ────────────────────────────────────────────────────────
    elements.append(Paragraph("Semgrep Project Findings Report", S["RPT_Title"]))
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    meta_lines = [f"Generated: {now_str}"]
    if project_name:
        meta_lines.append(f"Project / Repository: {project_name}")
    meta_lines.append(f"Branch: {branch if branch else 'primary branch'}")
    meta_lines.append(f"Total priority findings (Critical/High): {priority_total}")
    meta_lines.append(f"Total findings in scope: {all_total}")
    for line in meta_lines:
        elements.append(Paragraph(line, S["RPT_Meta"]))
    elements.append(Spacer(1, 0.25 * inch))

    # ── Section 1: priority summary table (C/H only) ───────────────────────
    priority_summary = aggregate_summary(priority_findings_by_product)
    elements.extend(_section_summary(priority_findings_by_product, priority_summary, S))
    elements.append(Spacer(1, 0.2 * inch))

    # ── Section 2: per-product status × severity (all findings) ───────────
    elements.extend(_section_per_product(findings_by_product, S))
    elements.append(Spacer(1, 0.2 * inch))

    # ── Section 3: OWASP category (all code findings) ─────────────────────
    elements.append(PageBreak())
    sast = findings_by_product.get("ISSUE_TYPE_SAST", [])
    elements.extend(_section_owasp(sast, S))

    # ── Section 4: priority finding details (C/H only) ────────────────────
    elements.extend(_section_details(priority_findings_by_product, S))

    footer_fn = _make_footer(project_name, priority_total)
    doc.build(elements, onFirstPage=footer_fn, onLaterPages=footer_fn)
    print(f"  PDF saved → {output_path}")


# ---------------------------------------------------------------------------
# Data fetching
# ---------------------------------------------------------------------------

def _debug_dump(label: str, findings: list[dict]) -> None:
    """Print raw field info for the first finding to diagnose field names."""
    if not findings:
        print(f"\n[DEBUG] {label}: no findings returned", file=sys.stderr)
        return
    f = findings[0]
    print(f"\n[DEBUG] {label} — first finding top-level keys:", file=sys.stderr)
    print(f"  {sorted(f.keys())}", file=sys.stderr)
    # Show every candidate severity field and its value
    sev_candidates = ["severity", "severityLabel", "severity_label", "level",
                      "severityLevel", "severity_level"]
    print(f"[DEBUG] Severity field values:", file=sys.stderr)
    for key in sev_candidates:
        val = f.get(key)
        if val is not None:
            print(f"  {key!r}: {val!r}", file=sys.stderr)
    # Show all unique raw severity values across all findings
    seen: dict[str, set] = {k: set() for k in sev_candidates}
    for finding in findings:
        for k in sev_candidates:
            v = finding.get(k)
            if v is not None:
                seen[k].add(str(v))
    print(f"[DEBUG] All unique severity values in {len(findings)} findings:", file=sys.stderr)
    for k, vals in seen.items():
        if vals:
            print(f"  {k!r}: {sorted(vals)}", file=sys.stderr)
    print(f"[DEBUG] Full first finding JSON (after unwrap):", file=sys.stderr)
    print(json.dumps(f, indent=2, default=str)[:4000], file=sys.stderr)


def fetch_priority_findings(
    client: SemgrepClient,
    project_name: str | None = None,
    branch: str | None = None,
    debug: bool = False,
) -> dict[str, list[dict]]:
    branch_label = f"branch '{branch}'" if branch else "primary branch"
    results: dict[str, list[dict]] = {}

    def _status_filter(findings: list[dict]) -> list[dict]:
        """Keep only active-status findings."""
        return [f for f in findings if get_status(f) in ACTIVE_STATUSES]

    print(f"Fetching secrets findings ({branch_label}) …")
    results["ISSUE_TYPE_SECRETS"] = client.list_issues(
        issue_types=["ISSUE_TYPE_SECRETS"],
        extra_filter={
            "validationStates": ["CONFIRMED_VALID"],
            "aiVerdicts": ["VERDICT_TRUE_POSITIVE", "VERDICT_NO_VERDICT"],
        },
        repo_name=project_name,
        branch=branch,
    )
    results["ISSUE_TYPE_SECRETS"] = _status_filter(results["ISSUE_TYPE_SECRETS"])
    print(f"  → {len(results['ISSUE_TYPE_SECRETS'])} secrets findings (after status filter)")
    if debug:
        _debug_dump("Secrets", results["ISSUE_TYPE_SECRETS"])

    print(f"Fetching code (SAST) findings ({branch_label}) …")
    results["ISSUE_TYPE_SAST"] = client.list_issues(
        issue_types=["ISSUE_TYPE_SAST"],
        extra_filter={
            "confidences": ["CONFIDENCE_HIGH"],
            "aiVerdicts": ["VERDICT_TRUE_POSITIVE", "VERDICT_NO_VERDICT"],
        },
        repo_name=project_name,
        branch=branch,
    )
    results["ISSUE_TYPE_SAST"] = _status_filter(results["ISSUE_TYPE_SAST"])
    print(f"  → {len(results['ISSUE_TYPE_SAST'])} code findings (after status filter)")
    if debug:
        _debug_dump("Code (SAST)", results["ISSUE_TYPE_SAST"])

    print(f"Fetching supply chain (SCA) findings ({branch_label}) …")
    results["ISSUE_TYPE_SCA"] = client.list_issues(
        issue_types=["ISSUE_TYPE_SCA"],
        extra_filter={
            "reachabilities": ["ALWAYS_REACHABLE", "REACHABLE"],
        },
        repo_name=project_name,
        branch=branch,
    )
    results["ISSUE_TYPE_SCA"] = _status_filter(results["ISSUE_TYPE_SCA"])
    print(f"  → {len(results['ISSUE_TYPE_SCA'])} supply chain findings (after status filter)")
    if debug:
        _debug_dump("Supply Chain (SCA)", results["ISSUE_TYPE_SCA"])

    return results


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a Semgrep priority findings PDF report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """
            Examples:
              python semgrep_priority_report.py --project my-org/my-repo
              python semgrep_priority_report.py --project my-org/my-repo --output q2-report.pdf
              SEMGREP_DEPLOYMENT_ID=12345 python semgrep_priority_report.py
            """
        ),
    )
    parser.add_argument(
        "--deployment-id",
        default=os.environ.get("SEMGREP_DEPLOYMENT_ID"),
        metavar="ID",
        help="Semgrep deployment/org ID (env: SEMGREP_DEPLOYMENT_ID; auto-detected if omitted)",
    )
    parser.add_argument(
        "--project",
        metavar="REPO",
        help='Repository name to scope report to, e.g. "my-org/my-repo". '
             "If omitted the report covers all repositories in the deployment.",
    )
    parser.add_argument(
        "--branch",
        metavar="BRANCH",
        help="Branch/ref to report on (e.g. 'main'). "
             "Defaults to the repository's primary branch if omitted.",
    )
    parser.add_argument(
        "--output",
        default="semgrep_priority_report.pdf",
        metavar="FILE",
        help="Output PDF path (default: semgrep_priority_report.pdf)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print raw API field names and severity values for the first finding "
             "of each product to stderr. Use this to diagnose blank columns.",
    )
    args = parser.parse_args()

    token = os.environ.get("SEMGREP_APP_TOKEN", "").strip()
    if not token:
        print("ERROR: SEMGREP_APP_TOKEN environment variable is not set.", file=sys.stderr)
        print("       Provision a token at https://semgrep.dev/orgs/-/settings/tokens", file=sys.stderr)
        sys.exit(1)

    deployment_id = args.deployment_id
    if not deployment_id:
        print("Deployment ID not provided — attempting auto-detection …")
        try:
            deployment_id = SemgrepClient.detect_deployment_id(token)
        except requests.HTTPError as exc:
            print(f"ERROR: Could not auto-detect deployment ID: {exc}", file=sys.stderr)
            sys.exit(1)
        if not deployment_id:
            print(
                "ERROR: No deployments found. Provide --deployment-id or SEMGREP_DEPLOYMENT_ID.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(f"Detected deployment ID: {deployment_id}")

    client = SemgrepClient(token=token, deployment_id=deployment_id)

    try:
        findings = fetch_priority_findings(
            client, project_name=args.project, branch=args.branch, debug=args.debug
        )
    except requests.HTTPError as exc:
        print(f"ERROR: API request failed: {exc}", file=sys.stderr)
        if exc.response is not None:
            print(f"       Response: {exc.response.text[:500]}", file=sys.stderr)
        sys.exit(1)

    # Derive priority subset client-side (C/H severity + product-specific criteria)
    priority_findings = {
        prod: [f for f in lst if _is_priority(prod, f)]
        for prod, lst in findings.items()
    }

    generate_report(
        findings_by_product=findings,
        priority_findings_by_product=priority_findings,
        output_path=args.output,
        branch=args.branch,
        project_name=args.project,
    )
    print("Done.")


if __name__ == "__main__":
    main()
