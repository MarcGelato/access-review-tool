#!/usr/bin/env python3
"""
Access review / entitlement audit tool.

Built from IAM support experience: periodic access reviews mean exporting
user entitlements and hunting for the same problems every cycle -- accounts
that haven't logged in for months but still hold access, terminated employees
whose access was never removed, users with far more privilege than their role
needs, and segregation-of-duties conflicts nobody noticed.

This tool takes a CSV entitlement export and produces an audit-ready report
flagging each issue with severity and a recommended action.

Standard library only. Sample data is synthetic.

Usage:
    python3 access_review.py samples/entitlements.csv
    python3 access_review.py samples/entitlements.csv --json
    python3 access_review.py samples/entitlements.csv --stale-days 60
    python3 access_review.py samples/entitlements.csv --as-of 2026-12-27

Input CSV columns:
    username, display_name, department, employment_status, role,
    privilege_level, last_login, account_created, manager

    employment_status: active | terminated | on_leave
    privilege_level:   standard | elevated | admin
    last_login:        YYYY-MM-DD, or empty if never logged in
"""

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime

# Segregation-of-duties conflict pairs: holding both roles is a finding.
# Classic example: the person who can create a vendor should not be the
# person who can approve payments to that vendor.
SOD_CONFLICTS = [
    ("vendor_create", "payment_approve"),
    ("user_admin", "audit_log_admin"),
    ("payroll_process", "payroll_approve"),
    ("code_deploy", "code_approve"),
    ("access_requester", "access_approver"),
]

PRIVILEGE_RANK = {"standard": 1, "elevated": 2, "admin": 3}

# Departments where admin access is expected vs. surprising.
ADMIN_EXPECTED_DEPARTMENTS = {"IT", "Security", "Engineering"}


@dataclass
class Finding:
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    category: str
    username: str
    detail: str
    recommendation: str

    def __str__(self):
        return (f"[{self.severity}] {self.username} ({self.category}): "
                f"{self.detail} -> {self.recommendation}")


@dataclass
class User:
    username: str
    display_name: str
    department: str
    employment_status: str
    roles: list = field(default_factory=list)
    privilege_level: str = "standard"
    last_login: object = None  # date or None
    account_created: object = None
    manager: str = ""


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _parse_date(value):
    value = (value or "").strip()
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%d").date()


def load_users(path):
    """Load entitlement CSV, merging multiple role rows per user."""
    users = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        required = {"username", "employment_status", "role",
                    "privilege_level", "last_login"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(
                f"CSV is missing required column(s): {', '.join(sorted(missing))}")
        for row in reader:
            username = (row.get("username") or "").strip()
            if not username:
                continue
            user = users.get(username)
            if user is None:
                user = User(
                    username=username,
                    display_name=(row.get("display_name") or "").strip(),
                    department=(row.get("department") or "").strip(),
                    employment_status=(row.get("employment_status") or "")
                    .strip().lower(),
                    last_login=_parse_date(row.get("last_login")),
                    account_created=_parse_date(row.get("account_created")),
                    manager=(row.get("manager") or "").strip(),
                )
                users[username] = user
            role = (row.get("role") or "").strip()
            if role and role not in user.roles:
                user.roles.append(role)
            level = (row.get("privilege_level") or "standard").strip().lower()
            if PRIVILEGE_RANK.get(level, 1) > PRIVILEGE_RANK[user.privilege_level]:
                user.privilege_level = level
    return list(users.values())


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def review(users, as_of=None, stale_days=90):
    as_of = as_of or date.today()
    findings = []

    for user in users:
        days_since_login = (
            (as_of - user.last_login).days if user.last_login else None)

        # Terminated but still entitled: the classic audit failure.
        if user.employment_status == "terminated" and user.roles:
            findings.append(Finding(
                "CRITICAL", "terminated_access", user.username,
                f"Terminated employee still holds {len(user.roles)} role(s): "
                f"{', '.join(user.roles)}.",
                "Disable account and remove all entitlements immediately; "
                "review activity since termination date."))
            continue  # other checks are noise until this is fixed

        # Never logged in.
        if user.last_login is None and user.roles:
            age = ((as_of - user.account_created).days
                   if user.account_created else None)
            if age is None or age > 30:
                findings.append(Finding(
                    "HIGH", "never_used", user.username,
                    f"Account has never logged in but holds "
                    f"{len(user.roles)} role(s)"
                    + (f"; created {age} days ago." if age else "."),
                    "Confirm with manager whether access is still needed; "
                    "remove if not."))
        # Stale access.
        elif days_since_login is not None and days_since_login > stale_days:
            severity = "HIGH" if user.privilege_level == "admin" else "MEDIUM"
            findings.append(Finding(
                severity, "stale_access", user.username,
                f"No login in {days_since_login} days "
                f"(last {user.last_login.isoformat()}) with "
                f"{user.privilege_level} privilege.",
                "Manager to recertify or remove access."))

        # Admin outside IT/Security/Engineering.
        if (user.privilege_level == "admin"
                and user.department not in ADMIN_EXPECTED_DEPARTMENTS):
            findings.append(Finding(
                "HIGH", "unexpected_admin", user.username,
                f"Admin privilege in {user.department or 'unknown'} department.",
                "Verify business justification; downgrade to least "
                "privilege if not required."))

        # Excessive role count (privilege creep).
        if len(user.roles) >= 8:
            findings.append(Finding(
                "MEDIUM", "privilege_creep", user.username,
                f"Holds {len(user.roles)} roles, suggesting accumulated "
                f"access from role changes.",
                "Review each role against current job duties; remove "
                "leftovers from prior roles."))

        # Segregation of duties.
        role_set = set(user.roles)
        for role_a, role_b in SOD_CONFLICTS:
            if role_a in role_set and role_b in role_set:
                findings.append(Finding(
                    "HIGH", "sod_conflict", user.username,
                    f"Holds both '{role_a}' and '{role_b}' "
                    f"(segregation-of-duties conflict).",
                    "Remove one side of the conflict or document a "
                    "compensating control with approver sign-off."))

        # On leave with admin.
        if (user.employment_status == "on_leave"
                and user.privilege_level == "admin"):
            findings.append(Finding(
                "MEDIUM", "on_leave_admin", user.username,
                "On leave but retains admin privilege.",
                "Suspend privileged access until return."))

        # No manager = nobody to recertify.
        if not user.manager and user.employment_status == "active":
            findings.append(Finding(
                "LOW", "no_manager", user.username,
                "No manager recorded; access cannot be recertified.",
                "Assign an accountable manager/owner."))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.username))
    return findings


def summary_stats(users, findings):
    return {
        "total_users": len(users),
        "active": sum(1 for u in users if u.employment_status == "active"),
        "terminated_with_access": sum(
            1 for f in findings if f.category == "terminated_access"),
        "admins": sum(1 for u in users if u.privilege_level == "admin"),
        "findings_by_severity": dict(Counter(f.severity for f in findings)),
        "findings_by_category": dict(Counter(f.category for f in findings)),
        "users_with_findings": len({f.username for f in findings}),
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def render_report(users, findings, as_of, stale_days):
    stats = summary_stats(users, findings)
    lines = []
    lines.append("=" * 72)
    lines.append(f"ACCESS REVIEW REPORT  (as of {as_of.isoformat()}, "
                 f"stale threshold {stale_days} days)")
    lines.append("=" * 72)
    lines.append(f"Users reviewed        : {stats['total_users']}")
    lines.append(f"Admin accounts        : {stats['admins']}")
    lines.append(f"Users with findings   : {stats['users_with_findings']}")
    sev = stats["findings_by_severity"]
    lines.append("Findings              : "
                 + ", ".join(f"{sev.get(s, 0)} {s}"
                             for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")))
    lines.append("-" * 72)

    if not findings:
        lines.append("No findings. Access looks clean.")
    else:
        current = None
        for finding in findings:
            if finding.severity != current:
                current = finding.severity
                lines.append(f"\n{current}")
            lines.append(f"  {finding.username} [{finding.category}]")
            lines.append(f"    {finding.detail}")
            lines.append(f"    Action: {finding.recommendation}")
    lines.append("=" * 72)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Review a CSV entitlement export for access issues.")
    parser.add_argument("csv", help="Path to entitlements CSV")
    parser.add_argument("--json", action="store_true",
                        help="Output findings as JSON")
    parser.add_argument("--stale-days", type=int, default=90,
                        help="Days without login before access is stale "
                             "(default 90)")
    parser.add_argument("--as-of", default=None,
                        help="Review date YYYY-MM-DD (default today)")
    args = parser.parse_args(argv)

    as_of = _parse_date(args.as_of) if args.as_of else date.today()
    users = load_users(args.csv)
    findings = review(users, as_of=as_of, stale_days=args.stale_days)

    if args.json:
        print(json.dumps({
            "as_of": as_of.isoformat(),
            "summary": summary_stats(users, findings),
            "findings": [vars(f) for f in findings],
        }, indent=2))
    else:
        print(render_report(users, findings, as_of, args.stale_days))

    # Non-zero exit when critical/high findings exist, for pipeline gating.
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
