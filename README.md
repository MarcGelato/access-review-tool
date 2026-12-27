# Access Review Tool

A Python tool that audits a CSV entitlement export and flags the access
problems that show up in every periodic access review - with severity ratings
and a recommended action for each finding.

I built this from my experience managing user entitlements and RBAC in a
healthcare SaaS environment (500+ accounts, least-privilege reviews). Access
reviews fail in predictable ways: a terminated employee whose VPN access was
never removed, an account created for a project that never logged in, a
finance user who can both create vendors *and* approve payments to them.
This tool catches those automatically so reviewers spend their time on
judgment calls, not spreadsheet archaeology.

**Sample data is synthetic. No real user data is used anywhere in this
project.**

## What it checks

| Finding | Severity | Why it matters |
|---|---|---|
| Terminated employee still entitled | CRITICAL | The classic audit failure; access must be removed and post-termination activity reviewed |
| Segregation-of-duties conflict | HIGH | e.g. `vendor_create` + `payment_approve` - one person can create a fake vendor and pay it |
| Admin outside IT/Security/Engineering | HIGH | Least-privilege violation unless there's a documented justification |
| Account never used | HIGH | Provisioned access nobody needed - pure attack surface |
| Stale access (no login in 90+ days) | MEDIUM/HIGH | Recertify or remove; HIGH when the stale account is admin |
| Privilege creep (8+ roles) | MEDIUM | Access accumulated across role changes and never cleaned up |
| On leave with admin | MEDIUM | Suspend privileged access until return |
| No manager recorded | LOW | Nobody accountable to recertify the access |

## Usage

```bash
# Run a review
python3 access_review.py samples/entitlements.csv

# JSON output for ticketing/reporting pipelines
python3 access_review.py samples/entitlements.csv --json

# Tighter stale threshold, fixed review date (reproducible audits)
python3 access_review.py samples/entitlements.csv --stale-days 60 --as-of 2026-12-27
```

Exit code is `1` when CRITICAL or HIGH findings exist, so it can gate a
scheduled job or CI step. Standard library only - no dependencies.

## Input format

One row per user-role assignment (multiple rows per user are merged):

```csv
username,display_name,department,employment_status,role,privilege_level,last_login,account_created,manager
rchen,Rachel Chen,Finance,active,vendor_create,elevated,2026-12-20,2022-03-14,akumar
rchen,Rachel Chen,Finance,active,payment_approve,elevated,2026-12-20,2022-03-14,akumar
```

- `employment_status`: `active` | `terminated` | `on_leave`
- `privilege_level`: `standard` | `elevated` | `admin` (highest wins per user)
- `last_login`: `YYYY-MM-DD`, empty if never logged in

## Example output

```
========================================================================
ACCESS REVIEW REPORT  (as of 2026-12-27, stale threshold 90 days)
========================================================================
Users reviewed        : 10
Admin accounts        : 3
Users with findings   : 8
Findings              : 1 CRITICAL, 3 HIGH, 3 MEDIUM, 1 LOW
------------------------------------------------------------------------

CRITICAL
  dgarcia [terminated_access]
    Terminated employee still holds 3 role(s): crm_user, vpn_access, email_access.
    Action: Disable account and remove all entitlements immediately; review activity since termination date.

HIGH
  rchen [sod_conflict]
    Holds both 'vendor_create' and 'payment_approve' (segregation-of-duties conflict).
    Action: Remove one side of the conflict or document a compensating control with approver sign-off.
  ...
```

## Tests

```bash
python3 -m unittest discover tests -v
```

16 tests covering each check, severity escalation, threshold configuration,
CSV merging, and input validation.

## Design notes

- **Severity drives action.** Findings sort CRITICAL-first and each carries a
  concrete remediation, because a report nobody acts on is just documentation
  of known risk.
- **Terminated users short-circuit.** Once someone is terminated with access,
  other findings for that account are noise - fix the critical issue first.
- **New accounts get grace.** "Never logged in" only flags accounts older
  than 30 days, so normal onboarding doesn't generate false positives.
- **Reproducible audits.** `--as-of` pins the review date so the same export
  always produces the same report - important when an auditor asks how a
  finding was generated.
- **SoD pairs are data, not code.** Conflict pairs live in one list at the
  top of the file; adding your organization's pairs is a one-line change.

## Roadmap

- [ ] CSV/HTML report export for manager recertification campaigns
- [ ] Dormant privileged-role detection (admin role held but never exercised)
- [ ] Joiner/mover/leaver diff mode: compare two exports, report changes
- [ ] Configurable SoD pairs and thresholds via JSON config
