"""Tests for access_review. Run: python3 -m unittest discover tests -v"""

import os
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from access_review import User, load_users, review  # noqa: E402

AS_OF = date(2026, 12, 27)


def make_user(**overrides):
    defaults = dict(
        username="testuser",
        display_name="Test User",
        department="IT",
        employment_status="active",
        roles=["basic_access"],
        privilege_level="standard",
        last_login=date(2026, 12, 26),
        account_created=date(2024, 1, 1),
        manager="boss",
    )
    defaults.update(overrides)
    return User(**defaults)


def categories(findings):
    return {f.category for f in findings}


class TestChecks(unittest.TestCase):
    def test_clean_user_no_findings(self):
        self.assertEqual(review([make_user()], as_of=AS_OF), [])

    def test_terminated_with_access_is_critical(self):
        findings = review(
            [make_user(employment_status="terminated",
                       roles=["vpn", "email"])], as_of=AS_OF)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertEqual(findings[0].category, "terminated_access")

    def test_stale_access(self):
        findings = review(
            [make_user(last_login=date(2026, 8, 1))], as_of=AS_OF)
        self.assertIn("stale_access", categories(findings))

    def test_stale_admin_is_high(self):
        findings = review(
            [make_user(last_login=date(2026, 8, 1),
                       privilege_level="admin")], as_of=AS_OF)
        stale = [f for f in findings if f.category == "stale_access"]
        self.assertEqual(stale[0].severity, "HIGH")

    def test_custom_stale_threshold(self):
        user = make_user(last_login=date(2026, 11, 15))  # 42 days
        self.assertEqual(review([user], as_of=AS_OF, stale_days=90), [])
        self.assertIn("stale_access",
                      categories(review([user], as_of=AS_OF, stale_days=30)))

    def test_never_logged_in(self):
        findings = review(
            [make_user(last_login=None,
                       account_created=date(2026, 9, 1))], as_of=AS_OF)
        self.assertIn("never_used", categories(findings))

    def test_new_account_never_used_not_flagged(self):
        findings = review(
            [make_user(last_login=None,
                       account_created=date(2026, 12, 20))], as_of=AS_OF)
        self.assertNotIn("never_used", categories(findings))

    def test_sod_conflict(self):
        findings = review(
            [make_user(roles=["vendor_create", "payment_approve"])],
            as_of=AS_OF)
        self.assertIn("sod_conflict", categories(findings))

    def test_unexpected_admin(self):
        findings = review(
            [make_user(department="Marketing", privilege_level="admin")],
            as_of=AS_OF)
        self.assertIn("unexpected_admin", categories(findings))

    def test_expected_admin_department_ok(self):
        findings = review(
            [make_user(department="Security", privilege_level="admin")],
            as_of=AS_OF)
        self.assertNotIn("unexpected_admin", categories(findings))

    def test_privilege_creep(self):
        findings = review(
            [make_user(roles=[f"role{i}" for i in range(8)])], as_of=AS_OF)
        self.assertIn("privilege_creep", categories(findings))

    def test_on_leave_admin(self):
        findings = review(
            [make_user(employment_status="on_leave",
                       privilege_level="admin")], as_of=AS_OF)
        self.assertIn("on_leave_admin", categories(findings))

    def test_no_manager(self):
        findings = review([make_user(manager="")], as_of=AS_OF)
        self.assertIn("no_manager", categories(findings))

    def test_findings_sorted_by_severity(self):
        users = [
            make_user(username="lowuser", manager=""),
            make_user(username="crituser",
                      employment_status="terminated"),
        ]
        findings = review(users, as_of=AS_OF)
        self.assertEqual(findings[0].severity, "CRITICAL")


class TestLoading(unittest.TestCase):
    def _write_csv(self, text):
        fh = tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False)
        fh.write(text)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_multiple_roles_merged(self):
        path = self._write_csv(
            "username,display_name,department,employment_status,role,"
            "privilege_level,last_login,account_created,manager\n"
            "jsmith,J Smith,IT,active,role_a,standard,2026-12-26,2024-01-01,boss\n"
            "jsmith,J Smith,IT,active,role_b,admin,2026-12-26,2024-01-01,boss\n")
        users = load_users(path)
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0].roles, ["role_a", "role_b"])
        # Highest privilege wins.
        self.assertEqual(users[0].privilege_level, "admin")

    def test_missing_column_rejected(self):
        path = self._write_csv("username,role\njsmith,role_a\n")
        with self.assertRaises(ValueError):
            load_users(path)


if __name__ == "__main__":
    unittest.main()
