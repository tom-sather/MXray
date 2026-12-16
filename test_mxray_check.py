import asyncio
import unittest
from unittest.mock import patch

import MXray


def fake_result(domain, status="Valid", reason="MX and website look normal"):
    result = {key: "" for key in MXray.FIELDNAMES_DOMAIN}
    result.update({
        "domain": domain,
        "has_mx": True,
        "has_a": True,
        "mx_category": "Mailbox Provider",
        "mx_provider": "Example",
        "mx_family": "example-family",
        "mx_risk_tier": "low",
        "website_status": "live",
        "status": status,
        "reason": reason,
    })
    return result


class CheckApiTests(unittest.TestCase):
    def setUp(self):
        MXray.clear_cache()
        self.calls = []

    def tearDown(self):
        MXray.clear_cache()

    def _patch_pipeline(self, statuses=None, delay=None):
        statuses = statuses or {}
        delay = delay or {}
        calls = self.calls

        async def pipeline(analyzer, domain):
            calls.append(domain)
            if domain in delay:
                await asyncio.sleep(delay[domain])
            status = statuses.get(domain, "Valid")
            if isinstance(status, Exception):
                raise status
            return fake_result(domain, status=status)

        return patch.object(MXray.EmailDomainAnalyzer, "process_domain_pipeline", pipeline)

    def test_returns_one_row_per_entry_in_order_with_csv_columns(self):
        with self._patch_pipeline({"trap.example": "Trap"}):
            rows = MXray.check(["a@good.example", "b@trap.example", "c@good.example"])

        self.assertEqual([r["email"] for r in rows], ["a@good.example", "b@trap.example", "c@good.example"])
        self.assertEqual([r["status"] for r in rows], ["Valid", "Trap", "Valid"])
        expected_keys = ["email"] + MXray.FIELDNAMES_DOMAIN + MXray.FIELDNAMES_EMAIL_FLAGS
        for row in rows:
            self.assertEqual(list(row.keys()), expected_keys)
        # Each domain is looked up once even when several addresses share it.
        self.assertEqual(sorted(self.calls), ["good.example", "trap.example"])

    def test_accepts_a_single_string(self):
        with self._patch_pipeline():
            rows = MXray.check("person@good.example")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["domain"], "good.example")

    def test_empty_input_returns_empty_list(self):
        with self._patch_pipeline():
            self.assertEqual(MXray.check([]), [])
        self.assertEqual(self.calls, [])

    def test_entry_without_a_domain_is_invalid_and_not_looked_up(self):
        with self._patch_pipeline():
            rows = MXray.check(["not an address", "", None])
        self.assertEqual([r["status"] for r in rows], ["Invalid", "Invalid", "Invalid"])
        self.assertTrue(all(r["reason"] == "No valid domain in input" for r in rows))
        self.assertEqual(self.calls, [])

    def test_timeout_returns_unknown_for_unfinished_domains_only(self):
        with self._patch_pipeline(delay={"slow.example": 5}):
            rows = MXray.check(["a@fast.example", "b@slow.example"], timeout=0.2)

        self.assertEqual(rows[0]["status"], "Valid")
        self.assertEqual(rows[1]["status"], "Unknown")
        self.assertIn("did not finish within 0.2s", rows[1]["reason"])
        # A timed-out domain is not cached, so the next call checks it again.
        self.assertIs(MXray.DOMAIN_RESULT_CACHE.get("slow.example", None), None)
        self.assertIsNot(MXray.DOMAIN_RESULT_CACHE.get("fast.example", None), None)

    def test_pipeline_error_returns_unknown_instead_of_raising(self):
        with self._patch_pipeline({"boom.example": RuntimeError("resolver exploded")}):
            rows = MXray.check(["a@boom.example", "b@good.example"])
        self.assertEqual(rows[0]["status"], "Unknown")
        self.assertIn("resolver exploded", rows[0]["reason"])
        self.assertEqual(rows[1]["status"], "Valid")

    def test_second_call_uses_cached_domain_result(self):
        with self._patch_pipeline():
            MXray.check(["a@good.example"])
            MXray.check(["b@good.example"])
        self.assertEqual(self.calls, ["good.example"])

    def test_known_bad_override_and_role_flag_are_applied(self):
        with self._patch_pipeline():
            rows = MXray.check(["info@6gmail.com"])
        self.assertEqual(rows[0]["override_status"], "known_bad")
        self.assertEqual(rows[0]["status"], "Suppressed")
        self.assertTrue(rows[0]["is_role_account"])


    def test_history_is_off_by_default(self):
        with self._patch_pipeline(), \
                patch.object(MXray.EmailDomainAnalyzer, "write_history", autospec=True) as write_history:
            write_history.side_effect = lambda analyzer, results: self.assertFalse(analyzer.enable_history)
            MXray.check(["a@good.example"])
        self.assertTrue(write_history.called)

    def test_check_inside_a_running_loop_points_to_check_async(self):
        async def call():
            return MXray.check(["a@good.example"])

        with self._patch_pipeline():
            with self.assertRaises(RuntimeError) as ctx:
                asyncio.run(call())
        self.assertIn("check_async", str(ctx.exception))

    def test_check_async_works_inside_a_running_loop(self):
        async def call():
            return await MXray.check_async(["a@good.example"], timeout=2)

        with self._patch_pipeline():
            rows = asyncio.run(call())
        self.assertEqual(rows[0]["status"], "Valid")


class SuppressedStatusTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = MXray.EmailDomainAnalyzer(check_website=False, enable_history=False)
        self.listed = "6gmail.com"  # in domain_known_bad.csv
        self.assertIn(self.listed, self.analyzer.known_bad_domains)

    def _finalize(self, domain, status, reason="Domain has valid MX records"):
        results = {domain: fake_result(domain, status=status, reason=reason)}
        self.analyzer.finalize_domain_results(results)
        return results[domain]

    def test_listed_domain_with_clean_dns_reads_suppressed_not_valid(self):
        result = self._finalize(self.listed, "Valid")
        self.assertEqual(result["status"], "Suppressed")
        self.assertIn("domain_known_bad.csv", result["reason"])
        self.assertIn("Domain has valid MX records", result["reason"])

    def test_listed_domain_with_unknown_dns_reads_suppressed(self):
        self.assertEqual(self._finalize(self.listed, "Unknown")["status"], "Suppressed")

    def test_more_specific_bad_statuses_are_kept(self):
        for status in ("Trap", "Parked", "Disposable", "Invalid", "Suspicious"):
            with self.subTest(status=status):
                self.assertEqual(self._finalize(self.listed, status)["status"], status)

    def test_unlisted_domain_keeps_its_status(self):
        result = self._finalize("good.example", "Valid")
        self.assertEqual(result["status"], "Valid")
        self.assertEqual(result["override_status"], "")

    def test_risk_score_is_the_same_as_before_the_status_change(self):
        result = self._finalize(self.listed, "Valid")
        baseline = fake_result(self.listed, status="Valid")
        baseline["override_status"] = "known_bad"
        expected_score, expected_level, _ = self.analyzer.score_domain_risk(baseline)
        self.assertEqual(result["risk_score"], expected_score)
        self.assertEqual(result["risk_level"], expected_level)

    def test_finalizing_twice_does_not_nest_the_reason(self):
        results = {self.listed: fake_result(self.listed, status="Valid")}
        self.analyzer.finalize_domain_results(results)
        first = dict(results[self.listed])
        self.analyzer.finalize_domain_results(results)
        self.assertEqual(results[self.listed]["status"], "Suppressed")
        self.assertEqual(results[self.listed]["reason"], first["reason"])


if __name__ == "__main__":
    unittest.main()
