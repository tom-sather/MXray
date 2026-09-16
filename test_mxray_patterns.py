import csv
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import MXray


class AddressPatternTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._file_patch = patch.object(
            MXray.EmailDomainAnalyzer,
            "load_simple_domain_file",
            return_value=set(),
        )
        cls._history_patch = patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        )
        cls._file_patch.start()
        cls._history_patch.start()
        cls.analyzer = MXray.EmailDomainAnalyzer(check_website=False)
        cls.analyzer.allowlisted_domains = {"trustedco.com"}

    @classmethod
    def tearDownClass(cls):
        cls._history_patch.stop()
        cls._file_patch.stop()

    def test_disposamail_lhs_accepts_each_count_split_and_mixed_order(self):
        matches = [
            "vacivi1692@minduls.com",
            "abcde12345@qzvx.com",
            "ab12cd34ef@qzvx.com",
            "abcdefg123@qzvx.com",
            "  ABC12D34EF@QZVX.COM  ",
        ]

        for email in matches:
            with self.subTest(email=email):
                self.assertTrue(self.analyzer.is_disposamail_pattern(email))

    def test_disposamail_lhs_rejects_wrong_shape_or_counts(self):
        nonmatches = [
            "abcd123456@qzvx.com",
            "abcdefgh12@qzvx.com",
            "abcde-1234@qzvx.com",
            "abcdé12345@qzvx.com",
            "abcde1234@qzvx.com",
            "abcde123456@qzvx.com",
        ]

        for email in nonmatches:
            with self.subTest(email=email):
                self.assertFalse(self.analyzer.is_disposamail_pattern(email))

    def test_disposamail_rhs_requires_short_nonconsumer_com(self):
        nonmatches = [
            "abcde12345@gmail.com",
            "abcde12345@yahoo.com",
            "abcde12345@aol.com",
            "abcde12345@outlook.com",
            "abcde12345@hotmail.com",
            "abcde12345@icloud.com",
            "abcde12345@mail.com",
            "abcde12345@gmx.com",
            "abcde12345@protonmail.com",
            "abcde12345@fastmail.com",
            "abcde12345@zoho.com",
            "abcde12345@zohomail.com",
            "abcde12345@hey.com",
            "abcde12345@qq.com",
            "abcde12345@126.com",
            "abcde12345@163.com",
            "abcde12345@naver.com",
            "abcde12345@sina.com",
            "abcde12345@mail.gmail.com",
            "abcde12345@trustedco.com",
            "abcde12345@mail.trustedco.com",
            "abcde12345@longlegitdomain.com",
            "abcde12345@abcdefghijklm.com",
            "abcde12345@qzvx.net",
        ]

        for email in nonmatches:
            with self.subTest(email=email):
                self.assertFalse(self.analyzer.is_disposamail_pattern(email))

        self.assertTrue(
            self.analyzer.is_disposamail_pattern("abcde12345@mail.qzvx.com")
        )
        self.assertTrue(
            self.analyzer.is_disposamail_pattern("abcde12345@gmailsupport.com")
        )
        self.assertTrue(
            self.analyzer.is_disposamail_pattern("abcde12345@abcdefghijkl.com")
        )

    def test_disposamail_rejects_malformed_addresses(self):
        nonmatches = [
            "abcde12345",
            "@qzvx.com",
            "abcde12345@",
            "abcde12345@@qzvx.com",
            "abcde12345@qzvx..com",
            "abcde12345@.com",
            "abcde12345@qzvx.com.",
            "abcde12345@bad space.qzvx.com",
            "abcde12345@bad_domain.qzvx.com",
            "abcde12345@-bad.qzvx.com",
            "abcde12345@bad-.qzvx.com",
            "abcde12345@bäd.qzvx.com",
            "abcde12345@xn--qzvx.com",
            None,
        ]

        for email in nonmatches:
            with self.subTest(email=email):
                self.assertFalse(self.analyzer.is_disposamail_pattern(email))

    def test_four_word_pattern_is_a_separate_syntax_only_flag(self):
        max_length_local = "-".join(("a" * 16, "b" * 15, "c" * 15, "d" * 15))
        too_long_local = "-".join(("a" * 17, "b" * 15, "c" * 15, "d" * 15))
        matches = [
            "correct-horse-battery-staple@qzvx.com",
            "amber-river-glass-cabin@gmail.com",
            "  AMBER-RIVER-GLASS-CABIN@QZVX.COM  ",
            "a-b-c-d@qzvx.com",
            f"{max_length_local}@qzvx.com",
            # This illustrates a plausible false positive; the flag is observational.
            "mary-jane-smith-jones@corp.com",
        ]
        nonmatches = [
            "alpha-beta-gamma@qzvx.com",
            "alpha-beta-gamma-delta-epsilon@qzvx.com",
            "alpha--beta-gamma-delta@qzvx.com",
            "alpha-beta-gamma-4@qzvx.com",
            "alpha_beta_gamma_delta@qzvx.com",
            "alpha+beta-gamma-delta-epsilon@qzvx.com",
            "alpha-beta-gamma-delta@bad domain.com",
            f"{too_long_local}@qzvx.com",
        ]

        for email in matches:
            with self.subTest(email=email):
                self.assertTrue(self.analyzer.is_four_word_pattern(email))
        for email in nonmatches:
            with self.subTest(email=email):
                self.assertFalse(self.analyzer.is_four_word_pattern(email))

    def test_assessment_emits_unscored_pattern_candidates(self):
        candidate = self.analyzer.assess_email_flags(
            "abcde12345@qzvx.com", [], [], -1, -1, -1
        )
        self.assertEqual(candidate["is_disposamail_pattern"], "Candidate")
        self.assertFalse(candidate["is_four_word_pattern"])
        self.assertEqual(candidate["email_risk_score"], 0)
        self.assertEqual(candidate["email_risk_level"], "Low")
        self.assertEqual(candidate["email_risk_factors"], "")

        excluded_provider = self.analyzer.assess_email_flags(
            "abcde12345@gmail.com", [], [], -1, -1, -1
        )
        self.assertFalse(excluded_provider["is_disposamail_pattern"])
        self.assertEqual(excluded_provider["email_risk_score"], 0)
        self.assertEqual(excluded_provider["email_risk_level"], "Low")

        research_only = self.analyzer.assess_email_flags(
            "correct-horse-battery-staple@qzvx.com", [], [], -1, -1, -1
        )
        self.assertTrue(research_only["is_four_word_pattern"])
        self.assertEqual(research_only["email_risk_score"], 0)
        self.assertEqual(research_only["email_risk_level"], "Low")
        self.assertEqual(research_only["email_risk_factors"], "")

        domain_result = {
            "risk_score": 40,
            "risk_factors": "Suspicious domain signals",
            "catch_all_status": "skipped",
        }
        inherited = self.analyzer.assess_email_flags(
            "abcde12345@qzvx.com", [], [], -1, -1, -1, domain_result
        )
        self.assertEqual(inherited["email_risk_score"], 40)
        self.assertEqual(inherited["email_risk_level"], "Medium")
        self.assertEqual(
            inherited["email_risk_factors"],
            "Suspicious domain signals",
        )

    def test_engagement_and_pattern_candidate_remain_separate_signals(self):
        flags = self.analyzer.assess_email_flags(
            "abcde12345@qzvx.com",
            ["Never Engaged", "0", "0"],
            ["time since last engagement", "opens", "clicks"],
            0,
            1,
            2,
        )

        self.assertEqual(
            flags["engagement_risk"],
            "Never Engaged",
        )
        self.assertEqual(flags["is_disposamail_pattern"], "Candidate")
        self.assertEqual(flags["email_risk_score"], 25)
        self.assertEqual(flags["email_risk_level"], "Low")


class EmailCsvSchemaTests(unittest.IsolatedAsyncioTestCase):
    async def test_new_flag_is_appended_without_shifting_existing_columns(self):
        with patch.object(
            MXray.EmailDomainAnalyzer,
            "load_simple_domain_file",
            return_value=set(),
        ), patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        ):
            analyzer = MXray.EmailDomainAnalyzer(check_website=False)

        domain_result = {"domain": "qzvx.com"}
        cohort_summary = {"cohort_total_domains": 1}
        expected_suffix = [
            "is_role_account",
            "is_disposamail_pattern",
            "engagement_risk",
            "email_risk_score",
            "email_risk_level",
            "email_risk_factors",
            "is_four_word_pattern",
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = os.path.join(temp_dir, "input.csv")
            output_path = os.path.join(temp_dir, "input_analysis_test.csv")
            with open(input_path, "w", newline="", encoding="utf-8") as input_file:
                writer = csv.writer(input_file)
                writer.writerow(["email"])
                writer.writerow(["abcde12345@qzvx.com"])

            with patch.object(
                MXray,
                "DOMAIN_RESULT_CACHE",
                MXray.LRUCache(100),
            ), patch.object(
                analyzer,
                "setup",
                new_callable=AsyncMock,
            ), patch.object(
                analyzer,
                "cleanup",
                new_callable=AsyncMock,
            ), patch.object(
                analyzer,
                "process_domain_pipeline",
                new_callable=AsyncMock,
                return_value=domain_result,
            ), patch.object(
                analyzer,
                "finalize_domain_results",
                return_value=cohort_summary,
            ), patch.object(
                analyzer,
                "write_review_outputs",
            ), patch.object(
                analyzer,
                "write_history",
            ):
                await analyzer.process_entries_async(
                    input_path,
                    "csv",
                    0,
                    output_path,
                    chunk_size=10,
                )

            email_output_path = output_path.replace(
                "_analysis_",
                "_email_analysis_",
            )
            with open(email_output_path, newline="", encoding="utf-8") as output_file:
                rows = list(csv.reader(output_file))

        self.assertEqual(rows[0][-len(expected_suffix):], expected_suffix)
        self.assertEqual(
            rows[1][-len(expected_suffix):],
            ["False", "Candidate", "", "0", "Low", "", "False"],
        )

if __name__ == "__main__":
    unittest.main()
