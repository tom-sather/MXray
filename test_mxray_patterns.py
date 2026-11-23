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
            "abcde12345@my.com",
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

    def test_typo_detection_exempts_legitimate_near_matches(self):
        for domain in ("aon.at", "my.com", "uol.com.br"):
            with self.subTest(domain=domain):
                self.assertEqual(
                    self.analyzer.detect_typo_domain(domain),
                    (False, ""),
                )

    def test_two_missing_letters(self):
        for domain, expected in (
            ("ouook.com", "outlook.com"),
            ("icod.com", "icloud.com"),
            ("ouook.net", ""),
            ("ouook.example.com", ""),
            ("outlook.com", ""),
        ):
            with self.subTest(domain=domain):
                self.assertEqual(self.analyzer.detect_typo_domain(domain), (bool(expected), expected))

    def test_typo_detection_still_flags_gmail_misspelling(self):
        self.assertEqual(
            self.analyzer.detect_typo_domain("gmai.com"),
            (True, "gmail.com"),
        )

    def test_legitimate_shared_mail_hosts_use_low_risk_provider_rules(self):
        cases = {
            "mx.netins.net.cust.b.hostedemail.com": "OpenSRS Hosted Email",
            "mx.armstrong.syn-alias.com": "Synacor",
        }

        for mx_host, provider in cases.items():
            with self.subTest(mx_host=mx_host):
                result = self.analyzer.analyze_mx_infrastructure([mx_host])
                self.assertEqual(result["mx_provider"], provider)
                self.assertEqual(result["mx_category"], "Mailbox Provider")
                self.assertEqual(result["mx_risk_tier"], "low")
                self.assertEqual(result["mx_rule_weight"], 0)
                self.assertNotIn("suspicious", result["mx_signal_flags"])
                self.assertNotIn("forwarding", result["mx_signal_flags"])

        synacor = self.analyzer.analyze_mx_infrastructure(
            ["mx.armstrong.syn-alias.com"]
        )
        _, _, factors = self.analyzer.score_domain_risk({
            **synacor,
            "status": "Valid",
            "has_mx": True,
            "has_a": True,
            "has_spf": True,
            "has_dmarc": True,
            "website_status": "live",
            "catch_all_status": "skipped",
            "is_trap_mx": False,
            "is_disposable_mx": False,
            "possible_typo_of": "",
            "domain_age": "Known",
            "domain_age_days": 1000,
            "whois_status": "ok",
        })
        self.assertFalse(
            any("Forwarding-style MX family" in factor for factor in factors)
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


class RiskRegressionTests(unittest.TestCase):
    def setUp(self):
        with patch.object(
            MXray.EmailDomainAnalyzer,
            "load_simple_domain_file",
            return_value=set(),
        ), patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        ):
            self.analyzer = MXray.EmailDomainAnalyzer(check_website=False)

    def test_history_change_is_report_only_and_scoring_is_stable(self):
        self.analyzer.history_cache = {
            "example.com": {
                "risk_level": "High",
                "risk_score": 70,
                "status": "Valid",
            }
        }
        result = {
            "domain": "example.com",
            "status": "Valid",
            "risk_score": 40,
            "risk_level": "Medium",
            "risk_factors": "",
            "mx_category": "Mailbox Provider",
            "mx_provider": "Example Mail",
            "mx_family": "example.net",
            "mx_risk_tier": "low",
            "mx_signal_flags": "hosted-mail",
            "mx_rule_weight": 40,
            "has_mx": True,
            "has_a": True,
            "has_spf": True,
            "has_dmarc": True,
            "website_status": "live",
            "catch_all_status": "skipped",
            "is_trap_mx": False,
            "is_disposable_mx": False,
            "possible_typo_of": "",
            "domain_age": "Known",
            "domain_age_days": 1000,
            "whois_status": "ok",
            "override_status": "",
            "override_reason": "",
        }
        domain_results = {"example.com": result}

        first_summary = self.analyzer.finalize_domain_results(domain_results)
        first_output = (
            result["risk_score"],
            result["risk_level"],
            result["risk_factors"],
            result["historical_status_changed"],
        )
        second_summary = self.analyzer.finalize_domain_results(domain_results)
        second_output = (
            result["risk_score"],
            result["risk_level"],
            result["risk_factors"],
            result["historical_status_changed"],
        )

        self.assertEqual(first_summary, second_summary)
        self.assertEqual(first_output, second_output)
        self.assertEqual(first_output[:2], (46, "Medium"))
        self.assertTrue(first_output[3])
        self.assertIn("Previously risky in history", first_output[2])
        self.assertNotIn("Risk changed since previous run", first_output[2])


class ConfigurationRegressionTests(unittest.TestCase):
    def setUp(self):
        with patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        ):
            self.analyzer = MXray.EmailDomainAnalyzer(check_website=False)

    def test_my_com_allowlist_overrides_suppression_entry(self):
        self.assertIn("my.com", self.analyzer.allowlisted_domains)
        self.assertIn("my.com", self.analyzer.known_bad_domains)
        result = {"domain": "my.com"}

        self.analyzer.apply_domain_overrides(result)

        self.assertEqual(result["override_status"], "allowlisted")

    def test_gmai_com_remains_known_bad_and_h_email_remains_trap_mx(self):
        self.assertNotIn("gmai.com", self.analyzer.allowlisted_domains)
        self.assertIn("gmai.com", self.analyzer.known_bad_domains)
        result = {"domain": "gmai.com"}

        self.analyzer.apply_domain_overrides(result)

        self.assertEqual(result["override_status"], "known_bad")
        self.assertTrue(self.analyzer.is_trap_mx(["mx.h-email.net"]))


class TrapHostRuleTests(unittest.TestCase):
    """Trap MX hosts from the Sept 2026 trap identification work."""

    def setUp(self):
        with patch.object(
            MXray.EmailDomainAnalyzer,
            "load_simple_domain_file",
            return_value=set(),
        ), patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        ):
            self.analyzer = MXray.EmailDomainAnalyzer(check_website=False)

    def analyze(self, domain, mx, ns="ns1.example.net"):
        intel = self.analyzer.analyze_mx_infrastructure([mx])
        dns_result = {
            "domain": domain,
            "mx_records": [mx],
            "mx_ips": [],
            "ns_records": [ns],
            "spf_record": None,
            "dmarc_record": None,
            "has_mx": True,
            "has_a": True,
            "has_spf": False,
            "has_dmarc": False,
            **intel,
        }
        return self.analyzer.analyze_domain(dns_result, {}, {})

    def test_confirmed_trap_hosts_return_trap_with_expected_weight(self):
        cases = {
            "park-mx.above.com": 50,
            "mail.h-email.net": None,  # pre-existing trap pattern, no provider rule
            "mx203.inbound-mx.net": 50,
            "mx203.inbound-mx.org": 50,
            "mx156.hostedmxserver.com": 50,
            "vmx5.spamcop.net": 50,
            "tarbaby.junkemailfilter.com": 50,
            "honeypot.21.ik2.com": 50,
            "spamtrap01.ori.net": 50,
            "gate01.ori.net": 35,
            "mail.ori.net": 35,
            "mx1.recoverhost.com": 35,
            "graymail.tnetconsulting.net": 35,
        }
        for mx_host, weight in cases.items():
            with self.subTest(mx_host=mx_host):
                result = self.analyze("typo-example.com", mx_host)
                self.assertTrue(result["is_trap_mx"])
                self.assertEqual(result["status"], "Trap")
                self.assertEqual(result["risk_level"], "Critical")
                if weight is not None:
                    self.assertEqual(result["mx_category"], "Trap Network")
                    self.assertEqual(result["mx_risk_tier"], "high")
                    self.assertEqual(result["mx_rule_weight"], weight)

    def test_trap_mx_outranks_parking_signals(self):
        # park-mx.above.com used to return Parked because parking was tested first.
        result = self.analyze("gmial-example.com", "park-mx.above.com")
        self.assertEqual(result["status"], "Trap")

        # A trap MX on a domain whose nameservers are a parking service is still a trap.
        result = self.analyze(
            "gmail-example.comgmail.com",
            "mx156.hostedmxserver.com",
            ns="ns1.sedoparking.com",
        )
        self.assertEqual(result["status"], "Trap")

    def test_plain_parking_still_returns_parked(self):
        result = self.analyze("forsale-example.com", "mail.sedoparking.com")
        self.assertFalse(result["is_trap_mx"])
        self.assertEqual(result["status"], "Parked")

        result = self.analyze(
            "forsale-example.com", "mx.example.net", ns="ns1.bodis.com"
        )
        self.assertEqual(result["status"], "Parked")

    def test_jellyfish_is_ordinary_namecheap_filtering_not_a_trap(self):
        for n in (1, 2, 3):
            mx_host = f"mx{n}-hosting.jellyfish.systems"
            with self.subTest(mx_host=mx_host):
                result = self.analyze("smallbiz-example.com", mx_host)
                self.assertFalse(result["is_trap_mx"])
                self.assertEqual(result["status"], "Valid")
                self.assertEqual(result["mx_category"], "Hosting Mail")
                self.assertEqual(result["mx_risk_tier"], "contextual")
                self.assertEqual(result["mx_rule_weight"], 8)
                self.assertNotIn("trap", result["mx_signal_flags"])

    def test_mxguarddog_customers_are_low_risk_and_not_caught_by_honeypot_rule(self):
        for mx_host in ("mx1.ik2.com", "example.com.2.ik2.com", "mx.ik2.eu", "mx.ik2.io"):
            with self.subTest(mx_host=mx_host):
                result = self.analyze("realcustomer-example.org", mx_host)
                self.assertFalse(result["is_trap_mx"])
                self.assertEqual(result["status"], "Valid")
                self.assertEqual(result["mx_provider"], "MXGuarddog")
                self.assertEqual(result["mx_risk_tier"], "low")
                self.assertEqual(result["mx_rule_weight"], 0)

        honeypot = self.analyzer.analyze_mx_infrastructure(["honeypot.21.ik2.com"])
        self.assertEqual(honeypot["mx_provider"], "MXGuarddog Honeypot")

    def test_other_junkemailfilter_hosts_are_not_traps(self):
        for mx_host in ("plato.junkemailfilter.com", "mxbackup.junkemailfilter.com", "mx.junkemailfilter.com"):
            with self.subTest(mx_host=mx_host):
                result = self.analyze("realcustomer-example.org", mx_host)
                self.assertFalse(result["is_trap_mx"])
                self.assertNotEqual(result["status"], "Trap")

    def test_single_confirmation_hosts_stay_elevated_not_trap(self):
        for mx_host in ("mx4.outsideserver.com", "mail4.outsideserver.com", "mx.mailerhost.net"):
            with self.subTest(mx_host=mx_host):
                result = self.analyze("typo-example.net", mx_host)
                self.assertFalse(result["is_trap_mx"])
                self.assertNotEqual(result["status"], "Trap")
                self.assertEqual(result["mx_risk_tier"], "elevated")
                self.assertEqual(result["mx_rule_weight"], 28)


class KnownBadListTests(unittest.TestCase):
    def setUp(self):
        with patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        ):
            self.analyzer = MXray.EmailDomainAnalyzer(check_website=False)

    def test_confirmed_trap_domains_are_loaded_and_none_is_a_real_mailbox_domain(self):
        known_bad = self.analyzer.load_simple_domain_file("domain_known_bad.csv")
        self.assertGreaterEqual(len(known_bad), 180)
        for domain in ("optoline.net", "roadunner.com", "gmal.cm", "aol.coml.com"):
            self.assertIn(domain, known_bad)
        self.assertFalse(known_bad & self.analyzer.CANONICAL_CONSUMER_DOMAINS)
        self.assertFalse(known_bad & self.analyzer.allowlisted_domains)

        result = {"domain": "optoline.net"}
        self.analyzer.apply_domain_overrides(result)
        self.assertEqual(result["override_status"], "known_bad")


class SignupPoisoningSignalTests(unittest.TestCase):
    def setUp(self):
        with patch.object(
            MXray.EmailDomainAnalyzer,
            "load_simple_domain_file",
            return_value=set(),
        ), patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        ):
            self.analyzer = MXray.EmailDomainAnalyzer(check_website=False)

    def dns_result(self, domain, mx, mx_ips, spf=None, dmarc=None):
        return {
            "domain": domain,
            "mx_records": [mx],
            "mx_ips": mx_ips,
            "ns_records": ["ns1.example.net"],
            "mx_category": "Custom",
            "mx_provider": "Custom",
            "mx_family": domain,
            "mx_risk_tier": "contextual",
            "mx_signal_flags": "",
            "mx_rule_weight": 5,
            "spf_record": spf,
            "dmarc_record": dmarc,
            "has_mx": True,
            "has_a": True,
            "has_spf": spf is not None,
            "has_dmarc": dmarc is not None,
        }

    def test_known_disposable_mx_ip_marks_rotated_domain_disposable(self):
        dns_result = self.dns_result("freshrotation.com", "mail.freshrotation.com", ["157.230.65.184"])

        result = self.analyzer.analyze_domain(dns_result, {"status": "dead"}, {})

        self.assertEqual(result["status"], "Disposable")
        self.assertIn("157.230.65.184", result["reason"])
        self.assertEqual(result["risk_level"], "Critical")

    def test_receive_only_policy_requires_bare_spf_fail_and_dmarc_reject(self):
        reject = "v=DMARC1; p=reject; adkim=s; aspf=s"
        self.assertTrue(self.analyzer.is_receive_only_policy("v=spf1 -all", reject))
        self.assertFalse(self.analyzer.is_receive_only_policy("v=spf1 include:_spf.google.com -all", reject))
        self.assertFalse(self.analyzer.is_receive_only_policy("v=spf1 -all", "v=DMARC1; p=none; sp=reject"))
        self.assertFalse(self.analyzer.is_receive_only_policy("v=spf1 -all", None))

    def test_receive_only_custom_mx_adds_risk(self):
        dns_result = self.dns_result(
            "sorainegate.info", "mail.sorainegate.info", ["5.10.213.85"],
            spf="v=spf1 -all", dmarc="v=DMARC1; p=reject; adkim=s; aspf=s",
        )

        result = self.analyzer.analyze_domain(dns_result, {"status": "live"}, {})

        self.assertTrue(result["is_receive_only"])
        self.assertIn("Receive-only domain on custom MX", result["risk_factors"])


class WhoisParsingTests(unittest.TestCase):
    def setUp(self):
        with patch.object(
            MXray.EmailDomainAnalyzer,
            "load_simple_domain_file",
            return_value=set(),
        ), patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
            return_value={},
        ):
            self.analyzer = MXray.EmailDomainAnalyzer(check_website=False)

    def test_verisign_indented_creation_date_parses(self):
        response = (
            "   Domain Name: TOPEXAMPLE.COM\r\n"
            "   Creation Date: 2022-08-04T18:38:15Z\r\n"
        )

        created_at = self.analyzer._parse_whois_created_at(response)

        self.assertEqual(created_at.strftime("%Y-%m-%d"), "2022-08-04")

    def test_rdap_registration_event_parses(self):
        payload = {"events": [
            {"eventAction": "last changed", "eventDate": "2026-10-16T00:00:00Z"},
            {"eventAction": "registration", "eventDate": "2026-10-15T09:12:00Z"},
        ]}

        created_at = self.analyzer._parse_rdap_created_at(payload)

        self.assertEqual(created_at.strftime("%Y-%m-%d"), "2026-10-15")


if __name__ == "__main__":
    unittest.main()
