import csv
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import MXray


def _make_analyzer(**kwargs):
    with patch.object(
        MXray.EmailDomainAnalyzer,
        "load_simple_domain_file",
        return_value=set(),
    ), patch.object(
        MXray.EmailDomainAnalyzer,
        "load_history_index",
        return_value={},
    ):
        return MXray.EmailDomainAnalyzer(**kwargs)


class LRUCacheTests(unittest.TestCase):
    def test_lru_eviction_and_missing_sentinel(self):
        cache = MXray.LRUCache(capacity=2)
        cache.set("a", 1)
        cache.set("b", None)

        # Accessing "a" refreshes it so "b" is evicted next
        self.assertEqual(cache.get("a"), 1)
        self.assertIsNone(cache.get("b", MXray._CACHE_MISSING))
        self.assertIs(cache.get("missing", MXray._CACHE_MISSING), MXray._CACHE_MISSING)

        # Touch "a" again, insert "c" -> "b" is evicted
        self.assertEqual(cache.get("a"), 1)
        cache.set("c", 3)
        self.assertIs(cache.get("b", MXray._CACHE_MISSING), MXray._CACHE_MISSING)
        self.assertEqual(cache.get("a"), 1)
        self.assertEqual(cache.get("c"), 3)


class DnsAndMxTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.analyzer = _make_analyzer(check_website=False)

    async def test_check_txt_caches_negative_results_and_handles_non_utf8(self):
        dns_cache = MXray.LRUCache(100)
        resolve_mock = AsyncMock(
            side_effect=[
                # First domain: no SPF record
                [SimpleNamespace(strings=[b"google-site-verification=abc"])],
                # Second domain: binary garbage TXT followed by uppercase SPF
                [
                    SimpleNamespace(strings=[b"\xff\xfe\xfd"]),
                    SimpleNamespace(strings=[b"V=SPF1 include:_spf.example.com -all"]),
                ],
            ]
        )

        with patch.object(MXray, "DNS_CACHE", dns_cache), patch.object(
            self.analyzer, "_resolve_with_retry", resolve_mock
        ):
            first = await self.analyzer.check_txt("nospf.example", "spf")
            second = await self.analyzer.check_txt("nospf.example", "spf")
            spf_after_binary = await self.analyzer.check_txt("mixed.example", "spf")

        self.assertIsNone(first)
        self.assertIsNone(second)
        # Negative result must have been served from cache (only 2 total DNS calls)
        self.assertEqual(resolve_mock.await_count, 2)
        self.assertEqual(self.analyzer.cache_hits, 1)
        self.assertEqual(spf_after_binary, "V=SPF1 include:_spf.example.com -all")

    async def test_check_mx_preserves_preference_order(self):
        dns_cache = MXray.LRUCache(100)
        mx_answers = [
            SimpleNamespace(preference=50, exchange="backup-a.example.com."),
            SimpleNamespace(preference=10, exchange="primary-z.example.com."),
            SimpleNamespace(preference=20, exchange="secondary.example.com."),
        ]
        with patch.object(MXray, "DNS_CACHE", dns_cache), patch.object(
            self.analyzer, "_resolve_with_retry", AsyncMock(return_value=mx_answers)
        ):
            records = await self.analyzer.check_mx("example.com")

        self.assertEqual(
            records,
            ["primary-z.example.com", "secondary.example.com", "backup-a.example.com"],
        )

    def test_label_boundary_matching_prevents_false_positives_and_matches_bare_hosts(self):
        # False positives that substring matching used to trigger
        self.assertFalse(self.analyzer.is_trap_mx(["mail.smith-email.net"]))
        self.assertFalse(self.analyzer.is_trap_mx(["webmail.ori.net"]))
        self.assertFalse(self.analyzer.is_trap_mx(["not-honeypot.21.ik2.com"]))
        self.assertFalse(self.analyzer.is_disposable_mx(["mx.grr.land"]))
        self.assertEqual(
            self.analyzer.is_parked_infrastructure(["mx.abodis.com"], []),
            (False, ""),
        )

        localhosting = self.analyzer.analyze_mx_infrastructure(["mail.localhosting.com"])
        self.assertEqual(localhosting["mx_category"], "Custom")
        spoofed_google = self.analyzer.analyze_mx_infrastructure(["aspmx.google.com.evil.com"])
        self.assertEqual(spoofed_google["mx_category"], "Custom")

        # Amazon SES inbound MX hosts now match
        ses = self.analyzer.analyze_mx_infrastructure(["inbound-smtp.us-east-1.amazonaws.com"])
        self.assertEqual(ses["mx_provider"], "Amazon SES")
        self.assertEqual(ses["mx_category"], "Transactional")

        # Bare MX hosts now match leading-dot rules in mx_rules.json
        for bare_host, expected_cat in [
            ("inbound-mx.net", "Trap Network"),
            ("spamcop.net", "Trap Network"),
            ("recoverhost.com", "Trap Network"),
            ("moakt.com", "Disposable"),
            ("discard.email", "Disposable"),
            ("burnserver.com", "Disposable"),
        ]:
            with self.subTest(bare_host=bare_host):
                intel = self.analyzer.analyze_mx_infrastructure([bare_host])
                self.assertEqual(intel["mx_category"], expected_cat)

    def test_multi_mx_prefers_highest_risk_rule_over_benign_first_mx(self):
        intel = self.analyzer.analyze_mx_infrastructure(
            ["mx1.ik2.com", "honeypot.21.ik2.com"]
        )
        self.assertEqual(intel["mx_provider"], "MXGuarddog Honeypot")
        self.assertEqual(intel["mx_category"], "Trap Network")
        self.assertEqual(intel["mx_rule_weight"], 50)

    def test_analyze_domain_honors_rules_categories_and_localhost_mx(self):
        for mx_host, expected_status, flag_key in [
            ("mx.discard.email", "Disposable", "is_disposable_mx"),
            ("mx.burnserver.com", "Disposable", "is_disposable_mx"),
            ("erinn.biz", "Trap", "is_trap_mx"),
            ("localhost", "Invalid", None),
        ]:
            with self.subTest(mx_host=mx_host):
                intel = self.analyzer.analyze_mx_infrastructure([mx_host])
                dns_res = {
                    "domain": "sample.example",
                    "mx_records": [mx_host],
                    "mx_ips": [],
                    "ns_records": [],
                    "spf_record": None,
                    "dmarc_record": None,
                    "has_mx": True,
                    "has_a": True,
                    "has_spf": False,
                    "has_dmarc": False,
                    **intel,
                }
                res = self.analyzer.analyze_domain(dns_res, {"status": "live"}, {})
                self.assertEqual(res["status"], expected_status)
                if flag_key:
                    self.assertTrue(res[flag_key])


class OverridesAndScoringTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = _make_analyzer(check_website=False)

    def test_canonical_consumer_domains_are_protected_from_suppressions(self):
        with patch.object(
            MXray.EmailDomainAnalyzer, "load_history_index", return_value={}
        ):
            real_analyzer = MXray.EmailDomainAnalyzer(check_website=False)

        for consumer in ("yahoo.ca", "hotmail.com.au", "live.de", "outlook.es"):
            with self.subTest(consumer=consumer):
                result = {"domain": consumer}
                real_analyzer.apply_domain_overrides(result)
                self.assertEqual(result["override_status"], "")

    def test_override_reason_distinguishes_known_bad_and_suppression_files(self):
        self.analyzer.known_bad_only_domains = {"confirmed-trap.example"}
        self.analyzer.suppression_domains = {"bulk-suppressed.example"}
        self.analyzer.known_bad_domains = (
            self.analyzer.known_bad_only_domains | self.analyzer.suppression_domains
        )

        r1 = {"domain": "confirmed-trap.example"}
        r2 = {"domain": "bulk-suppressed.example"}
        self.analyzer.apply_domain_overrides(r1)
        self.analyzer.apply_domain_overrides(r2)
        self.assertEqual(r1["override_reason"], "Matched domain_known_bad.csv")
        self.assertEqual(r2["override_reason"], "Matched domain_suppressions.csv")

    def test_skipped_whois_and_skipped_website_do_not_add_false_penalties(self):
        result = {
            "domain": "custombiz.example",
            "status": "Valid",
            "has_mx": True,
            "has_a": True,
            "has_spf": True,
            "has_dmarc": True,
            "mx_category": "Custom",
            "mx_provider": "Custom",
            "mx_family": "custombiz.example",
            "mx_risk_tier": "contextual",
            "mx_signal_flags": "",
            "mx_rule_weight": 5,
            "website_status": "skipped",
            "catch_all_status": "skipped",
            "is_trap_mx": False,
            "is_disposable_mx": False,
            "possible_typo_of": "",
            "domain_age": "Unknown",
            "domain_age_days": "",
            "whois_status": "skipped",
        }
        _, _, factors = self.analyzer.score_domain_risk(result)
        self.assertNotIn("Domain age unavailable", factors)
        self.assertNotIn("Custom MX with weak or missing web presence", factors)

    def test_no_mx_domains_never_form_synthetic_risky_clusters(self):
        domain_results = {}
        for i in range(10):
            domain_results[f"dead{i}.example"] = {
                "domain": f"dead{i}.example",
                "status": "Invalid",
                "mx_category": "No MX",
                "mx_provider": "No MX",
                "mx_family": "",
                "mx_risk_tier": "none",
                "mx_signal_flags": "",
                "mx_rule_weight": 0,
                "has_mx": False,
                "has_a": False,
                "has_spf": False,
                "has_dmarc": False,
                "website_status": "dead",
                "catch_all_status": "skipped",
                "whois_status": "skipped",
                "domain_age": "Unknown",
            }
        for i in range(45):
            domain_results[f"good{i}.example"] = {
                "domain": f"good{i}.example",
                "status": "Valid",
                "mx_category": "Mailbox Provider",
                "mx_provider": "Google",
                "mx_family": "google.com",
                "mx_risk_tier": "low",
                "mx_signal_flags": "major-provider",
                "mx_rule_weight": 0,
                "has_mx": True,
                "has_a": True,
                "has_spf": True,
                "has_dmarc": True,
                "website_status": "live",
                "catch_all_status": "skipped",
                "whois_status": "skipped",
                "domain_age": "Unknown",
            }

        summary = self.analyzer.finalize_domain_results(domain_results)
        self.assertEqual(summary["cohort_risky_cluster_ratio"], 0.0)
        self.assertFalse(summary["cohort_risky_cluster_anomaly"])
        self.assertEqual(domain_results["dead0.example"]["cluster_family"], "")
        self.assertEqual(domain_results["dead0.example"]["cluster_size"], 0)
        self.assertEqual(domain_results["good0.example"]["risk_score"], 0)

    def test_known_bad_overrides_are_reflected_in_cluster_ratios(self):
        self.analyzer.known_bad_only_domains = {"a.example", "b.example", "c.example"}
        self.analyzer.known_bad_domains = set(self.analyzer.known_bad_only_domains)

        domain_results = {}
        for dom in ("a.example", "b.example", "c.example", "d.example"):
            domain_results[dom] = {
                "domain": dom,
                "status": "Valid",
                "mx_category": "Custom",
                "mx_provider": "Custom",
                "mx_family": "sharedhost.example",
                "mx_risk_tier": "contextual",
                "mx_signal_flags": "",
                "mx_rule_weight": 5,
                "has_mx": True,
                "has_a": True,
                "has_spf": True,
                "has_dmarc": True,
                "website_status": "live",
                "catch_all_status": "skipped",
                "whois_status": "skipped",
                "domain_age": "Unknown",
            }

        self.analyzer.finalize_domain_results(domain_results)
        self.assertEqual(domain_results["d.example"]["cluster_size"], 4)
        self.assertEqual(domain_results["d.example"]["cluster_risky_domains"], 3)
        self.assertEqual(domain_results["d.example"]["cluster_risky_ratio"], 0.75)
        self.assertEqual(domain_results["d.example"]["cluster_flag"], "risky-cluster")


class WhoisSmtpWebsiteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.analyzer = _make_analyzer(check_website=True, enable_whois=True, enable_catch_all=True)

    def test_whois_date_parsing_and_utc_age(self):
        self.assertEqual(
            self.analyzer._parse_whois_created_at("Creation Date: 2022-08-04 18:38:15 UTC").strftime("%Y-%m-%d"),
            "2022-08-04",
        )
        self.assertEqual(
            self.analyzer._parse_whois_created_at("Creation Date: 2022-08-04T18:38:15Z (UTC)").strftime("%Y-%m-%d"),
            "2022-08-04",
        )
        # Aware non-UTC timestamp 10 days ago must yield exactly 10 days in UTC
        ten_days_ago_utc = datetime.now(timezone.utc) - timedelta(days=10, hours=1)
        offset_tz = timezone(timedelta(hours=9))
        res = self.analyzer._domain_age_result(ten_days_ago_utc.astimezone(offset_tz), "test")
        self.assertEqual(res["domain_age_days"], 10)

    async def test_whois_caches_tld_server_and_uses_verisign_domain_prefix(self):
        whois_cache = MXray.LRUCache(100)
        queries = []

        async def fake_whois_query(server, query):
            queries.append((server, query))
            if server == "whois.iana.org":
                return "refer:        whois.verisign-grs.com\n"
            return "   Creation Date: 2020-01-01T00:00:00Z\n"

        with patch.object(MXray, "WHOIS_CACHE", whois_cache), patch.object(
            self.analyzer, "_whois_query", side_effect=fake_whois_query
        ):
            r1 = await self.analyzer.check_whois("alpha.com")
            r2 = await self.analyzer.check_whois("beta.com")

        self.assertEqual(r1["whois_status"], "ok")
        self.assertEqual(r2["whois_status"], "ok")
        # IANA queried only ONCE for .com, and Verisign queried with "domain <name>"
        self.assertEqual(
            queries,
            [
                ("whois.iana.org", "com"),
                ("whois.verisign-grs.com", "domain alpha.com"),
                ("whois.verisign-grs.com", "domain beta.com"),
            ],
        )

    async def test_probe_catch_all_keeps_550_if_quit_disconnects(self):
        class FakeWriter:
            def write(self, data):
                pass

            async def drain(self):
                pass

            def close(self):
                pass

            async def wait_closed(self):
                pass

        responses = iter([
            (220, "220 mx.example ESMTP"),
            (250, "250 hello"),
            (250, "250 ok"),
            (550, "550 5.1.1 User unknown"),
        ])

        async def fake_send(writer, reader, command):
            if command == "QUIT":
                raise ConnectionResetError("peer closed after 550")
            return next(responses)

        with patch("asyncio.open_connection", AsyncMock(return_value=(object(), FakeWriter()))), patch.object(
            self.analyzer, "_smtp_read_response", AsyncMock(side_effect=lambda r: next(responses))
        ), patch.object(
            self.analyzer, "_smtp_send_command", side_effect=fake_send
        ):
            res = await self.analyzer.probe_catch_all("example.com", ["mx.example.com"])

        self.assertEqual(res["status"], "rejects_random")

    async def test_check_website_falls_back_to_https_on_http_error(self):
        web_cache = MXray.LRUCache(100)
        called_urls = []

        async def fake_fetch(url):
            called_urls.append(url)
            if url.startswith("http://"):
                raise OSError("port 80 refused")
            return {"status": "live", "details": "HTTP 200", "redirect_url": ""}

        with patch.object(MXray, "WEBSITE_CACHE", web_cache), patch.object(
            self.analyzer, "_fetch_website_url", side_effect=fake_fetch
        ):
            res = await self.analyzer.check_website("httpsonly.example")

        self.assertEqual(res["status"], "live")
        self.assertEqual(called_urls, ["http://httpsonly.example", "https://httpsonly.example"])

    def _fake_session(self, pages):
        """Session whose get() serves pages[url] -> (status, html)."""
        class FakeContent:
            def __init__(self, body):
                self.body = body

            async def iter_chunked(self, _size):
                yield self.body

        class FakeResp:
            def __init__(self, url, status, body):
                self.url, self.status, self.history = url, status, []
                self.content = FakeContent(body.encode())

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        requested = []

        def get(url, allow_redirects=True):
            requested.append(url)
            status, body = pages[url]
            return FakeResp(url, status, body)

        return SimpleNamespace(get=get), requested

    async def test_js_redirect_to_parking_lander_is_parked(self):
        session, requested = self._fake_session({
            "http://parked.example": (200, '<script>window.onload=function(){window.location.href="/lander"}</script>'),
            "http://parked.example/lander": (200, '<script>window.LANDER_SYSTEM="CP";window._trfd.push({ap:"parking"})</script>'),
        })
        self.analyzer.session = session
        res = await self.analyzer._fetch_website_url("http://parked.example")
        self.assertEqual(res["status"], "parked")
        self.assertEqual(res["redirect_url"], "http://parked.example/lander")
        self.assertEqual(requested, ["http://parked.example", "http://parked.example/lander"])

    async def test_js_redirect_to_live_page_stays_live(self):
        session, _ = self._fake_session({
            "http://shop.example": (200, '<script>location.replace("/home")</script>'),
            "http://shop.example/home": (200, "<html><body>Welcome to our shop</body></html>"),
        })
        self.analyzer.session = session
        res = await self.analyzer._fetch_website_url("http://shop.example")
        self.assertEqual(res["status"], "live")
        self.assertEqual(res["redirect_url"], "")

    async def test_js_redirect_to_other_host_is_not_followed(self):
        session, requested = self._fake_session({
            "http://hop.example": (200, '<script>window.location="https://elsewhere.example/lander"</script>'),
        })
        self.analyzer.session = session
        res = await self.analyzer._fetch_website_url("http://hop.example")
        self.assertEqual(res["status"], "live")
        self.assertEqual(requested, ["http://hop.example"])

    def test_renewyourname_ns_is_parking_infrastructure(self):
        parked, reason = self.analyzer.is_parked_infrastructure([], ["ns1.renewyourname.net"])
        self.assertTrue(parked)
        self.assertIn("renewyourname.net", reason)

    def test_root_for_website_check_matches_bare_and_subdomains(self):
        self.assertEqual(self.analyzer.root_for_website_check("gmail.com"), "google.com")
        self.assertEqual(self.analyzer.root_for_website_check("mail.gmail.com"), "google.com")
        self.assertEqual(self.analyzer.root_for_website_check("sbcglobal.net"), "yahoo.com")
        self.assertEqual(self.analyzer.root_for_website_check("mail.uni.edu.au"), "uni.edu.au")


class InputParsingTypoAndHistoryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.analyzer = _make_analyzer(check_website=False)

    def test_extract_domain_validation_and_formats(self):
        self.assertEqual(self.analyzer.extract_domain("user@example.com"), "example.com")
        self.assertEqual(self.analyzer.extract_domain("Jane Doe <jane@gmail.com>"), "gmail.com")
        self.assertEqual(self.analyzer.extract_domain("example.com."), "example.com")
        self.assertEqual(self.analyzer.extract_domain("user@example.xn--p1ai"), "example.xn--p1ai")
        for bad in ("$5 @ store", "meet @ noon", "foo@bar", "user@bad domain.com", "a..b.com", "@gmail.com", ""):
            with self.subTest(bad=bad):
                self.assertIsNone(self.analyzer.extract_domain(bad))

    def test_detect_typo_domain_catches_tld_typos_deterministically(self):
        self.assertEqual(self.analyzer.detect_typo_domain("gmail.con"), (True, "gmail.com"))
        self.assertEqual(self.analyzer.detect_typo_domain("gmail.cm"), (True, "gmail.com"))
        self.assertEqual(self.analyzer.detect_typo_domain("gmail.cmo"), (True, "gmail.com"))
        self.assertEqual(self.analyzer.detect_typo_domain("outlook.con"), (True, "outlook.com"))
        self.assertEqual(self.analyzer.detect_typo_domain("yahoo.con"), (True, "yahoo.com"))
        self.assertEqual(self.analyzer.detect_typo_domain("gmail.net"), (False, ""))

    def test_engagement_parsing_handles_floats_commas_and_single_units(self):
        self.assertEqual(self.analyzer.parse_engagement_months("18 Months"), 18)
        self.assertEqual(self.analyzer.parse_engagement_months("2 Years"), 24)
        self.assertEqual(self.analyzer.parse_engagement_months("1 Year, 6 Months"), 18)

        # Float opens ("1.0") means engaged -> must NOT trigger Recycled Trap Risk
        engaged = self.analyzer.assess_email_flags(
            "person@example.com",
            ["2 Years, 0 Months", "1.0", "0"],
            ["time since last engagement", "opens", "clicks"],
            0, 1, 2,
        )
        self.assertEqual(engaged["engagement_risk"], "")

        # Case-insensitive "no engagement" with 0 opens/clicks triggers Never Engaged
        never = self.analyzer.assess_email_flags(
            "person@example.com",
            ["no engagement", "0.0", "0"],
            ["time since last engagement", "opens", "clicks"],
            0, 1, 2,
        )
        self.assertEqual(never["engagement_risk"], "Never Engaged")

    def test_detect_email_column_handles_sparse_first_row(self):
        header = ["recipient_count", "contact_address"]
        sample_rows = [
            ["", "person@gmail.com"],
            ["12", "other@yahoo.com"],
        ]
        self.assertEqual(
            self.analyzer.detect_email_column(header, sample_rows[0], sample_rows=sample_rows),
            (1, "contact_address"),
        )

    def test_derive_output_paths_preserves_parent_directory_names(self):
        path = "/tmp/email_analysis_2026/sub.csv.dir/list_analysis_20261118_abcd1234.csv"
        paths = self.analyzer._derive_output_paths(path)
        self.assertEqual(
            paths["domain"],
            "/tmp/email_analysis_2026/sub.csv.dir/list_domain_analysis_20261118_abcd1234.csv",
        )
        self.assertEqual(
            paths["cohort"],
            "/tmp/email_analysis_2026/sub.csv.dir/list_cohort_summary_20261118_abcd1234.json",
        )

    async def test_bom_csv_and_global_cache_isolation(self):
        pre_populated_cache = MXray.LRUCache(100)
        pre_populated_cache.set("stale-other-run.example", {"domain": "stale-other-run.example", "status": "Valid"})

        with tempfile.TemporaryDirectory() as tmpdir:
            input_path = os.path.join(tmpdir, "bom_input.csv")
            output_path = os.path.join(tmpdir, "bom_input_analysis_test.csv")
            # Write UTF-8 BOM CSV
            with open(input_path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerow(["email"])
                writer.writerow(["alice@fresh.example"])

            with patch.object(MXray, "DOMAIN_RESULT_CACHE", pre_populated_cache), patch.object(
                self.analyzer, "setup", new_callable=AsyncMock
            ), patch.object(
                self.analyzer, "cleanup", new_callable=AsyncMock
            ), patch.object(
                self.analyzer,
                "process_domain_pipeline",
                new_callable=AsyncMock,
                return_value={"domain": "fresh.example", "status": "Valid"},
            ), patch.object(
                self.analyzer, "write_history"
            ):
                await self.analyzer.process_entries_async(
                    input_path, "csv", 0, output_path, chunk_size=10
                )

            domain_csv = self.analyzer._derive_output_paths(output_path)["domain"]
            with open(domain_csv, newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))

        # Only the domain from THIS run appears (no leakage from stale-other-run.example)
        self.assertEqual([r["domain"] for r in rows], ["fresh.example"])

    def test_sqlite_history_migration_preload_and_upsert(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path = os.path.join(tmpdir, "mxray_history.jsonl")
            db_path = os.path.join(tmpdir, "mxray_history.sqlite")
            with open(jsonl_path, "w", encoding="utf-8") as f:
                f.write(json.dumps({"domain": "old.example", "status": "Valid", "risk_score": 10, "risk_level": "Low"}) + "\n")
                f.write(json.dumps({"domain": "old.example", "status": "Trap", "risk_score": 95, "risk_level": "Critical"}) + "\n")

            analyzer = _make_analyzer(check_website=False, enable_history=True)
            analyzer.history_path = jsonl_path
            analyzer.history_db_path = db_path
            analyzer.history_cache = analyzer.load_history_index()

            # SQLite DB was created via one-time migration; init did not load all rows into memory
            self.assertTrue(os.path.exists(db_path))
            self.assertEqual(analyzer.history_cache, {})

            # Batched preload loads only requested domains with latest JSONL state
            analyzer.preload_history_for_domains({"old.example", "unseen.example"})
            self.assertIn("old.example", analyzer.history_cache)
            self.assertEqual(analyzer.history_cache["old.example"]["risk_level"], "Critical")
            self.assertNotIn("unseen.example", analyzer.history_cache)

            # Upsert writes/updates cleanly
            analyzer.write_history({
                "new.example": {
                    "domain": "new.example",
                    "status": "Valid",
                    "risk_score": 5,
                    "risk_level": "Low",
                    "mx_family": "google.com",
                    "mx_provider": "Google",
                }
            })
            with closing(sqlite3.connect(db_path)) as conn:
                count = conn.execute("SELECT COUNT(*) FROM domain_history").fetchone()[0]
            self.assertEqual(count, 2)

    def test_main_exits_nonzero_on_error_and_forwards_no_history(self):
        with patch.object(sys, "argv", ["MXray.py", "/nonexistent/does_not_exist.csv"]), patch.object(
            MXray.logging, "error"
        ):
            with self.assertRaises(SystemExit) as ctx:
                MXray.main()
        self.assertEqual(ctx.exception.code, 1)

        with patch.object(
            sys, "argv", ["MXray.py", "input.csv", "csv", "--no-history"]
        ), patch.object(
            MXray.EmailDomainAnalyzer,
            "process_entries_async",
            new_callable=AsyncMock,
        ), patch.object(
            MXray.EmailDomainAnalyzer,
            "load_history_index",
        ) as load_history:
            MXray.main()
        load_history.assert_not_called()


if __name__ == "__main__":
    unittest.main()
