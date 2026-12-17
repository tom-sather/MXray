#!/usr/bin/env python3
import argparse
import asyncio
import csv
import json
import itertools
import sqlite3
import sys
import re
import os
import time
import logging
from contextlib import closing
from datetime import datetime, timezone
from typing import List, Dict, Optional, Set, Tuple
from collections import defaultdict, Counter, OrderedDict
from urllib.parse import urljoin, urlparse
import uuid
import warnings
import socket

import dns.asyncresolver
import dns.resolver
import aiohttp

try:
    import resource
    # Maximize the open file limit on macOS/Linux
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65536) if hard != resource.RLIM_INFINITY else 65536, hard))
except ImportError:
    pass # Windows doesn't have the resource module

# --------------------------------------------------------
# Config & Logging
# --------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[logging.StreamHandler()]
)

# Suppress harmless aiohttp warnings about illegal cookies from F5 load balancers
logging.getLogger("aiohttp.client").setLevel(logging.ERROR)

# Suppress harmless aiodns / pycares loop teardown warnings on macOS
warnings.filterwarnings("ignore", message="Exception ignored from cffi callback")


# Concurrency limits and Timeouts
QUERY_TIMEOUT = 5          # DNS lifetime per query (seconds)
DNS_CONCURRENCY = 50       # Max concurrent DNS queries (kept low: every query is a new NAT entry on the router)
DNS_QPS = 100              # Max DNS queries started per second, retries included (0 = unlimited)
HTTP_CONCURRENCY = 40      # Max concurrent HTTP/site checks
SMTP_CONCURRENCY = 20      # Max concurrent SMTP catch-all probes
WHOIS_CONCURRENCY = 20     # Max concurrent WHOIS lookups
CONN_TIMEOUT = 5           # HTTP connection & read timeout - super aggressive for speed
SMTP_TIMEOUT = 8           # SMTP connect / read timeout
WHOIS_TIMEOUT = 8          # WHOIS connect / read timeout
MAX_HTML_SIZE = 128 * 1024 # Stop reading HTML after 128KB to avoid OOM
JS_REDIRECT_STUB_MAX = 2048 # Only follow JS redirects on pages this small (redirect stubs)
MAX_WHOIS_SIZE = 128 * 1024 # Cap port-43 WHOIS responses to protect against tarpits
MAX_SMTP_LINES = 100       # Cap multi-line SMTP responses to protect against tarpits
CHECK_WEBSITE = True       # Flip to False for DNS-only runs
DISPOSAMAIL_RHS_MAX_LABEL_LENGTH = 12  # Provisional "fairly short" .com SLD cutoff
HTTP_USER_AGENT = "Mozilla/5.0 (compatible; MXray/1.0; +https://github.com/tomsather/NewMXTool)"

PROCESS_ID = str(uuid.uuid4())[:8]

# Robust Public Resolvers (Google, Cloudflare, Quad9) defaults
PUBLIC_RESOLVERS = [
    '8.8.8.8', '8.8.4.4',
    '1.1.1.1', '1.0.0.1',
    '9.9.9.9', '149.112.112.112'
]

# Sentinel distinguishing cached None values from cache misses
_CACHE_MISSING = object()

# Placeholders that are not real shared MX infrastructure and must never form clusters
NON_CLUSTER_FAMILIES = {"", "No MX", "Null MX", "Error", "Custom"}

__version__ = "0.2.2"

# Output columns. The email-level CSV and the rows returned by check() carry
# FIELDNAMES_DOMAIN followed by FIELDNAMES_EMAIL_FLAGS. Callers depend on these
# names: add new ones at the end, do not rename or remove existing ones.
FIELDNAMES_DOMAIN = [
    "domain", "has_mx", "has_a", "has_spf", "has_dmarc",
    "mx_category", "mx_provider", "mx_family", "mx_risk_tier", "mx_signal_flags",
    "website_status", "website_details", "redirect_url",
    "catch_all_status", "catch_all_details",
    "is_disposable_mx", "is_trap_mx", "possible_typo_of", "domain_age",
    "domain_created_at", "domain_age_days", "whois_status", "whois_details",
    "override_status", "override_reason",
    "cluster_family", "cluster_size", "cluster_risky_domains", "cluster_risky_ratio", "cluster_flag",
    "cohort_total_domains", "cohort_typo_ratio", "cohort_risky_cluster_ratio",
    "cohort_typo_anomaly", "cohort_risky_cluster_anomaly",
    "historical_seen_before", "historical_last_risk_level", "historical_last_risk_score", "historical_status_changed",
    "status", "reason", "risk_score", "risk_level", "risk_factors"
]

# Email-level flags (appended per-row in the email CSV only)
FIELDNAMES_EMAIL_FLAGS = [
    "is_role_account", "is_disposamail_pattern", "engagement_risk",
    "email_risk_score", "email_risk_level", "email_risk_factors",
    "is_four_word_pattern"
]

# Parsed override files, keyed by path and reused while the file is unchanged,
# so building an analyzer per check() call does not re-read them every time.
_DOMAIN_FILE_CACHE: Dict[str, tuple] = {}

# --------------------------------------------------------
# Simple in-memory LRU caches (O(1) via OrderedDict)
# --------------------------------------------------------

class LRUCache:
    def __init__(self, capacity: int = 10000):
        self.capacity = max(1, capacity)
        self.cache: OrderedDict[str, object] = OrderedDict()

    def get(self, key: str, default=None):
        if key in self.cache:
            self.cache.move_to_end(key)
            return self.cache[key]
        return default

    def set(self, key: str, value):
        if key in self.cache:
            self.cache[key] = value
            self.cache.move_to_end(key)
            return
        if len(self.cache) >= self.capacity:
            self.cache.popitem(last=False)
        self.cache[key] = value


DNS_CACHE = LRUCache(100000)
WEBSITE_CACHE = LRUCache(50000)
DOMAIN_RESULT_CACHE = LRUCache(500000)
WHOIS_CACHE = LRUCache(100000)

# --------------------------------------------------------
# Typo detection helper (Damerau-Levenshtein distance 1)
# --------------------------------------------------------

def _is_one_edit_away(a: str, b: str) -> bool:
    """True if a and b differ by exactly 1 insertion, deletion,
    substitution, or adjacent transposition."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False

    if la == lb:
        # Substitution or adjacent transposition
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True  # single substitution
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            # adjacent transposition
            return a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]
        return False

    # Insertion / deletion: longer string has exactly one extra char
    longer, shorter = (a, b) if la > lb else (b, a)
    i = j = 0
    edits = 0
    while i < len(longer) and j < len(shorter):
        if longer[i] != shorter[j]:
            edits += 1
            if edits > 1:
                return False
            i += 1  # skip the extra char in the longer string
        else:
            i += 1
            j += 1
    return True


# --------------------------------------------------------
# Rate limiting
# --------------------------------------------------------

class RateLimiter:
    """Spaces out calls so at most `rate` start per second.

    Each UDP DNS query leaves a connection-tracking entry on the home router
    for ~30s or more after it completes, so capping concurrency alone still
    lets a fast run create thousands of entries per second. This caps the
    rate itself. Single event loop only (no await between read and update).
    """

    def __init__(self, rate: float):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self._next_slot = 0.0

    async def wait(self):
        if not self.interval:
            return
        now = asyncio.get_running_loop().time()
        slot = max(now, self._next_slot)
        self._next_slot = slot + self.interval
        if slot > now:
            await asyncio.sleep(slot - now)


# --------------------------------------------------------
# Analyzer
# --------------------------------------------------------

class EmailDomainAnalyzer:
    _DOMAIN_RE = re.compile(
        r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
        r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*'
        r'\.(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$'
    )
    _ENGAGEMENT_YM_RE = re.compile(r'^(\d+)\s*years?\s*,\s*(\d+)\s*months?$', re.IGNORECASE)
    _ENGAGEMENT_Y_RE = re.compile(r'^(\d+)\s*years?$', re.IGNORECASE)
    _ENGAGEMENT_M_RE = re.compile(r'^(\d+)\s*months?$', re.IGNORECASE)
    _CCTLD_SLDS = {
        'com', 'co', 'org', 'net', 'edu', 'gov', 'ac', 'mil', 'sch', 'or',
        'sld', 'gob', 'gub', 'go', 'ne', 'pe', 'res',
    }

    def __init__(self, enable_catch_all: bool = False, check_website: bool = CHECK_WEBSITE, enable_whois: bool = False,
                 dns_concurrency: int = DNS_CONCURRENCY, dns_qps: float = DNS_QPS, enable_history: bool = True):
        self.dns_semaphore = asyncio.Semaphore(max(1, dns_concurrency))
        self.dns_rate_limiter = RateLimiter(dns_qps)
        self.http_semaphore = asyncio.Semaphore(HTTP_CONCURRENCY)
        self.smtp_semaphore = asyncio.Semaphore(SMTP_CONCURRENCY)
        self.whois_semaphore = asyncio.Semaphore(WHOIS_CONCURRENCY)

        self.session: Optional[aiohttp.ClientSession] = None
        self.resolver = None
        self.enable_catch_all = enable_catch_all
        self.check_website_enabled = check_website
        self.enable_whois = enable_whois
        self.enable_history = enable_history
        self.smtp_helo_name = socket.getfqdn() or "localhost"
        self.smtp_probe_from = "probe@example.com"

        self.logger = logging.getLogger(__name__)
        self.rules = self.load_rules()
        self._tld_whois_servers: Dict[str, str] = {}

        # Disposable / throwaway email MX patterns
        # Consolidated from spamtrap_rules.json, swissarmydomain.py v1, and manual research
        self.DISPOSABLE_MX_PATTERNS = [
            # Classic disposable providers
            "mailinator.com", "mail.mailinator.com", "mail2.mailinator.com",
            "10minutemail.com", "prd-smtp.10minutemail.com",
            "guerrillamail.com", "trashmail.com", "tempmail.com",
            "yopmail.com", "dispostable.com", "maildrop.cc",
            "getnada.com", "temp-mail.org", "emailondeck.com",
            "throwawaymail.com", "sharklasers.com", "grr.la",
            "mailcatch.com", "tempail.com", "tempm.com", "moakt.com",
            "discard.email", "burnserver.com",
            # Fake email generators
            "email-fake.com", "emailfake.com", "generator.email",
            # One-time / temp mail services
            "in.mail.tm", "mail.onetimemail.org",
            # Known trap-adjacent infrastructure
            "mail.haoo.com", "mail.wabblywabble.com", "mail.wallywatts.com",
            "hubblehost.com",
            # Syllable+digit sign-up poisoning domains (Masterworks, Oct 2026)
            "mail.topexample.com", "mail.turnproxy.com",
        ]

        # MX host IPs shared by rotating disposable domains. Matching on IP
        # catches new domains that reuse the server under a fresh mail.<domain>.
        self.DISPOSABLE_MX_IPS = {
            "157.230.65.184",  # topexample.com / turnproxy.com
        }

        # Known trap / suspicious MX infrastructure
        # These are specific MX hostnames seen on spam trap and honeypot domains
        self.TRAP_MX_PATTERNS = [
            # Erinn spam trap network (covers recv*.erinn.biz as well as bare domains)
            "erinn.biz", "erinn-email.org",
            "recv1.erinn.biz", "recv2.erinn.biz", "recv3.erinn.biz",
            "recv4.erinn.biz", "recv6.erinn.biz", "recv7.erinn.biz",
            "recv8.erinn.biz", "recv100.erinn.biz", "recv101.erinn.biz",
            # Other known trap infrastructure
            "h-email.net", "mx.mail-data.net",
            # NOTE: mx*-hosting.jellyfish.systems is deliberately NOT here. It is
            # Namecheap's ordinary filtering MX with real mailboxes behind it.
            "mx1.emaildbox.pro", "mx2.emaildbox.pro", "mx3.emaildbox.pro",
            "mx4.emaildbox.pro", "mx5.emaildbox.pro",
            # Catch-all trap servers
            "catchservers.net", "catchservers.com",
            "brushemail.com",
            # Confirmed by trap-network hits landing on addresses at these hosts
            # (Sept 2026 trap identification work).
            # Parking with a live MX is a trap: this host answers mail for typo domains.
            "park-mx.above.com",
            "inbound-mx.net", "inbound-mx.org",
            "hostedmxserver.com",
            "spamcop.net",
            # Only these exact hosts. The rest of junkemailfilter.com and ik2.com
            # (MXGuarddog) filter mail for real customers.
            "tarbaby.junkemailfilter.com",
            "honeypot.21.ik2.com",
            "spamtrap01.ori.net",
            # Catch-all sinks for dead / squatted typo domains
            "gate01.ori.net", "mail.ori.net",
            "recoverhost.com",
            "graymail.tnetconsulting.net",
        ]

        # Specific MX providers known for parking.
        # park-mx.above.com lives in TRAP_MX_PATTERNS instead (see above).
        self.PARKED_MX_PATTERNS = [
            "alltheemails.com",
            "sedoparking.com", "parkingcrew.net",
            "bodis.com", "fabulous.com",
        ]

        # Domain parking infrastructure usually points NS here
        self.PARKED_NS_PATTERNS = [
            "sedoparking.com", "bodis.com", "namebrightdns.com",
            "parkingcrew.net", "vparking.com", "domainparkingserver.net",
            "fabulous.com", "cashparking.com", "smartname.com",
            "domainnamesales.com", "uniregistrymarket.link",
            "parklogic.com", "dns.parkpage.foundationapi.com",
            "renewyourname.net",  # Tucows expired/aftermarket parking NS
        ]

        self.parking_regexes = [
            re.compile(r'\b' + re.escape(k) + r'\b') for k in [
                "this domain is parked", "domain for sale", "buy this domain",
                "this domain may be for sale", "parkingcrew", "afternic",
                "hugedomains", "this web page is parked", "domain is available",
                "domain names for sale", "buy domain", "sale domain", "sedo domain",
                "inquire about this domain", "this domain is registered", "lb_check"
            ]
        ]
        # Script markers left by registrar parking landers (GoDaddy CashParking
        # "/lander" pages carry no visible parking text, only these globals).
        self.parking_marker_regexes = [
            re.compile(r'\bap\s*:\s*["\']parking["\']'),
            re.compile(r'\bwindow\.lander_system\s*='),
        ]
        # Stub pages that only bounce the visitor elsewhere via JavaScript.
        self.js_redirect_regex = re.compile(
            r'(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)["\']'
            r'|location\.(?:replace|assign)\(\s*["\']([^"\']+)["\']'
        )

        self.medical_regexes = [
            re.compile(r'\b' + re.escape(k) + r'\b') for k in [
                "hospital", "healthcare", "health care", "behavioral health",
                "patient", "physician", "doctor", "clinic", "medical center",
                "psychiatric", "mental health", "pediatrics", "surgery"
            ]
        ]

        self.spam_regexes = [
            re.compile(r'\b' + re.escape(k) + r'\b') for k in [
                "betting sites", "online casino", "slot machines", "sports betting",
                "play roulette", "real money casino", "online betting", "sportsbook",
                "casino bonus"
            ]
        ]

        # ----- Role account detection -----
        self.ROLE_ACCOUNTS = {
            "info", "admin", "administrator", "postmaster", "abuse",
            "webmaster", "hostmaster", "sales", "support", "contact",
            "help", "office", "billing", "accounts", "noreply",
            "no-reply", "mailer-daemon", "marketing", "newsletter",
            "subscribe", "unsubscribe", "feedback", "media", "press",
            "security", "compliance", "legal", "hr", "jobs", "careers",
            "reception", "registrar", "root", "ftp", "www", "mail",
            "list", "listserv", "majordomo", "owner",
        }

        # ----- Candidate disposable-address shapes (per Spamhaus guidance) -----
        # The first pattern is count-based: exactly 10 ASCII alphanumeric characters,
        # with 5-7 letters and 3-5 digits in any order. The RHS checks live in
        # is_disposamail_pattern() because the domain is part of the observation.
        self.DISPOSAMAIL_LHS_REGEX = re.compile(r'^[a-z0-9]{10}$')
        # This unproven pattern is observation-only and intentionally adds no score.
        self.FOUR_WORD_LOCAL_REGEX = re.compile(r'^(?=.{7,64}$)[a-z]+(?:-[a-z]+){3}$')

        # ----- Typo detection: canonical consumer mailbox domains (MAGY 2025) -----
        # Legitimate domains that happen to be within edit distance 1 of a MAGY domain
        self.TYPO_EXEMPT_DOMAINS = {
            "mail.com", "gmx.com", "gmx.net", "gmx.de",
            "aim.com",   # 1 edit from aol.com but is a real Yahoo property
            "aon.at",    # Established A1-hosted mailbox domain, not aol.at
            "my.com",    # myMail mailbox domain, not me.com
            "uol.com.br",  # Established UOL Mail domain, not aol.com.br
        }

        # MAGY 2025 canonical consumer mailbox domains
        # Source: Al Iverson's Microsoft/Apple/Google/Yahoo reference (April 2025)
        self.CANONICAL_CONSUMER_DOMAINS = {
            # Google (2)
            "gmail.com", "googlemail.com",
            # Apple (3)
            "icloud.com", "mac.com", "me.com",
            # Microsoft (168)
            "hotmail.ac", "hotmail.as", "hotmail.at", "hotmail.ba", "hotmail.bb",
            "hotmail.be", "hotmail.bs", "hotmail.ca", "hotmail.ch", "hotmail.cl",
            "hotmail.co.at", "hotmail.co.id", "hotmail.co.il", "hotmail.co.in",
            "hotmail.co.jp", "hotmail.co.kr", "hotmail.co.nz", "hotmail.co.pn",
            "hotmail.co.th", "hotmail.co.ug", "hotmail.co.uk", "hotmail.co.ve",
            "hotmail.co.za", "hotmail.com", "hotmail.com.ar", "hotmail.com.au",
            "hotmail.com.bo", "hotmail.com.br", "hotmail.com.do", "hotmail.com.hk",
            "hotmail.com.ly", "hotmail.com.my", "hotmail.com.ph", "hotmail.com.pl",
            "hotmail.com.ru", "hotmail.com.sg", "hotmail.com.tr", "hotmail.com.tt",
            "hotmail.com.tw", "hotmail.com.uz", "hotmail.com.ve", "hotmail.com.vn",
            "hotmail.de", "hotmail.dk", "hotmail.ee", "hotmail.es", "hotmail.fi",
            "hotmail.fr", "hotmail.gr", "hotmail.hk", "hotmail.hu", "hotmail.ie",
            "hotmail.it", "hotmail.jp", "hotmail.la", "hotmail.lt", "hotmail.lu",
            "hotmail.lv", "hotmail.ly", "hotmail.mn", "hotmail.mw", "hotmail.my",
            "hotmail.net.fj", "hotmail.no", "hotmail.ph", "hotmail.pn", "hotmail.pt",
            "hotmail.rs", "hotmail.se", "hotmail.sg", "hotmail.sh", "hotmail.sk",
            "hotmail.ua", "hotmail.vu",
            "live.at", "live.be", "live.ca", "live.ch", "live.cl", "live.cn",
            "live.co.in", "live.co.kr", "live.co.uk", "live.co.za", "live.com",
            "live.com.ar", "live.com.au", "live.com.co", "live.com.mx", "live.com.my",
            "live.com.pe", "live.com.ph", "live.com.pk", "live.com.pt", "live.com.sg",
            "live.com.ve", "live.de", "live.dk", "live.fi", "live.fr", "live.hk",
            "live.ie", "live.in", "live.it", "live.jp", "live.nl", "live.no",
            "live.ph", "live.ru", "live.se",
            "msn.com", "msn.nl",
            "outlook.at", "outlook.be", "outlook.bg", "outlook.bz", "outlook.cl",
            "outlook.cm", "outlook.co", "outlook.co.cr", "outlook.co.id",
            "outlook.co.il", "outlook.co.nz", "outlook.co.th", "outlook.com",
            "outlook.com.ar", "outlook.com.au", "outlook.com.br", "outlook.com.es",
            "outlook.com.gr", "outlook.com.hr", "outlook.com.pe", "outlook.com.py",
            "outlook.com.tr", "outlook.com.ua", "outlook.com.vn", "outlook.cz",
            "outlook.de", "outlook.dk", "outlook.ec", "outlook.es", "outlook.fr",
            "outlook.hn", "outlook.ht", "outlook.hu", "outlook.ie", "outlook.in",
            "outlook.it", "outlook.jp", "outlook.kr", "outlook.la", "outlook.lv",
            "outlook.mx", "outlook.my", "outlook.pa", "outlook.ph", "outlook.pk",
            "outlook.pt", "outlook.ro", "outlook.sa", "outlook.sg", "outlook.si",
            "outlook.sk", "outlook.uy",
            "passport.com", "webtv.net", "windowslive.com", "windowslive.es",
            # Yahoo / AOL (128)
            "aim.com", "aol.at", "aol.be", "aol.ch", "aol.cl", "aol.co.nz",
            "aol.co.uk", "aol.com", "aol.com.ar", "aol.com.au", "aol.com.br",
            "aol.com.co", "aol.com.mx", "aol.com.tr", "aol.com.ve", "aol.cz",
            "aol.de", "aol.dk", "aol.es", "aol.fi", "aol.fr", "aol.hk", "aol.in",
            "aol.it", "aol.jp", "aol.kr", "aol.nl", "aol.pl", "aol.ru", "aol.se",
            "aol.tw", "aolchina.com", "aolnews.com", "aolvideo.com",
            "aprilshowersflorists.com", "asylum.com", "bellatlantic.net",
            "bloomoffaribault.com", "citlink.net", "compuserve.com", "cox.net",
            "cs.com", "csi.com", "dogsinthenews.com", "epix.net", "frontier.com",
            "frontiernet.net", "geocities.com", "goowy.com", "gte.net", "kimo.com",
            "lemondrop.com", "mcom.com", "myfrontiermail.com", "myyahoo.com",
            "netbusiness.com", "netscape.com", "netscape.net", "newnorth.net",
            "robertgillingsproductions.com", "rocketmail.com", "rogers.com",
            "safesocial.com", "simivalleyflowers.com", "sky.com", "spinner.com",
            "switched.com", "urlesque.com", "verizon.net", "vincentthepoet.com",
            "when.com", "wild4music.com", "wmconnect.com", "wow.com", "y7mail.com",
            "yahoo.at", "yahoo.be", "yahoo.bg", "yahoo.ca", "yahoo.cl",
            "yahoo.co.id", "yahoo.co.il", "yahoo.co.in", "yahoo.co.kr",
            "yahoo.co.nz", "yahoo.co.th", "yahoo.co.uk", "yahoo.co.za",
            "yahoo.com", "yahoo.com.ar", "yahoo.com.au", "yahoo.com.br",
            "yahoo.com.co", "yahoo.com.hk", "yahoo.com.hr", "yahoo.com.mx",
            "yahoo.com.my", "yahoo.com.pe", "yahoo.com.ph", "yahoo.com.sg",
            "yahoo.com.tr", "yahoo.com.tw", "yahoo.com.ua", "yahoo.com.ve",
            "yahoo.com.vn", "yahoo.cz", "yahoo.de", "yahoo.dk", "yahoo.ee",
            "yahoo.es", "yahoo.fi", "yahoo.fr", "yahoo.gr", "yahoo.hu",
            "yahoo.ie", "yahoo.in", "yahoo.it", "yahoo.lt", "yahoo.lv",
            "yahoo.nl", "yahoo.no", "yahoo.pl", "yahoo.pt", "yahoo.ro",
            "yahoo.se", "yahoo.sk", "ygm.com", "ymail.com",
        }

        # Exact-domain exclusions for the disposable-address shape. Do not exclude
        # every domain hosted by Google/Microsoft: custom domains can use their MX.
        self.DISPOSAMAIL_EXEMPT_DOMAINS = (
            self.CANONICAL_CONSUMER_DOMAINS
            | self.TYPO_EXEMPT_DOMAINS
            | {
                "126.com", "163.com", "duck.com", "fastmail.com", "fastmail.fm",
                "foxmail.com", "hey.com", "hushmail.com", "inbox.com",
                "mailfence.com", "naver.com", "pm.me", "proton.me",
                "protonmail.com", "qq.com", "rediffmail.com", "runbox.com",
                "sina.com", "sohu.com", "tuta.com", "tutanota.com", "yandex.com",
                "yandex.ru", "zoho.com", "zohomail.com",
            }
        )

        # Deterministic indexes for typo lookup: same-TLD first, then cross-TLD
        # (preferring .com over regional ccTLDs so outlook.con -> outlook.com).
        sorted_canonical = sorted(
            self.CANONICAL_CONSUMER_DOMAINS,
            key=lambda d: (0 if d.endswith(".com") else 1, d),
        )
        # Keep the two-deletion check limited to five consumer .com domains.
        self._two_missing_letters: Dict[str, str] = {}
        for brand in ("gmail", "yahoo", "outlook", "hotmail", "icloud"):
            for first, second in itertools.combinations(range(len(brand)), 2):
                shortened = brand[:first] + brand[first + 1:second] + brand[second + 1:]
                self._two_missing_letters[shortened + ".com"] = brand + ".com"

        self._canonical_by_tld: Dict[str, List[str]] = {}
        self._canonical_by_len: Dict[int, List[str]] = {}
        for d in sorted_canonical:
            tld = d.rsplit(".", 1)[-1]
            self._canonical_by_tld.setdefault(tld, []).append(d)
            self._canonical_by_len.setdefault(len(d), []).append(d)

        # Load local override files after CANONICAL_CONSUMER_DOMAINS is built.
        # Protect real MAGY consumer domains from accidental presence in bulk
        # suppression exports (domain_known_bad.csv remains explicit/curated).
        self.allowlisted_domains = self.load_simple_domain_file("domain_allowlist.csv")
        raw_suppression_domains = self.load_simple_domain_file("domain_suppressions.csv")
        self.suppression_domains = raw_suppression_domains - self.CANONICAL_CONSUMER_DOMAINS
        self.known_bad_only_domains = self.load_simple_domain_file("domain_known_bad.csv")
        self.known_bad_domains = self.suppression_domains | self.known_bad_only_domains

        self.history_path = os.path.join(os.path.dirname(__file__), "mxray_history.jsonl")
        self.history_db_path = os.path.join(os.path.dirname(__file__), "mxray_history.sqlite")
        self.history_cache = self.load_history_index() if self.enable_history else {}

        self.cache_hits = 0
        self.cache_misses = 0

    def load_rules(self) -> dict:
        rules_path = os.path.join(os.path.dirname(__file__), "mx_rules.json")
        fallback_path = os.path.join(os.path.dirname(__file__), "spamtrap_rules.json")
        for path in [rules_path, fallback_path]:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                data["_source"] = path
                return data
            except FileNotFoundError:
                continue
            except Exception as e:
                self.logger.warning(f"Failed to load rules from {path}: {e}")
        return {"mx_provider_rules": [], "risk_band_thresholds": {"high": 60, "medium": 30}, "_source": "built-in"}

    def load_simple_domain_file(self, filename: str) -> Set[str]:
        path = os.path.join(os.path.dirname(__file__), filename)
        try:
            stat = os.stat(path)
            signature = (stat.st_mtime_ns, stat.st_size)
        except OSError:
            return set()
        cached = _DOMAIN_FILE_CACHE.get(path)
        if cached and cached[0] == signature:
            return set(cached[1])
        domains: Set[str] = set()
        try:
            with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
                for raw in f:
                    line = raw.strip().lower()
                    if not line or line.startswith("#"):
                        continue
                    first = line.split(",")[0].strip()
                    domain = self.extract_domain(first) if ("@" in first or "." in first) else None
                    if domain:
                        domains.add(domain)
        except FileNotFoundError:
            return set()
        except Exception as e:
            self.logger.warning(f"Failed loading {filename}: {e}")
            return domains
        _DOMAIN_FILE_CACHE[path] = (signature, frozenset(domains))
        return domains

    def _init_history_db(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS domain_history (
                domain TEXT PRIMARY KEY,
                timestamp TEXT,
                status TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                mx_family TEXT,
                mx_provider TEXT
            )
            """
        )

    def _migrate_jsonl_to_sqlite(self) -> bool:
        """One-time migration of legacy append-only JSONL history into SQLite."""
        if not os.path.exists(self.history_path):
            return False
        latest: Dict[str, tuple] = {}
        try:
            with open(self.history_path, "r", encoding="utf-8", errors="replace") as f:
                for raw in f:
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        record = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    domain = str(record.get("domain", "")).lower()
                    if not domain:
                        continue
                    latest[domain] = (
                        domain,
                        record.get("timestamp", ""),
                        record.get("status", ""),
                        record.get("risk_score"),
                        record.get("risk_level", ""),
                        record.get("mx_family", ""),
                        record.get("mx_provider", ""),
                    )
        except Exception as e:
            self.logger.warning(f"Failed reading legacy history file for migration: {e}")
            return False

        try:
            with closing(sqlite3.connect(self.history_db_path)) as conn:
                self._init_history_db(conn)
                if latest:
                    conn.executemany(
                        """
                        INSERT OR REPLACE INTO domain_history
                        (domain, timestamp, status, risk_score, risk_level, mx_family, mx_provider)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        latest.values(),
                    )
                conn.commit()
            return True
        except Exception as e:
            self.logger.warning(f"Failed creating SQLite history DB: {e}")
            return False

    def load_history_index(self) -> Dict[str, dict]:
        # When SQLite history is available (or migrated from JSONL), avoid loading
        # hundreds of thousands of rows into memory at init; preload_history_for_domains
        # fetches only the domains in the current run.
        if os.path.exists(self.history_db_path):
            return {}
        if os.path.exists(self.history_path):
            if self._migrate_jsonl_to_sqlite():
                return {}
            # Fallback if SQLite DB could not be created (e.g. read-only directory)
            history: Dict[str, dict] = {}
            try:
                with open(self.history_path, "r", encoding="utf-8", errors="replace") as f:
                    for raw in f:
                        raw = raw.strip()
                        if not raw:
                            continue
                        try:
                            record = json.loads(raw)
                        except json.JSONDecodeError:
                            continue
                        domain = str(record.get("domain", "")).lower()
                        if domain:
                            history[domain] = record
            except Exception as e:
                self.logger.warning(f"Failed loading history index: {e}")
            return history
        return {}

    def preload_history_for_domains(self, domains: Set[str]) -> None:
        if not self.enable_history or not domains:
            return
        missing = sorted({d.lower() for d in domains if d and d.lower() not in self.history_cache})
        if not missing or not os.path.exists(self.history_db_path):
            return
        try:
            with closing(sqlite3.connect(self.history_db_path)) as conn:
                self._init_history_db(conn)
                batch_size = 500
                for start in range(0, len(missing), batch_size):
                    batch = missing[start:start + batch_size]
                    placeholders = ",".join("?" for _ in batch)
                    cursor = conn.execute(
                        f"SELECT domain, timestamp, status, risk_score, risk_level, mx_family, mx_provider "
                        f"FROM domain_history WHERE domain IN ({placeholders})",
                        batch,
                    )
                    for row in cursor:
                        self.history_cache[row[0]] = {
                            "domain": row[0],
                            "timestamp": row[1],
                            "status": row[2],
                            "risk_score": row[3],
                            "risk_level": row[4],
                            "mx_family": row[5],
                            "mx_provider": row[6],
                        }
        except Exception as e:
            self.logger.warning(f"Failed querying SQLite history DB: {e}")

    def _create_resolver(self):
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = PUBLIC_RESOLVERS
        resolver.timeout = QUERY_TIMEOUT
        resolver.lifetime = QUERY_TIMEOUT
        return resolver

    async def setup(self, self_test: bool = True, quiet: bool = False):
        if self.session is None:
            # Connection pooling for high concurrency
            connector = aiohttp.TCPConnector(limit=HTTP_CONCURRENCY, ttl_dns_cache=300, ssl=False)
            timeout = aiohttp.ClientTimeout(total=CONN_TIMEOUT, connect=CONN_TIMEOUT)
            self.session = aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers={"User-Agent": HTTP_USER_AGENT},
            )

        if self.resolver is None:
            self.resolver = self._create_resolver()

        if not self_test:
            return

        # DNS self-test
        mx = await self.check_mx("gmail.com")
        a = await self.check_a("gmail.com")
        if not mx and not a:
            raise RuntimeError(
                "DNS self-test failed: gmail.com has no MX or A via asyncresolver "
                "(resolver / network problem)"
            )
        if not quiet:
            print(f"\n✅ DNS self-test OK: gmail.com MX={bool(mx)} A={bool(a)}\n")

    async def cleanup(self):
        if self.session:
            await self.session.close()
            self.session = None

    # ----------------- I/O helpers -----------------

    def extract_domain(self, entry: str) -> Optional[str]:
        if not isinstance(entry, str):
            return None
        entry = entry.strip()
        if not entry:
            return None

        # Handle "Display Name <user@domain.com>" style entries
        if "<" in entry and ">" in entry:
            m = re.search(r"<([^<>]+)>", entry)
            if m:
                entry = m.group(1).strip()

        if "@" in entry:
            if entry.count("@") != 1:
                return None
            local, domain = entry.split("@", 1)
            if not local or any(ch.isspace() for ch in local):
                return None
        else:
            domain = entry

        domain = domain.strip().rstrip(".").lower()
        if not domain or len(domain) > 253:
            return None
        if self._DOMAIN_RE.fullmatch(domain):
            return domain
        return None

    def generate_output_filename(self, input_file: str) -> str:
        base, _ = os.path.splitext(input_file)
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        return f"{base}_analysis_{ts}_{PROCESS_ID}.csv"

    def detect_email_column(
        self,
        header: List[str],
        peek_row: Optional[list],
        sample_rows: Optional[List[list]] = None,
    ) -> Tuple[int, str]:
        if not header:
            return 0, ""

        rows: List[list] = []
        if sample_rows:
            rows = [r for r in sample_rows if r]
        elif peek_row is not None:
            rows = [peek_row]

        normalized = [str(col).lower().strip() for col in header]

        exact_candidates = [
            "email", "e-mail", "email_address", "email address",
            "recipient_email", "recipient email",
            "envelope.targets", "envelope.target",
            "mailingList.address".lower()
        ]
        for candidate in exact_candidates:
            if candidate in normalized:
                idx = normalized.index(candidate)
                return idx, header[idx]

        def sample_matches(index: int, require_nonempty: bool = False) -> bool:
            if not rows:
                return True
            saw_nonempty = False
            for r in rows:
                if index >= len(r):
                    continue
                value = str(r[index]).strip()
                if not value:
                    continue
                saw_nonempty = True
                if self.extract_domain(value) is not None:
                    return True
                # First populated value in this column isn't a valid email/domain
                return False
            return not require_nonempty

        # "recipient" is sometimes a display name or internal identifier, so
        # only trust it when the first populated value looks usable.
        if "recipient" in normalized:
            index = normalized.index("recipient")
            if sample_matches(index):
                return index, header[index]

        domain_candidates = [
            "recipientdomain", "recipient_domain", "recipient domain",
            "domain", "domain.name"
        ]
        for candidate in domain_candidates:
            if candidate in normalized:
                index = normalized.index(candidate)
                if sample_matches(index):
                    return index, header[index]

        weighted_contains = [
            ("recipient", 100),
            ("target", 90),
            ("email", 80),
            ("domain", 40),
        ]
        excluded_contains = ("sender", "from", "envelope.sender")
        best_index = -1
        best_score = -10**9
        for i, col in enumerate(normalized):
            if any(token in col for token in excluded_contains):
                continue

            score = 0
            for token, weight in weighted_contains:
                if token in col:
                    score += weight

            # A fuzzy header match is only useful when a populated sampled value
            # is actually an email address or domain. This prevents metadata such
            # as recipient_count or recipient_status from winning by name alone.
            if not sample_matches(i, require_nonempty=bool(rows)):
                continue

            if score > best_score:
                best_score = score
                best_index = i
        if best_index >= 0 and best_score > 0:
            return best_index, header[best_index]

        if rows:
            # Prefer address-like values whose headers do not identify them as
            # sender metadata, even when those columns appear later in the row.
            max_cols = max(len(header), *(len(r) for r in rows))
            for allow_excluded in (False, True):
                for i in range(max_cols):
                    col = normalized[i] if i < len(normalized) else ""
                    if not allow_excluded and any(token in col for token in excluded_contains):
                        continue
                    for r in rows:
                        if i < len(r) and self.extract_domain(str(r[i])):
                            return i, header[i] if i < len(header) else ""

        return 0, header[0]

    # ----------------- DNS: MX / A / TXT (SPF/DMARC) / NS -----------------

    async def _resolve_with_retry(self, domain: str, qtype: str, max_retries: int = 2):
        for attempt in range(max_retries + 1):
            try:
                if attempt > 0:
                    await asyncio.sleep(0.5 * attempt)
                await self.dns_rate_limiter.wait()
                return await self.resolver.resolve(domain, qtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                raise
            except Exception:
                if attempt == max_retries:
                    raise

    async def check_mx(self, domain: str) -> List[str]:
        key = f"mx:{domain}"
        cached = DNS_CACHE.get(key, _CACHE_MISSING)
        if cached is not _CACHE_MISSING:
            self.cache_hits += 1
            return cached

        self.cache_misses += 1
        async with self.dns_semaphore:
            try:
                ans = await self._resolve_with_retry(domain, 'MX')
                # Preserve RFC 5321 MX preference order (lowest preference first),
                # breaking ties deterministically by hostname.
                ordered = sorted(
                    ((int(getattr(r, "preference", 0)), str(r.exchange).rstrip('.')) for r in ans),
                    key=lambda item: (item[0], item[1].lower()),
                )
                raw = [host for _, host in ordered]
                # Filter out null MX records (RFC 7505): "MX 0 ." means
                # "this domain does not accept mail". dnspython returns
                # the exchange as "" or "." after stripping.
                seen_hosts: Set[str] = set()
                records: List[str] = []
                for host in raw:
                    if not host or host == '.':
                        continue
                    host_lower = host.lower()
                    if host_lower not in seen_hosts:
                        seen_hosts.add(host_lower)
                        records.append(host)
                # If the ONLY record was a null MX, flag it explicitly
                if not records and raw:
                    records = ["NULL-MX"]
            except Exception as e:
                # Log actual DNS failures unless they are simple NXDOMAIN
                if "NXDOMAIN" not in str(e) and "NoAnswer" not in str(e):
                    self.logger.debug(f"MX lookup failed for {domain}: {type(e).__name__} {e}")
                records = []

        DNS_CACHE.set(key, records)
        return records

    async def check_a(self, domain: str) -> List[str]:
        key = f"a:{domain}"
        cached = DNS_CACHE.get(key, _CACHE_MISSING)
        if cached is not _CACHE_MISSING:
            self.cache_hits += 1
            return cached

        self.cache_misses += 1
        async with self.dns_semaphore:
            try:
                ans = await self._resolve_with_retry(domain, 'A')
                records = sorted(str(r.address) for r in ans)
            except Exception as e:
                if "NXDOMAIN" not in str(e) and "NoAnswer" not in str(e):
                    self.logger.debug(f"A lookup failed for {domain}: {type(e).__name__} {e}")
                records = []

        DNS_CACHE.set(key, records)
        return records

    async def check_ns(self, domain: str) -> List[str]:
        key = f"ns:{domain}"
        cached = DNS_CACHE.get(key, _CACHE_MISSING)
        if cached is not _CACHE_MISSING:
            self.cache_hits += 1
            return cached

        self.cache_misses += 1
        async with self.dns_semaphore:
            try:
                ans = await self._resolve_with_retry(domain, 'NS')
                records = sorted(str(r.target).rstrip('.') for r in ans)
            except Exception as e:
                if "NXDOMAIN" not in str(e) and "NoAnswer" not in str(e):
                    self.logger.debug(f"NS lookup failed for {domain}: {type(e).__name__} {e}")
                records = []

        DNS_CACHE.set(key, records)
        return records

    async def check_txt(self, domain: str, record_type: str) -> Optional[str]:
        key = f"txt:{record_type}:{domain}"
        cached = DNS_CACHE.get(key, _CACHE_MISSING)
        if cached is not _CACHE_MISSING:
            self.cache_hits += 1
            return cached

        self.cache_misses += 1
        async with self.dns_semaphore:
            try:
                ans = await self._resolve_with_retry(domain, 'TXT')
                for r in ans:
                    txt = ''.join(
                        s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                        for s in r.strings
                    )
                    txt_lower = txt.strip().lower()
                    if record_type == "spf" and (txt_lower == "v=spf1" or txt_lower.startswith("v=spf1 ")):
                        DNS_CACHE.set(key, txt)
                        return txt
                    if record_type == "dmarc" and txt_lower.startswith("v=dmarc1"):
                        DNS_CACHE.set(key, txt)
                        return txt
            except Exception as e:
                if "NXDOMAIN" not in str(e) and "NoAnswer" not in str(e):
                    self.logger.debug(f"TXT {record_type} lookup failed for {domain}: {type(e).__name__} {e}")

        DNS_CACHE.set(key, None)
        return None

    def get_organizational_domain(self, domain: str) -> str:
        cleaned = domain.lower().strip(".")
        parts = cleaned.split(".")
        if len(parts) <= 2:
            return cleaned
        if len(parts) >= 3 and parts[-2] in self._CCTLD_SLDS and len(parts[-1]) == 2:
            return f"{parts[-3]}.{parts[-2]}.{parts[-1]}"
        return f"{parts[-2]}.{parts[-1]}"

    async def get_dmarc(self, domain: str) -> Optional[str]:
        # Implementation of cascading DMARC
        dmarc_record = await self.check_txt(f"_dmarc.{domain}", 'dmarc')
        if dmarc_record:
            return dmarc_record

        org_domain = self.get_organizational_domain(domain)
        if org_domain and org_domain != domain:
            return await self.check_txt(f"_dmarc.{org_domain}", 'dmarc')
        return None

    def _registered_domainish(self, hostname: str) -> str:
        return self.get_organizational_domain(hostname)

    @staticmethod
    def _host_matches_pattern(host: str, pattern: str) -> bool:
        """Match a DNS hostname against a domain/host pattern on label boundaries.

        Supports leading-dot or bare patterns (matching the host itself or any
        subdomain) and single-label '*' wildcards (e.g. inbound-smtp.*.amazonaws.com).
        """
        host_clean = str(host).lower().strip().rstrip(".")
        pat_clean = str(pattern).lower().strip()
        if not host_clean or not pat_clean:
            return False
        if "*" in pat_clean:
            pat_regex = "^" + re.escape(pat_clean.lstrip(".")).replace(r"\*", "[^.]+") + "$"
            return bool(re.match(pat_regex, host_clean))
        bare = pat_clean.lstrip(".")
        if not bare:
            return False
        return host_clean == bare or host_clean.endswith("." + bare)

    def analyze_mx_infrastructure(self, mx_records: List[str]) -> dict:
        if not mx_records:
            return {
                "mx_category": "No MX",
                "mx_provider": "No MX",
                "mx_family": "",
                "mx_risk_tier": "none",
                "mx_signal_flags": "",
                "mx_rule_weight": 0
            }

        category_priority = {
            "Trap Network": 4,
            "Disposable": 3,
            "Parking": 2,
            "Misconfigured MX": 1,
        }
        rules = self.rules.get("mx_provider_rules", [])
        best_match = None  # (priority_tuple, rule, host)

        for mx_idx, mx in enumerate(mx_records):
            if not mx or mx == "NULL-MX":
                continue
            for rule in rules:
                patterns = rule.get("patterns", [])
                if any(self._host_matches_pattern(mx, pat) for pat in patterns):
                    cat = rule.get("category", rule.get("name", "Custom"))
                    weight = int(rule.get("risk_weight", 0))
                    # Highest risk category/weight wins across multi-MX domains;
                    # earlier MX preference breaks ties.
                    rank = (category_priority.get(cat, 0), weight, -mx_idx)
                    if best_match is None or rank > best_match[0]:
                        best_match = (rank, rule, mx)
                    break  # First matching rule per MX preserves rule-order specificity

        if best_match is not None:
            _, matched_rule, matched_host = best_match
            flags = list(matched_rule.get("flags", []))
            if matched_host:
                flags.append(f"matched:{matched_host.lower()}")
            return {
                "mx_category": matched_rule.get("category", matched_rule.get("name", "Custom")),
                "mx_provider": matched_rule.get("name", "Custom"),
                "mx_family": matched_rule.get("family", self._registered_domainish(matched_host)),
                "mx_risk_tier": matched_rule.get("risk_tier", "contextual"),
                "mx_signal_flags": " | ".join(flags),
                "mx_rule_weight": int(matched_rule.get("risk_weight", 0))
            }

        families = sorted({self._registered_domainish(mx) for mx in mx_records if mx and mx != "NULL-MX"})
        primary_family = families[0] if families else ""
        inferred_flags: List[str] = []
        tier = "contextual"
        category = "Custom"
        provider = "Custom"
        weight = 5

        if any("forward" in mx.lower() or "route" in mx.lower() or "alias" in mx.lower() for mx in mx_records):
            inferred_flags.append("forwarding-like")
            tier = "elevated"
            weight = 20
        if len(families) > 1:
            inferred_flags.append("multi-family-mx")
            tier = "elevated"
            weight = max(weight, 12)
        if primary_family:
            inferred_flags.append(f"family:{primary_family}")

        return {
            "mx_category": category,
            "mx_provider": provider,
            "mx_family": primary_family,
            "mx_risk_tier": tier,
            "mx_signal_flags": " | ".join(inferred_flags),
            "mx_rule_weight": weight
        }

    async def get_domain_dns(self, domain: str) -> dict:
        mx_records, a_records, ns_records, spf_record, dmarc_record = await asyncio.gather(
            self.check_mx(domain),
            self.check_a(domain),
            self.check_ns(domain),
            self.check_txt(domain, 'spf'),
            self.get_dmarc(domain)
        )

        mx_intel = self.analyze_mx_infrastructure(mx_records)
        # Only resolve unclassified MX hosts; known providers never need it.
        mx_ips: List[str] = []
        if mx_intel["mx_category"] == "Custom":
            hosts = [mx for mx in mx_records if mx != "NULL-MX"]
            resolved = await asyncio.gather(*(self.check_a(mx) for mx in hosts))
            mx_ips = sorted({ip for ips in resolved for ip in ips})
        return {
            "domain": domain,
            "mx_records": mx_records,
            "mx_ips": mx_ips,
            "mx_category": mx_intel["mx_category"],
            "mx_provider": mx_intel["mx_provider"],
            "mx_family": mx_intel["mx_family"],
            "mx_risk_tier": mx_intel["mx_risk_tier"],
            "mx_signal_flags": mx_intel["mx_signal_flags"],
            "mx_rule_weight": mx_intel["mx_rule_weight"],
            "a_records": a_records,
            "ns_records": ns_records,
            "spf_record": spf_record,
            "dmarc_record": dmarc_record,
            "has_mx": bool(mx_records),
            "has_a": bool(a_records),
            "has_ns": bool(ns_records),
            "has_spf": spf_record is not None,
            "has_dmarc": dmarc_record is not None
        }

    # ----------------- Website checking (Async String Search) -----------------

    def _js_redirect_target(self, page_url: str, text: str) -> str:
        """Return a same-site URL that a stub page redirects to via JavaScript, or ""."""
        if len(text) > JS_REDIRECT_STUB_MAX:
            return ""  # Real pages are bigger; only follow tiny redirect stubs
        match = self.js_redirect_regex.search(text)
        if not match:
            return ""
        target = urljoin(page_url, match.group(1) or match.group(2))
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https"):
            return ""

        def bare(host: str) -> str:
            host = (host or "").lower()
            return host[4:] if host.startswith("www.") else host

        if bare(parsed.hostname) != bare(urlparse(page_url).hostname):
            return ""
        return target

    async def _fetch_website_url(self, url: str, follow_js: bool = True) -> dict:
        async with self.session.get(url, allow_redirects=True) as resp:
            redirect_url = str(resp.url) if resp.history else ""

            if resp.status >= 400:
                return {"status": "error", "details": f"HTTP {resp.status}", "redirect_url": redirect_url}

            # Read streaming payload to avoid loading 100MB videos into memory
            content_bytes = bytearray()
            async for chunk in resp.content.iter_chunked(1024 * 64):
                content_bytes.extend(chunk)
                if len(content_bytes) > MAX_HTML_SIZE:
                    break  # We have enough text to find a parking phrase

            text = content_bytes.decode('utf-8', errors='ignore').lower()
            final_url = str(resp.url)
            http_status = resp.status

        if any(regex.search(text) for regex in self.parking_regexes):
            return {"status": "parked", "details": "Domain appears parked/for sale via HTTP", "redirect_url": redirect_url}

        if any(regex.search(text) for regex in self.parking_marker_regexes):
            return {"status": "parked", "details": "Registrar parking lander detected via HTTP", "redirect_url": redirect_url}

        if follow_js:
            target = self._js_redirect_target(final_url, text)
            if target:
                try:
                    followed = await self._fetch_website_url(target, follow_js=False)
                except Exception:
                    followed = None
                if followed and followed.get("status") in ("parked", "spam"):
                    followed["redirect_url"] = target
                    return followed

        if any(regex.search(text) for regex in self.spam_regexes):
            # If it has gambling spam but also medical terms, it's likely a hacked hospital/clinic
            if any(regex.search(text) for regex in self.medical_regexes):
                return {"status": "spam", "details": "Hacked/Compromised Medical Website (SEO Spam detected)", "redirect_url": redirect_url}
            return {"status": "spam", "details": "Website appears to be SEO spam / gambling", "redirect_url": redirect_url}

        return {"status": "live", "details": f"HTTP {http_status}", "redirect_url": redirect_url}

    async def check_website(self, domain: str) -> dict:
        cached = WEBSITE_CACHE.get(domain, _CACHE_MISSING)
        if cached is not _CACHE_MISSING:
            self.cache_hits += 1
            return cached

        self.cache_misses += 1
        async with self.http_semaphore:
            last_error = None
            result = None
            for scheme in ("http", "https"):
                try:
                    result = await self._fetch_website_url(f"{scheme}://{domain}")
                    break
                except Exception as e:
                    last_error = e
                    continue
            if result is None:
                result = {"status": "dead", "details": str(last_error), "redirect_url": ""}

        WEBSITE_CACHE.set(domain, result)
        return result

    # ----------------- WHOIS Registry Checking (Port 43) -----------------

    async def _whois_query(self, server: str, query: str) -> str:
        reader = None
        writer = None
        loop = asyncio.get_running_loop()
        deadline = loop.time() + WHOIS_TIMEOUT
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(server, 43),
                timeout=WHOIS_TIMEOUT
            )
            writer.write((query + "\r\n").encode("utf-8", errors="ignore"))
            remaining = max(0.1, deadline - loop.time())
            await asyncio.wait_for(writer.drain(), timeout=remaining)

            chunks = []
            total_bytes = 0
            while total_bytes < MAX_WHOIS_SIZE:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError("WHOIS response exceeded total timeout")
                chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                total_bytes += len(chunk)
            return b"".join(chunks).decode("utf-8", errors="ignore")
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    def _parse_whois_server(self, response: str) -> str:
        for line in response.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key.strip().lower() in ("refer", "whois", "whois server"):
                return value.strip()
        return ""

    def _parse_whois_created_at(self, response: str) -> Optional[datetime]:
        patterns = [
            r"(?im)^\s*creation date:\s*(.+)$",
            r"(?im)^\s*created on:\s*(.+)$",
            r"(?im)^\s*created:\s*(.+)$",
            r"(?im)^\s*registered on:\s*(.+)$",
            r"(?im)^\s*domain registration date:\s*(.+)$",
            r"(?im)^\s*registration time:\s*(.+)$"
        ]
        for pattern in patterns:
            m = re.search(pattern, response)
            if not m:
                continue
            raw = m.group(1).strip()
            cleaned = re.sub(r"\s*\((?:UTC|GMT)\)\s*$", "", raw, flags=re.IGNORECASE)
            cleaned = re.sub(r"\s+(?:UTC|GMT)\s*$", "", cleaned, flags=re.IGNORECASE).strip()
            if cleaned.endswith("Z"):
                cleaned = cleaned[:-1] + "+00:00"
            for fmt in (
                None,
                "%Y-%m-%d",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S%z",
                "%d-%b-%Y",
                "%d-%b-%Y %H:%M:%S",
                "%Y.%m.%d",
                "%Y.%m.%d %H:%M:%S",
                "%d.%m.%Y %H:%M:%S",
                "%Y/%m/%d",
                "%Y/%m/%d %H:%M:%S",
            ):
                try:
                    dt = datetime.fromisoformat(cleaned) if fmt is None else datetime.strptime(cleaned, fmt)
                    return dt
                except Exception:
                    continue
        return None

    def _domain_age_result(self, created_at: datetime, details: str) -> dict:
        now = datetime.now(timezone.utc)
        if created_at.tzinfo is not None:
            created_utc = created_at.astimezone(timezone.utc)
        else:
            created_utc = created_at.replace(tzinfo=timezone.utc)
        age_days = max((now - created_utc).days, 0)
        age_years = age_days // 365
        age_months = (age_days % 365) // 30
        return {
            "domain_age": f"{age_years} Years, {age_months} Months",
            "domain_created_at": created_utc.strftime("%Y-%m-%d"),
            "domain_age_days": age_days,
            "whois_status": "ok",
            "whois_details": details
        }

    @staticmethod
    def _parse_rdap_created_at(payload: dict) -> Optional[datetime]:
        for event in payload.get("events", []) or []:
            if str(event.get("eventAction", "")).lower() == "registration":
                raw = str(event.get("eventDate", "")).strip()
                if raw.endswith("Z"):
                    raw = raw[:-1] + "+00:00"
                try:
                    return datetime.fromisoformat(raw)
                except ValueError:
                    return None
        return None

    async def _rdap_lookup(self, domain: str) -> Optional[dict]:
        """Fallback registration-date lookup via the rdap.org bootstrap redirector."""
        if self.session is None:
            return None
        try:
            async with self.session.get(
                f"https://rdap.org/domain/{domain}",
                # rdap.org returns 403 to aiohttp's default User-Agent
                headers={"Accept": "application/rdap+json", "User-Agent": "MXray/1.0 (+rdap fallback)"},
                timeout=aiohttp.ClientTimeout(total=WHOIS_TIMEOUT),
            ) as resp:
                if resp.status != 200:
                    return None
                payload = await resp.json(content_type=None)
        except Exception:
            return None
        created_at = self._parse_rdap_created_at(payload)
        if created_at is None:
            return None
        return self._domain_age_result(created_at, f"RDAP: {resp.url.host}")

    async def check_whois(self, domain: str) -> dict:
        if not self.enable_whois:
            return {
                "domain_age": "Unknown",
                "domain_created_at": "",
                "domain_age_days": "",
                "whois_status": "skipped",
                "whois_details": "WHOIS disabled"
            }

        cache_key = f"whois:{domain}"
        cached = WHOIS_CACHE.get(cache_key, _CACHE_MISSING)
        if cached is not _CACHE_MISSING:
            self.cache_hits += 1
            return cached

        self.cache_misses += 1
        async with self.whois_semaphore:
            try:
                tld = domain.rsplit(".", 1)[-1].lower()
                if tld in self._tld_whois_servers:
                    whois_server = self._tld_whois_servers[tld]
                else:
                    iana_resp = await self._whois_query("whois.iana.org", tld)
                    whois_server = self._parse_whois_server(iana_resp)
                    self._tld_whois_servers[tld] = whois_server

                if not whois_server:
                    result = {
                        "domain_age": "Unknown",
                        "domain_created_at": "",
                        "domain_age_days": "",
                        "whois_status": "unsupported",
                        "whois_details": f"No WHOIS server found for .{tld}"
                    }
                else:
                    # Verisign requires "domain <name>" to avoid host/nameserver disambiguation lists
                    query = f"domain {domain}" if whois_server.lower() == "whois.verisign-grs.com" else domain
                    resp = await self._whois_query(whois_server, query)
                    created_at = self._parse_whois_created_at(resp)
                    if created_at is None:
                        result = {
                            "domain_age": "Unknown",
                            "domain_created_at": "",
                            "domain_age_days": "",
                            "whois_status": "unparsed",
                            "whois_details": f"WHOIS response from {whois_server} did not include a parseable creation date"
                        }
                    else:
                        result = self._domain_age_result(created_at, f"WHOIS server: {whois_server}")
            except Exception as e:
                result = {
                    "domain_age": "Unknown",
                    "domain_created_at": "",
                    "domain_age_days": "",
                    "whois_status": "error",
                    "whois_details": f"{type(e).__name__}: {e}"
                }

            if result["whois_status"] != "ok":
                # Many registries (e.g. .info) dropped port-43 WHOIS; RDAP still answers.
                rdap_result = await self._rdap_lookup(domain)
                if rdap_result is not None:
                    result = rdap_result

        WHOIS_CACHE.set(cache_key, result)
        return result


    def is_disposable_mx(self, mx_records: List[str]) -> bool:
        if not mx_records:
            return False
        for mx in mx_records:
            if any(self._host_matches_pattern(mx, pat) for pat in self.DISPOSABLE_MX_PATTERNS):
                return True
        return False

    @staticmethod
    def is_receive_only_policy(spf_record: Optional[str], dmarc_record: Optional[str]) -> bool:
        """SPF authorizes no senders and DMARC rejects: the domain exists to
        collect mail, never send it (trap, harvester, private throwaway)."""
        if not spf_record or not dmarc_record:
            return False
        if spf_record.lower().split() != ["v=spf1", "-all"]:
            return False
        m = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", dmarc_record.lower())
        return bool(m and m.group(1) == "reject")

    def is_trap_mx(self, mx_records: List[str]) -> bool:
        """Check if MX records match known spam trap infrastructure."""
        if not mx_records:
            return False
        for mx in mx_records:
            if any(self._host_matches_pattern(mx, pat) for pat in self.TRAP_MX_PATTERNS):
                return True
        return False

    def detect_typo_domain(self, domain: str) -> Tuple[bool, str]:
        """Flag one-edit consumer-domain typos and selected two-letter deletions.

        Returns (is_possible_typo, canonical_match).
        Uses MAGY 2025 as the reference list of real consumer domains.
        Checks same-TLD candidates first, then cross-TLD candidates (so TLD typos
        like gmail.con / gmail.cm / outlook.con are caught too).
        """
        domain = domain.lower().strip().rstrip(".")
        if domain in self.CANONICAL_CONSUMER_DOMAINS:
            return False, ""
        if domain in self.TYPO_EXEMPT_DOMAINS:
            return False, ""

        # 1. Prefer same-TLD matches first (e.g. gmai.com -> gmail.com, aol.co.uk typos)
        tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
        for candidate in self._canonical_by_tld.get(tld, []):
            if abs(len(candidate) - len(domain)) > 1:
                continue
            if _is_one_edit_away(domain, candidate):
                return True, candidate

        # 2. Check cross-TLD candidates within +-1 length to catch TLD typos
        #    (e.g. gmail.con, gmail.cm, gmail.cmo, outlook.con, yahoo.con).
        #    _canonical_by_len is sorted with .com domains first for deterministic matches.
        dlen = len(domain)
        cross_candidates: List[str] = []
        for cand_len in (dlen, dlen + 1, dlen - 1):
            for candidate in self._canonical_by_len.get(cand_len, []):
                if candidate.rsplit(".", 1)[-1] != tld:
                    cross_candidates.append(candidate)
        cross_candidates.sort(key=lambda d: (0 if d.endswith(".com") else 1, d))
        for candidate in cross_candidates:
            if _is_one_edit_away(domain, candidate):
                return True, candidate

        if domain in self._two_missing_letters and domain not in self.allowlisted_domains:
            return True, self._two_missing_letters[domain]

        return False, ""

    def is_role_account(self, email: str) -> bool:
        """Check if the local part of an email is a known role account."""
        if '@' not in email:
            return False
        local = email.split('@')[0].lower().strip()
        return local in self.ROLE_ACCOUNTS

    @staticmethod
    def split_email_address(email: str) -> Optional[Tuple[str, str]]:
        """Return normalized local/domain parts for simple, unquoted addresses."""
        if not isinstance(email, str):
            return None
        normalized = email.lower().strip()
        if normalized.count('@') != 1:
            return None
        local, domain = normalized.rsplit('@', 1)
        if not local or not domain or domain.startswith('.') or domain.endswith('.') or '..' in domain:
            return None
        if len(domain) > 253 or '.' not in domain:
            return None
        labels = domain.split('.')
        if any(
            not (1 <= len(label) <= 63)
            or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label)
            for label in labels
        ):
            return None
        return local, domain

    def is_disposamail_pattern(self, email: str) -> bool:
        """Check the confirmed structural parts of a candidate disposamail pattern.

        A match has a 10-character ASCII-alphanumeric LHS containing 5-7 letters
        and 3-5 digits in any order. Its organizational domain has a provisional
        short (<=12 character) .com label and is not in the exact provider-exclusion
        set or local allowlist. "Nonsense" is deliberately not inferred here.

        This is a review signal, not proof of a disposable address or spam trap.
        """
        parts = self.split_email_address(email)
        if parts is None:
            return False
        local, domain = parts
        if not self.DISPOSAMAIL_LHS_REGEX.fullmatch(local):
            return False

        letters = sum('a' <= char <= 'z' for char in local)
        digits = sum('0' <= char <= '9' for char in local)
        if not (5 <= letters <= 7 and 3 <= digits <= 5 and letters + digits == 10):
            return False

        organizational_domain = self.get_organizational_domain(domain)
        if not organizational_domain.endswith('.com'):
            return False
        if domain in self.DISPOSAMAIL_EXEMPT_DOMAINS or organizational_domain in self.DISPOSAMAIL_EXEMPT_DOMAINS:
            return False
        if domain in self.allowlisted_domains or organizational_domain in self.allowlisted_domains:
            return False

        rhs_label = organizational_domain[:-4]
        if not (1 <= len(rhs_label) <= DISPOSAMAIL_RHS_MAX_LABEL_LENGTH):
            return False
        if rhs_label.startswith('xn--'):
            return False
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', rhs_label):
            return False
        return True

    def is_four_word_pattern(self, email: str) -> bool:
        """Flag an unproven four-hyphenated-token LHS for shadow analysis only."""
        parts = self.split_email_address(email)
        if parts is None:
            return False
        local, _ = parts
        return bool(self.FOUR_WORD_LOCAL_REGEX.fullmatch(local))

    @staticmethod
    def _parse_int_count(value) -> int:
        if value is None:
            return 0
        s = str(value).strip().replace(",", "")
        if not s:
            return 0
        try:
            return int(float(s))
        except (ValueError, TypeError):
            return 0

    def parse_engagement_months(self, time_str: str) -> Optional[int]:
        """Parse 'X Years, Y Months', 'X Years', or 'Y Months' into total months."""
        if not time_str:
            return None
        cleaned = time_str.strip()
        if not cleaned or cleaned.lower() in ('never engaged', 'no engagement'):
            return None
        m = self._ENGAGEMENT_YM_RE.match(cleaned)
        if m:
            return int(m.group(1)) * 12 + int(m.group(2))
        m = self._ENGAGEMENT_Y_RE.match(cleaned)
        if m:
            return int(m.group(1)) * 12
        m = self._ENGAGEMENT_M_RE.match(cleaned)
        if m:
            return int(m.group(1))
        return None

    def assess_email_flags(self, email: str, row: list, header: list,
                           engagement_col: int, opens_col: int, clicks_col: int,
                           domain_result: Optional[dict] = None) -> dict:
        """Generate email-level flags: role account, address patterns, engagement risk."""
        disposamail_result = self.is_disposamail_pattern(email)
        flags = {
            "is_role_account": self.is_role_account(email),
            # The RHS "nonsense" qualifier is not machine-defined, so this remains
            # an observation-only candidate rather than a scored confidence label.
            "is_disposamail_pattern": "Candidate" if disposamail_result else False,
            "is_four_word_pattern": self.is_four_word_pattern(email),
            "engagement_risk": "",
            "email_risk_score": 0,
            "email_risk_level": "",
            "email_risk_factors": "",
        }

        # Engagement-based recycled trap risk
        if engagement_col >= 0 and header:
            time_str = row[engagement_col] if len(row) > engagement_col else ""
            opens = self._parse_int_count(row[opens_col]) if opens_col >= 0 and len(row) > opens_col else 0
            clicks = self._parse_int_count(row[clicks_col]) if clicks_col >= 0 and len(row) > clicks_col else 0

            total_engagement = opens + clicks
            months = self.parse_engagement_months(time_str)

            if str(time_str).strip().lower() in ('never engaged', 'no engagement') and total_engagement == 0:
                flags["engagement_risk"] = "Never Engaged"
            elif months is not None and months >= 18 and total_engagement == 0:
                flags["engagement_risk"] = "Recycled Trap Risk (18+ months, no engagement)"
            elif months is not None and months >= 12 and total_engagement == 0:
                flags["engagement_risk"] = "Stale (12+ months, no engagement)"

        score = 0
        factors: List[str] = []

        def add(points: int, reason: str):
            nonlocal score
            score += points
            factors.append(reason)

        if domain_result:
            score += int(domain_result.get("risk_score", 0))
            if domain_result.get("risk_factors"):
                factors.extend(str(domain_result["risk_factors"]).split(" | "))
            if domain_result.get("catch_all_status") == "accept_all":
                add(10, "Mailbox is on a catch-all domain")

        if flags["is_role_account"]:
            add(10, "Role account")

        engagement_risk = flags["engagement_risk"]
        if engagement_risk.startswith("Never Engaged"):
            add(25, "Never engaged")
        elif engagement_risk.startswith("Recycled Trap Risk"):
            add(35, "Recycled trap risk")
        elif engagement_risk.startswith("Stale"):
            add(15, "Stale engagement")

        score = max(0, min(score, 100))
        thresholds = self.rules.get("risk_band_thresholds", {})
        high_threshold = int(thresholds.get("high", 60))
        medium_threshold = int(thresholds.get("medium", 30))
        if score >= max(high_threshold + 25, 85):
            level = "Critical"
        elif score >= high_threshold:
            level = "High"
        elif score >= medium_threshold:
            level = "Medium"
        else:
            level = "Low"

        deduped_factors = list(dict.fromkeys(factors))
        flags["email_risk_score"] = score
        flags["email_risk_level"] = level
        flags["email_risk_factors"] = " | ".join(deduped_factors)
        return flags

    def is_parked_infrastructure(self, mx_records: List[str], ns_records: List[str]) -> Tuple[bool, str]:
        # Check MX records for explicit parking
        if mx_records and isinstance(mx_records, list):
            for mx in mx_records:
                if any(self._host_matches_pattern(mx, pat) for pat in self.PARKED_MX_PATTERNS):
                    return True, f"Parked MX Server ({mx})"

        # Check NS records for explicit parking
        if ns_records and isinstance(ns_records, list):
            for ns in ns_records:
                if any(self._host_matches_pattern(ns, pat) for pat in self.PARKED_NS_PATTERNS):
                    return True, f"Parked Nameserver ({ns})"

        return False, ""

    def root_for_website_check(self, domain: str) -> str:
        patterns = {
            r'^(?:.*\.)?gmail\.com$': 'google.com',
            r'^(?:.*\.)?googlemail\.com$': 'google.com',
            r'^(?:.*\.)?google\.com$': 'google.com',
            r'^(?:.*\.)?outlook\.com$': 'microsoft.com',
            r'^(?:.*\.)?office365\.com$': 'microsoft.com',
            r'^(?:.*\.)?hotmail\.com$': 'microsoft.com',
            r'^(?:.*\.)?live\.com$': 'microsoft.com',
            r'^(?:.*\.)?msn\.com$': 'microsoft.com',
            r'^(?:.*\.)?yahoo\.com$': 'yahoo.com',
            r'^(?:.*\.)?sbcglobal\.net$': 'yahoo.com',
        }
        for pat, root in patterns.items():
            if re.match(pat, domain, re.IGNORECASE):
                return root

        return self.get_organizational_domain(domain)

    async def _smtp_read_response(self, reader: asyncio.StreamReader) -> Tuple[int, str]:
        lines = []
        while len(lines) < MAX_SMTP_LINES:
            line = await asyncio.wait_for(reader.readline(), timeout=SMTP_TIMEOUT)
            if not line:
                break
            decoded = line.decode("utf-8", errors="ignore").strip()
            lines.append(decoded)
            if len(decoded) < 4 or decoded[3] != "-":
                break

        if not lines:
            return 0, ""

        # RFC 5321: final line carries the status code (fallback to first line)
        code = 0
        for candidate in (lines[-1], lines[0]):
            try:
                code = int(candidate[:3])
                break
            except ValueError:
                continue
        return code, " | ".join(lines)

    async def _smtp_send_command(self, writer: asyncio.StreamWriter, reader: asyncio.StreamReader, command: str) -> Tuple[int, str]:
        writer.write((command + "\r\n").encode("ascii", errors="ignore"))
        await asyncio.wait_for(writer.drain(), timeout=SMTP_TIMEOUT)
        return await self._smtp_read_response(reader)

    async def probe_catch_all(self, domain: str, mx_records: List[str]) -> dict:
        if not self.enable_catch_all:
            return {"status": "skipped", "details": "Catch-all probe disabled"}
        if not mx_records or mx_records == ["NULL-MX"]:
            return {"status": "skipped", "details": "No deliverable MX records"}

        probe_local = f"mxrayprobe-{uuid.uuid4().hex[:12]}"
        probe_recipient = f"{probe_local}@{domain}"
        candidates = mx_records[:2]

        async with self.smtp_semaphore:
            for mx_host in candidates:
                reader = None
                writer = None
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(mx_host, 25),
                        timeout=SMTP_TIMEOUT
                    )
                    code, banner = await self._smtp_read_response(reader)
                    if code < 200 or code >= 400:
                        raise RuntimeError(f"banner {code}: {banner}")

                    code, ehlo_resp = await self._smtp_send_command(writer, reader, f"EHLO {self.smtp_helo_name}")
                    if code >= 400 or code == 0:
                        code, ehlo_resp = await self._smtp_send_command(writer, reader, f"HELO {self.smtp_helo_name}")
                    if code >= 400 or code == 0:
                        last_error = f"{mx_host}: greeting rejected ({code})"
                        continue

                    code, mail_resp = await self._smtp_send_command(writer, reader, f"MAIL FROM:<{self.smtp_probe_from}>")
                    if code < 200 or code >= 400:
                        last_error = f"{mx_host}: MAIL FROM rejected ({code})"
                        continue

                    code, rcpt_resp = await self._smtp_send_command(writer, reader, f"RCPT TO:<{probe_recipient}>")
                    # Best-effort QUIT: servers frequently close immediately after 550,
                    # which must not discard the RCPT result we already received.
                    try:
                        await self._smtp_send_command(writer, reader, "QUIT")
                    except Exception:
                        pass

                    if 200 <= code < 300:
                        return {
                            "status": "accept_all",
                            "details": f"{mx_host}: accepted random recipient ({code})"
                        }
                    if 500 <= code < 600:
                        return {
                            "status": "rejects_random",
                            "details": f"{mx_host}: rejected random recipient ({code})"
                        }
                    if 400 <= code < 500:
                        return {
                            "status": "inconclusive",
                            "details": f"{mx_host}: temporary RCPT response ({code})"
                        }
                    return {
                        "status": "inconclusive",
                        "details": f"{mx_host}: unexpected RCPT response ({code}) {rcpt_resp}"
                    }
                except Exception as e:
                    last_error = f"{mx_host}: {type(e).__name__}: {e}"
                finally:
                    if writer is not None:
                        writer.close()
                        try:
                            await writer.wait_closed()
                        except Exception:
                            pass

        return {
            "status": "inconclusive",
            "details": last_error if 'last_error' in locals() else "No MX hosts could be probed"
        }

    def score_domain_risk(self, result: dict) -> Tuple[int, str, List[str]]:
        score = 0
        factors: List[str] = []

        def add(points: int, reason: str):
            nonlocal score
            score += points
            factors.append(reason)

        status = result.get("status", "")
        mx_category = result.get("mx_category", "")
        mx_provider = result.get("mx_provider", "")
        mx_family = result.get("mx_family", "")
        mx_risk_tier = result.get("mx_risk_tier", "")
        catch_all_status = result.get("catch_all_status", "")
        website_status = result.get("website_status", "")
        mx_signal_flags = {
            flag.strip().lower()
            for flag in str(result.get("mx_signal_flags", "")).split("|")
            if flag.strip()
        }

        if status == "Trap":
            add(90, "Known trap MX infrastructure")
        if result.get("is_trap_mx"):
            add(10, "Trap MX match")
        if status == "Disposable":
            add(75, "Disposable mail infrastructure")
        if result.get("is_disposable_mx"):
            add(10, "Disposable MX match")
        if status == "Parked":
            add(70, "Parked domain")
        if status == "Invalid":
            add(60, "Invalid domain for mail")
        if status == "Suspicious":
            add(40, "Suspicious domain signals")
        if result.get("mx_rule_weight"):
            add(int(result["mx_rule_weight"]), f"MX provider rule: {mx_provider or mx_category}")

        if catch_all_status == "accept_all":
            add(35, "Accepts random recipients")
        elif catch_all_status == "inconclusive":
            add(5, "Catch-all probe inconclusive")

        if result.get("possible_typo_of"):
            add(20, f"Possible typo of {result['possible_typo_of']}")
        if not result.get("has_dmarc"):
            add(8, "No DMARC")
        if not result.get("has_spf"):
            add(5, "No SPF")
        if result.get("has_a") and not result.get("has_mx"):
            add(15, "A-only domain without MX")
        if website_status == "spam":
            add(20, "Spam or hacked website content")
        if mx_risk_tier == "elevated":
            add(10, f"Elevated-risk MX tier ({mx_provider or mx_family or 'custom'})")
        elif mx_risk_tier == "high":
            add(20, f"High-risk MX tier ({mx_provider or mx_family or 'custom'})")
        if mx_category == "Custom":
            add(5, "Unclassified MX provider")
        age_days = result.get("domain_age_days")
        whois_status = result.get("whois_status", "")
        if whois_status != "skipped" and result.get("domain_age") in ("Unknown", "Error"):
            add(3, "Domain age unavailable")
        if isinstance(age_days, int):
            if age_days <= 30:
                add(35, "Very new domain (<=30 days)")
            elif age_days <= 90:
                add(25, "New domain (<=90 days)")
            elif age_days <= 365:
                add(12, "Young domain (<=1 year)")
        elif whois_status in ("error", "unparsed"):
            add(5, "WHOIS lookup inconclusive")
        if mx_category == "Custom" and not result.get("has_spf") and not result.get("has_dmarc"):
            add(18, "Custom MX with no SPF or DMARC")
        if mx_category == "Custom" and result.get("is_receive_only"):
            add(25, "Receive-only domain on custom MX (SPF -all, DMARC p=reject)")
        if mx_category == "Custom" and website_status in ("dead", "error", "unknown"):
            add(12, "Custom MX with weak or missing web presence")
        if catch_all_status == "accept_all" and mx_risk_tier in ("elevated", "high"):
            add(15, "Catch-all on elevated-risk MX infrastructure")
        if catch_all_status == "accept_all" and not result.get("has_dmarc"):
            add(8, "Catch-all without DMARC")
        if mx_family and mx_signal_flags.intersection(
            {"forwarding", "forwarding-like", "routing", "alias", "aliasing"}
        ):
            add(8, f"Forwarding-style MX family ({mx_family})")
        if result.get("override_status") == "known_bad":
            add(60, "Known-bad domain override")
        if result.get("override_status") == "allowlisted":
            add(-35, "Allowlisted domain override")
        risky_neighbor_ratio = result.get("cluster_risky_ratio", 0)
        cluster_size = int(result.get("cluster_size", 0) or 0)
        if cluster_size >= 3 and risky_neighbor_ratio >= 0.5:
            add(20, f"Risky MX cluster ({cluster_size} domains, {int(risky_neighbor_ratio * 100)}% risky)")
        elif cluster_size >= 3 and risky_neighbor_ratio >= 0.25:
            add(10, f"Elevated MX cluster ({cluster_size} domains, {int(risky_neighbor_ratio * 100)}% risky)")
        if result.get("cohort_typo_anomaly"):
            add(8, "Cohort typo anomaly")
        if result.get("cohort_risky_cluster_anomaly"):
            add(8, "Cohort risky-cluster anomaly")
        # A change can be an improvement or a deterioration, so expose it as
        # history metadata without automatically increasing the current score.
        if result.get("historical_seen_before") and result.get("historical_last_risk_level") in ("High", "Critical"):
            add(6, "Previously risky in history")

        score = max(0, min(score, 100))
        thresholds = self.rules.get("risk_band_thresholds", {})
        high_threshold = int(thresholds.get("high", 60))
        medium_threshold = int(thresholds.get("medium", 30))
        if score >= max(high_threshold + 25, 85):
            level = "Critical"
        elif score >= high_threshold:
            level = "High"
        elif score >= medium_threshold:
            level = "Medium"
        else:
            level = "Low"
        return score, level, list(dict.fromkeys(factors))

    def apply_domain_overrides(self, result: dict) -> None:
        domain = result.get("domain", "").lower()
        if domain in self.allowlisted_domains:
            result["override_status"] = "allowlisted"
            result["override_reason"] = "Matched domain_allowlist.csv"
            return
        if domain in self.known_bad_domains:
            result["override_status"] = "known_bad"
            if domain in self.known_bad_only_domains:
                result["override_reason"] = "Matched domain_known_bad.csv"
            elif domain in self.suppression_domains:
                result["override_reason"] = "Matched domain_suppressions.csv"
            else:
                result["override_reason"] = "Matched known-bad domain file"
            # A listed domain must not read as passing. DNS-based statuses that
            # are already a problem (Trap, Parked, Invalid, ...) are more
            # specific and stay; only an otherwise clean status is replaced.
            # Scoring is unaffected: the known-bad weight comes from override_status.
            if result.get("status") in ("Valid", "Unknown"):
                dns_reason = str(result.get("reason", "")).strip()
                result["status"] = "Suppressed"
                result["reason"] = result["override_reason"] + (f" (DNS check: {dns_reason})" if dns_reason else "")
            return
        result["override_status"] = ""
        result["override_reason"] = ""

    def apply_history_context(self, result: dict) -> None:
        previous = self.history_cache.get(result.get("domain", "").lower())
        if not previous:
            result["historical_seen_before"] = False
            result["historical_last_risk_level"] = ""
            result["historical_last_risk_score"] = ""
            result["historical_status_changed"] = False
            return
        last_level = str(previous.get("risk_level", ""))
        last_score = previous.get("risk_score", "")
        result["historical_seen_before"] = True
        result["historical_last_risk_level"] = last_level
        result["historical_last_risk_score"] = last_score
        result["historical_status_changed"] = (
            str(result.get("risk_level", "")) != last_level or
            str(result.get("status", "")) != str(previous.get("status", ""))
        )

    def enrich_cohort_signals(self, domain_results: Dict[str, dict]) -> dict:
        total_domains = len(domain_results)
        typo_count = sum(1 for r in domain_results.values() if r.get("possible_typo_of"))
        family_groups: Dict[str, List[dict]] = defaultdict(list)

        for result in domain_results.values():
            result["cluster_size"] = 0
            result["cluster_risky_domains"] = 0
            result["cluster_risky_ratio"] = 0.0
            result["cluster_family"] = ""
            result["cluster_flag"] = ""

            # Only cluster on real MX infrastructure families; never lump
            # unrelated "No MX" / "Null MX" / "Error" domains into a fake cluster.
            family = str(result.get("mx_family") or "").strip()
            if family and family not in NON_CLUSTER_FAMILIES:
                family_groups[family].append(result)

        high_threshold = int(self.rules.get("risk_band_thresholds", {}).get("high", 60))
        risky_statuses = {"Trap", "Disposable", "Parked", "Suspicious", "Invalid"}
        risky_cluster_domain_count = 0
        for family, members in family_groups.items():
            risky_members = [
                r for r in members
                if r.get("status") in risky_statuses
                or int(r.get("risk_score", 0) or 0) >= high_threshold
                or r.get("override_status") == "known_bad"
            ]
            ratio = (len(risky_members) / len(members)) if members else 0.0
            for result in members:
                result["cluster_size"] = len(members)
                result["cluster_risky_domains"] = len(risky_members)
                result["cluster_risky_ratio"] = round(ratio, 4)
                result["cluster_family"] = family
                result["cluster_flag"] = "risky-cluster" if len(members) >= 3 and ratio >= 0.5 else ("mixed-cluster" if len(members) >= 3 and ratio >= 0.25 else "")
            if len(members) >= 3 and ratio >= 0.25:
                risky_cluster_domain_count += len(members)

        typo_ratio = (typo_count / total_domains) if total_domains else 0.0
        risky_cluster_ratio = (risky_cluster_domain_count / total_domains) if total_domains else 0.0
        cohort_rules = self.rules.get("cohort_anomaly", {})
        typo_threshold = float(cohort_rules.get("typo_ratio_threshold", 0.05))
        cluster_threshold = float(cohort_rules.get("risky_cluster_ratio_threshold", 0.08))
        min_rows = int(cohort_rules.get("min_rows", 50))
        typo_anomaly = total_domains >= min_rows and typo_ratio >= typo_threshold
        cluster_anomaly = total_domains >= min_rows and risky_cluster_ratio >= cluster_threshold

        for result in domain_results.values():
            result["cohort_total_domains"] = total_domains
            result["cohort_typo_ratio"] = round(typo_ratio, 4)
            result["cohort_risky_cluster_ratio"] = round(risky_cluster_ratio, 4)
            result["cohort_typo_anomaly"] = typo_anomaly
            result["cohort_risky_cluster_anomaly"] = cluster_anomaly

        return {
            "cohort_total_domains": total_domains,
            "cohort_typo_ratio": round(typo_ratio, 4),
            "cohort_risky_cluster_ratio": round(risky_cluster_ratio, 4),
            "cohort_typo_anomaly": typo_anomaly,
            "cohort_risky_cluster_anomaly": cluster_anomaly
        }

    def finalize_domain_results(self, domain_results: Dict[str, dict]) -> dict:
        self.preload_history_for_domains(set(domain_results.keys()))

        # First pass: apply overrides/history and compute base post-override scores
        # (with cluster/cohort cleared so repeated calls remain idempotent).
        for result in domain_results.values():
            self.apply_domain_overrides(result)
            self.apply_history_context(result)
            result["cluster_size"] = 0
            result["cluster_risky_domains"] = 0
            result["cluster_risky_ratio"] = 0.0
            result["cluster_flag"] = ""
            result["cohort_typo_anomaly"] = False
            result["cohort_risky_cluster_anomaly"] = False
            base_score, base_level, base_factors = self.score_domain_risk(result)
            result["risk_score"] = base_score
            result["risk_level"] = base_level
            result["risk_factors"] = " | ".join(base_factors)

        cohort_summary = self.enrich_cohort_signals(domain_results)

        for result in domain_results.values():
            risk_score, risk_level, risk_factors = self.score_domain_risk(result)
            result["risk_score"] = risk_score
            result["risk_level"] = risk_level
            result["risk_factors"] = " | ".join(risk_factors)
            self.apply_history_context(result)

        return cohort_summary

    def write_history(self, domain_results: Dict[str, dict]) -> None:
        if not self.enable_history or not domain_results:
            return
        ts = datetime.now(timezone.utc).isoformat()
        sorted_results = sorted(domain_results.values(), key=lambda r: str(r.get("domain", "")))

        if not os.path.exists(self.history_db_path) and os.path.exists(self.history_path):
            self._migrate_jsonl_to_sqlite()

        rows = []
        for result in sorted_results:
            domain = str(result.get("domain", "")).lower()
            if not domain:
                continue
            row = (
                domain,
                ts,
                result.get("status", ""),
                result.get("risk_score"),
                result.get("risk_level", ""),
                result.get("mx_family", ""),
                result.get("mx_provider", ""),
            )
            rows.append(row)
            self.history_cache[domain] = {
                "domain": domain,
                "timestamp": ts,
                "status": result.get("status", ""),
                "risk_score": result.get("risk_score"),
                "risk_level": result.get("risk_level", ""),
                "mx_family": result.get("mx_family", ""),
                "mx_provider": result.get("mx_provider", ""),
            }

        try:
            with closing(sqlite3.connect(self.history_db_path)) as conn:
                self._init_history_db(conn)
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO domain_history
                    (domain, timestamp, status, risk_score, risk_level, mx_family, mx_provider)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                conn.commit()
            return
        except Exception as e:
            self.logger.warning(f"Failed writing SQLite history DB, falling back to JSONL: {e}")

        try:
            with open(self.history_path, "a", encoding="utf-8") as f:
                for result in sorted_results:
                    record = {
                        "timestamp": ts,
                        "domain": result.get("domain"),
                        "status": result.get("status"),
                        "risk_score": result.get("risk_score"),
                        "risk_level": result.get("risk_level"),
                        "mx_family": result.get("mx_family"),
                        "mx_provider": result.get("mx_provider")
                    }
                    f.write(json.dumps(record, sort_keys=True) + "\n")
        except Exception as e:
            self.logger.warning(f"Failed writing history file: {e}")

    def write_review_outputs(self, domain_results: Dict[str, dict], review_output_csv: str, cluster_output_csv: str, cohort_output_json: str, cohort_summary: dict) -> None:
        review_fields = [
            "domain", "status", "reason", "risk_score", "risk_level",
            "mx_provider", "mx_family", "mx_risk_tier", "catch_all_status",
            "override_status", "cluster_size", "cluster_risky_ratio", "risk_factors"
        ]
        review_rows = []
        for result in domain_results.values():
            if result.get("risk_level") in ("High", "Critical") or result.get("override_status") in ("known_bad", "allowlisted") or result.get("cluster_flag"):
                review_rows.append({k: result.get(k, "") for k in review_fields})

        with open(review_output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=review_fields)
            writer.writeheader()
            for row in sorted(review_rows, key=lambda r: (-int(r.get("risk_score", 0) or 0), r.get("domain", ""))):
                writer.writerow(row)

        cluster_fields = [
            "cluster_family", "domains_in_cluster", "risky_domains", "risky_ratio",
            "providers", "risk_levels", "domains"
        ]
        clusters = defaultdict(list)
        for result in domain_results.values():
            family = str(result.get("cluster_family") or result.get("mx_family") or "").strip()
            if family and family not in NON_CLUSTER_FAMILIES:
                clusters[family].append(result)

        with open(cluster_output_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=cluster_fields)
            writer.writeheader()
            for family, members in sorted(clusters.items(), key=lambda item: (-len(item[1]), item[0])):
                risky_members = [m for m in members if m.get("risk_level") in ("High", "Critical") or m.get("status") in ("Trap", "Disposable", "Parked", "Suspicious", "Invalid")]
                writer.writerow({
                    "cluster_family": family,
                    "domains_in_cluster": len(members),
                    "risky_domains": len(risky_members),
                    "risky_ratio": round((len(risky_members) / len(members)) if members else 0.0, 4),
                    "providers": " | ".join(sorted({str(m.get("mx_provider", "")) for m in members if m.get("mx_provider")})),
                    "risk_levels": " | ".join(sorted({str(m.get("risk_level", "")) for m in members if m.get("risk_level")})),
                    "domains": " | ".join(sorted(m.get("domain", "") for m in members))
                })

        with open(cohort_output_json, "w", encoding="utf-8") as f:
            json.dump(cohort_summary, f, indent=2, sort_keys=True)

    def analyze_domain(self, dns_result: dict, web_result: dict, whois_result: dict) -> dict:
        domain = str(dns_result.get("domain", "unknown"))
        has_mx = bool(dns_result.get("has_mx", False))
        has_a = bool(dns_result.get("has_a", False))
        has_spf = bool(dns_result.get("has_spf", False))
        has_dmarc = bool(dns_result.get("has_dmarc", False))
        mx_category = str(dns_result.get("mx_category", "Unknown"))
        mx_provider = str(dns_result.get("mx_provider", mx_category))
        mx_family = str(dns_result.get("mx_family", ""))
        mx_risk_tier = str(dns_result.get("mx_risk_tier", ""))
        mx_signal_flags = str(dns_result.get("mx_signal_flags", ""))
        mx_rule_weight = int(dns_result.get("mx_rule_weight", 0) or 0)
        mx_records = dns_result.get("mx_records")
        ns_records = dns_result.get("ns_records")
        website_status = str(web_result.get("status", "unknown")) if web_result else "unknown"
        website_details = str(web_result.get("details", "")) if web_result else ""
        redirect_url = str(web_result.get("redirect_url", "")) if web_result else ""
        domain_age = str(whois_result.get("domain_age", "Unknown")) if whois_result else "Unknown"
        domain_created_at = str(whois_result.get("domain_created_at", "")) if whois_result else ""
        domain_age_days = whois_result.get("domain_age_days", "")
        whois_status = str(whois_result.get("whois_status", "skipped")) if whois_result else "skipped"
        whois_details = str(whois_result.get("whois_details", "")) if whois_result else ""

        mx_list = list(mx_records) if isinstance(mx_records, list) else []
        ns_list = list(ns_records) if isinstance(ns_records, list) else []
        disposable_ips = sorted(set(dns_result.get("mx_ips") or []) & self.DISPOSABLE_MX_IPS)

        # Detect null MX (RFC 7505: "MX 0 ." means domain rejects all mail)
        is_null_mx = mx_list == ["NULL-MX"]
        is_localhost_only_mx = bool(mx_list) and not is_null_mx and all(
            self._host_matches_pattern(mx, "localhost") for mx in mx_list
        )
        is_receive_only = (
            has_mx and not is_null_mx
            and self.is_receive_only_policy(dns_result.get("spf_record"), dns_result.get("dmarc_record"))
        )

        # Honor both built-in lists and mx_rules.json categories so rules in
        # mx_rules.json drive classification without requiring Python edits.
        is_trap = self.is_trap_mx(mx_list) or mx_category == "Trap Network"
        is_disposable = (
            self.is_disposable_mx(mx_list)
            or bool(disposable_ips)
            or mx_category == "Disposable"
        )
        is_parked_infra, parked_reason = self.is_parked_infrastructure(mx_list, ns_list)
        if not is_parked_infra and mx_category == "Parking":
            is_parked_infra, parked_reason = True, f"Parked MX Server ({mx_provider})"
        is_possible_typo, typo_match = self.detect_typo_domain(domain)

        result = {
            "domain": domain,
            "has_mx": has_mx and not is_null_mx,
            "has_a": has_a,
            "has_spf": has_spf,
            "has_dmarc": has_dmarc,
            "mx_category": "Null MX" if is_null_mx else mx_category,
            "mx_provider": "Null MX" if is_null_mx else mx_provider,
            "mx_family": mx_family,
            "mx_risk_tier": "high" if is_null_mx else mx_risk_tier,
            "mx_signal_flags": mx_signal_flags,
            "mx_rule_weight": mx_rule_weight,
            "website_status": website_status,
            "website_details": website_details,
            "redirect_url": redirect_url,
            "catch_all_status": "skipped",
            "catch_all_details": "Catch-all probe not run",
            "is_disposable_mx": is_disposable,
            "is_receive_only": is_receive_only,
            "is_trap_mx": is_trap,
            "possible_typo_of": typo_match,
            "domain_age": domain_age,
            "domain_created_at": domain_created_at,
            "domain_age_days": domain_age_days,
            "whois_status": whois_status,
            "whois_details": whois_details,
            "override_status": "",
            "override_reason": "",
            "cluster_family": mx_family,
            "cluster_size": 1,
            "cluster_risky_domains": 0,
            "cluster_risky_ratio": 0.0,
            "cluster_flag": "",
            "cohort_total_domains": 0,
            "cohort_typo_ratio": 0.0,
            "cohort_risky_cluster_ratio": 0.0,
            "cohort_typo_anomaly": False,
            "cohort_risky_cluster_anomaly": False,
            "historical_seen_before": False,
            "historical_last_risk_level": "",
            "historical_last_risk_score": "",
            "historical_status_changed": False,
            "risk_score": 0,
            "risk_level": "",
            "risk_factors": ""
        }

        if is_null_mx:
            result["status"] = "Invalid"
            result["reason"] = "Null MX (RFC 7505) - domain explicitly rejects all mail"
        elif is_localhost_only_mx:
            result["status"] = "Invalid"
            result["reason"] = "Misconfigured MX (localhost) - cannot accept external mail"
        elif is_trap:
            # Checked before parking: a trap MX on a domain that also looks
            # parked (parking NS, parking MX) is still a trap.
            result["status"] = "Trap"
            result["reason"] = "MX matches known spam trap infrastructure"
        elif is_parked_infra:
            result["status"] = "Parked"
            result["reason"] = parked_reason
        elif not has_mx and not has_a:
            if has_spf or has_dmarc:
                result["status"] = "Suspicious"
                result["reason"] = "SPF/DMARC present but no MX or A detected"
            else:
                result["status"] = "Invalid"
                result["reason"] = "No MX or A records - domain likely inactive"
        elif is_disposable:
            result["status"] = "Disposable"
            if disposable_ips:
                result["reason"] = f"MX resolves to known disposable mail IP {', '.join(disposable_ips)}"
            else:
                result["reason"] = "Domain appears to use disposable email provider"
        elif website_status == "parked":
            result["status"] = "Parked"
            result["reason"] = "Website appears parked/for sale via HTTP"
        elif website_status == "spam":
            result["status"] = "Suspicious"
            result["reason"] = website_details if "Hacked" in website_details else "Website appears to be SEO spam / gambling"
        elif has_mx:
            result["status"] = "Valid"
            result["reason"] = "Domain has valid MX records"
        elif has_a:
            result["status"] = "Valid"
            result["reason"] = "Domain has valid A records (web-only domain)"
        elif website_status == "dead" or website_status == "error":
            result["status"] = "Suspicious"
            result["reason"] = "Website appears dead/unreachable/timeout"
        else:
            result["status"] = "Unknown"
            result["reason"] = "Unable to confidently classify domain"

        risk_score, risk_level, risk_factors = self.score_domain_risk(result)
        result["risk_score"] = risk_score
        result["risk_level"] = risk_level
        result["risk_factors"] = " | ".join(risk_factors)
        return result

    # ----------------- Pipeline orchestration -----------------

    async def process_domain_pipeline(self, domain: str) -> dict:
        """Process a single domain's full pipeline (DNS then HTTP if needed)"""

        # 1. DNS & WHOIS Phase
        try:
            dns_res, whois_result = await asyncio.gather(
                self.get_domain_dns(domain),
                self.check_whois(self.get_organizational_domain(domain))
            )
        except Exception as e:
            self.logger.error(f"DNS pipeline error for {domain}: {e}")
            dns_res = {
                "domain": domain, "mx_records": [], "mx_category": "Error", "mx_provider": "Error",
                "mx_family": "", "mx_risk_tier": "high", "mx_signal_flags": "dns-error", "mx_rule_weight": 10,
                "a_records": [], "ns_records": [], "spf_record": None, "dmarc_record": None,
                "has_mx": False, "has_a": False, "has_ns": False, "has_spf": False, "has_dmarc": False,
            }
            whois_result = {
                "domain_age": "Unknown",
                "domain_created_at": "",
                "domain_age_days": "",
                "whois_status": "error",
                "whois_details": "WHOIS skipped due to DNS pipeline error"
            }

        # Catch parking infrastructure early to avoid HTTP overhead
        mx_raw = dns_res.get("mx_records")
        ns_raw = dns_res.get("ns_records")

        mx_list = list(mx_raw) if isinstance(mx_raw, list) else []
        ns_list = list(ns_raw) if isinstance(ns_raw, list) else []

        is_null_mx = mx_list == ["NULL-MX"]
        is_parked_infra, _ = self.is_parked_infrastructure(mx_list, ns_list)

        # 2. HTTP Phase
        has_deliverable_dns = (dns_res.get("has_mx") and not is_null_mx) or dns_res.get("has_a")
        web_res = {"status": "skipped", "details": "Website check disabled"} if not self.check_website_enabled else {"status": "unknown", "details": "Check skipped"}
        catch_all_res = {"status": "skipped", "details": "Catch-all probe not applicable"}

        is_trusted_tld = any(domain.endswith(tld) for tld in ['.edu', '.gov', '.mil', '.int'])

        if not self.check_website_enabled:
            web_res = {"status": "skipped", "details": "Website check disabled"}
        elif is_trusted_tld:
            web_res = {"status": "live", "details": "Skipped - Trusted TLD"}
        elif is_parked_infra:
            web_res = {"status": "parked", "details": "Skipped - Identified as parking via DNS infrastructure"}
        elif not has_deliverable_dns:
            web_res = {"status": "dead", "details": "Skipped - No DNS records"}
        else:
            root = self.root_for_website_check(domain)
            try:
                web_res = await self.check_website(root)
            except Exception as e:
                web_res = {"status": "error", "details": f"Check failed: {e}"}

        if self.enable_catch_all and dns_res.get("has_mx") and not is_null_mx and not is_parked_infra:
            try:
                catch_all_res = await self.probe_catch_all(domain, mx_list)
            except Exception as e:
                catch_all_res = {"status": "inconclusive", "details": f"Probe failed: {e}"}
        elif self.enable_catch_all and (not dns_res.get("has_mx") or is_null_mx):
            catch_all_res = {"status": "skipped", "details": "Catch-all probe requires MX records"}

        # 3. Finalize
        result = self.analyze_domain(dns_res, web_res, whois_result)
        result["catch_all_status"] = catch_all_res.get("status", "skipped")
        result["catch_all_details"] = catch_all_res.get("details", "")
        risk_score, risk_level, risk_factors = self.score_domain_risk(result)
        result["risk_score"] = risk_score
        result["risk_level"] = risk_level
        result["risk_factors"] = " | ".join(risk_factors)
        return result

    @staticmethod
    def _unchecked_result(domain: str, reason: str) -> dict:
        """Row for a domain whose check did not produce a result (timeout or error)."""
        result = {key: "" for key in FIELDNAMES_DOMAIN}
        result["domain"] = domain
        result["status"] = "Unknown"
        result["reason"] = reason
        return result

    async def check_entries(self, entries: List[str], timeout: Optional[float] = None) -> List[dict]:
        """Analyze addresses or domains in memory and return one dict per entry.

        Same analysis as the file pipeline, with no file input or output. Each
        dict has "email" (the entry as given) plus FIELDNAMES_DOMAIN and
        FIELDNAMES_EMAIL_FLAGS, in the order the entries were passed.

        timeout is a limit in seconds for the whole call. Domains still being
        checked when it runs out come back with status "Unknown" and the reason
        says so; they are not cached, so a later call checks them again.
        """
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + max(0.0, float(timeout))

        cleaned = [entry.strip() if isinstance(entry, str) else "" for entry in entries]
        entry_domains = [self.extract_domain(entry) if entry else None for entry in cleaned]

        domain_results: Dict[str, dict] = {}
        unchecked: Dict[str, dict] = {}
        to_process: List[str] = []
        for d in dict.fromkeys(d for d in entry_domains if d):
            cached_res = DOMAIN_RESULT_CACHE.get(d, _CACHE_MISSING)
            if cached_res is not _CACHE_MISSING and isinstance(cached_res, dict):
                # Copy so finalization never mutates the cached baseline.
                domain_results[d] = dict(cached_res)
            else:
                to_process.append(d)

        try:
            if to_process:
                await self.setup(self_test=False, quiet=True)
                tasks = {
                    asyncio.ensure_future(self.process_domain_pipeline(d)): d
                    for d in to_process
                }
                remaining = None if deadline is None else max(0.0, deadline - loop.time())
                done, pending = await asyncio.wait(tasks, timeout=remaining)
                for task in pending:
                    task.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                    for task in pending:
                        unchecked[tasks[task]] = self._unchecked_result(
                            tasks[task], f"Check did not finish within {float(timeout):g}s"
                        )
                for task in done:
                    d = tasks[task]
                    error = task.exception()
                    if error is not None:
                        self.logger.error(f"Check failed for {d}: {error}")
                        unchecked[d] = self._unchecked_result(d, f"Check failed: {error}")
                        continue
                    res = task.result()
                    DOMAIN_RESULT_CACHE.set(d, dict(res))
                    domain_results[d] = res

            if domain_results:
                self.finalize_domain_results(domain_results)
                self.write_history(domain_results)
        finally:
            await self.cleanup()

        rows: List[dict] = []
        for entry, d in zip(cleaned, entry_domains):
            row = {"email": entry}
            if d:
                res = domain_results.get(d) or unchecked.get(d) or {}
                row.update({key: res.get(key, "") for key in FIELDNAMES_DOMAIN})
                flags = self.assess_email_flags(entry, [], [], -1, -1, -1, domain_results.get(d))
            else:
                # The file pipeline leaves these rows blank. A caller acting on
                # one row needs a verdict, so say plainly that it is not usable.
                row.update({key: "" for key in FIELDNAMES_DOMAIN})
                row["status"] = "Invalid"
                row["reason"] = "No valid domain in input"
                flags = self.assess_email_flags(entry, [], [], -1, -1, -1, None)
            row.update({key: flags.get(key, "") for key in FIELDNAMES_EMAIL_FLAGS})
            rows.append(row)
        return rows

    @staticmethod
    def _derive_output_paths(output_csv: str) -> Dict[str, str]:
        """Derive per-artifact output paths by editing only the filename (never parent directories)."""
        parent_dir, filename = os.path.split(output_csv)
        stem, ext = os.path.splitext(filename)
        ext = ext or ".csv"

        def make_path(tag: str, target_ext: str = ext) -> str:
            if "_analysis_" in stem:
                prefix, suffix = stem.rsplit("_analysis_", 1)
                new_name = f"{prefix}_{tag}_{suffix}{target_ext}"
            else:
                new_name = f"{stem}_{tag}{target_ext}"
            return os.path.join(parent_dir, new_name) if parent_dir else new_name

        return {
            "domain": make_path("domain_analysis"),
            "email": make_path("email_analysis"),
            "review": make_path("review_queue"),
            "cluster": make_path("cluster_summary"),
            "cohort": make_path("cohort_summary", ".json"),
        }

    async def process_entries_async(self, input_file: str, file_type: str, email_column: int, output_csv: str, chunk_size: int = 50000, skip_rows: int = 0, email_column_name: str = ""):
        if not os.path.exists(input_file):
            raise FileNotFoundError(f"Input file '{input_file}' not found.")

        await self.setup()

        paths = self._derive_output_paths(output_csv)
        domain_output_csv = paths["domain"]
        email_output_csv = paths["email"]
        review_output_csv = paths["review"]
        cluster_output_csv = paths["cluster"]
        cohort_output_json = paths["cohort"]

        fieldnames_domain = FIELDNAMES_DOMAIN
        fieldnames_email_flags = FIELDNAMES_EMAIL_FLAGS

        # Engagement column indices (auto-detected from header)
        engagement_col = -1
        opens_col = -1
        clicks_col = -1

        print("\n" + "=" * 60)
        print(f"📊 Starting chunked analysis (Chunk size: {chunk_size} rows)")
        print(f"   🚀 Fully Async Pipeline Mode")
        print(f"   📁 Output prefix: {output_csv}")
        print("=" * 60)

        f_in = None
        try:
            f_in = open(input_file, 'r', newline='', encoding='utf-8-sig', errors='replace')

            reader = None
            header = []
            if file_type == 'csv':
                reader = csv.reader(f_in)
                header = next(reader, None)
                if header:
                    header_map = {str(col).lower().strip(): i for i, col in enumerate(header)}
                    if email_column_name:
                        lookup = email_column_name.lower().strip()
                        if lookup not in header_map:
                            raise ValueError(f"Column '{email_column_name}' not found in CSV header")
                        email_column = header_map[lookup]
                        print(f"📧 Using requested column: '{header[email_column]}' (index {email_column})")
                    elif email_column == 0 and header[0].lower().strip() != 'email':
                        sample_rows = list(itertools.islice(reader, 20))
                        if sample_rows:
                            reader = itertools.chain(sample_rows, reader)
                        peek_row = sample_rows[0] if sample_rows else None
                        email_column, detected_name = self.detect_email_column(header, peek_row, sample_rows=sample_rows)
                        print(f"📧 Auto-detected analysis column: '{detected_name}' (index {email_column})")

                    # Auto-detect engagement columns from header
                    for name in ['time since last engagement', 'last engagement time', 'engagement time', 'time since engagement']:
                        if name in header_map:
                            engagement_col = header_map[name]
                            break
                    for name in ['opens', 'open count', 'total opens']:
                        if name in header_map:
                            opens_col = header_map[name]
                            break
                    for name in ['clicks', 'click count', 'total clicks']:
                        if name in header_map:
                            clicks_col = header_map[name]
                            break
                    if engagement_col >= 0:
                        print(f"📊 Auto-detected engagement column: '{header[engagement_col]}' (index {engagement_col})")
                    if opens_col >= 0 or clicks_col >= 0:
                        print(f"📊 Auto-detected opens/clicks columns: opens={opens_col}, clicks={clicks_col}")
            else:
                reader = f_in

            rows_skipped = 0
            total_rows_processed = 0
            chunk_index = 1
            domain_results: Dict[str, dict] = {}

            if skip_rows > 0:
                print(f"⏩ Fast-forwarding and skipping the first {skip_rows} rows...")
                for _ in range(skip_rows):
                    try:
                        next(reader)
                        rows_skipped += 1
                    except StopIteration:
                        break

            while True:
                chunk_rows = list(itertools.islice(reader, chunk_size))
                if not chunk_rows:
                    break

                if chunk_index > 1:
                    # Recycle resolver cleanly between chunks without spamming the self-test
                    self.resolver = self._create_resolver()

                total_rows_processed += len(chunk_rows)

                # Extract unique domains in this chunk
                chunk_domains = set()
                for row in chunk_rows:
                    if file_type == 'csv':
                        entry = row[email_column] if len(row) > email_column else ""
                    else:
                        entry = row.strip() if isinstance(row, str) else ""

                    if entry:
                        d = self.extract_domain(entry)
                        if d:
                            chunk_domains.add(d)

                # Separate domains already in cache (copied per-run so finalization never
                # mutates cached baselines or leaks domains across runs) from new domains.
                domains_to_process = []
                for d in chunk_domains:
                    if d in domain_results:
                        continue
                    cached_res = DOMAIN_RESULT_CACHE.get(d, _CACHE_MISSING)
                    if cached_res is not _CACHE_MISSING and isinstance(cached_res, dict):
                        domain_results[d] = dict(cached_res)
                    else:
                        domains_to_process.append(d)

                if domains_to_process:
                    print(f"\r⏳ Chunk {chunk_index} | Rows: {total_rows_processed} | New Domains: {len(domains_to_process)}...", end='')
                    tasks = [asyncio.create_task(self.process_domain_pipeline(d)) for d in domains_to_process]

                    completed_in_chunk = 0
                    total_in_chunk = len(tasks)
                    for coro in asyncio.as_completed(tasks):
                        res = await coro
                        DOMAIN_RESULT_CACHE.set(res["domain"], dict(res))
                        domain_results[res["domain"]] = res

                        completed_in_chunk += 1
                        if completed_in_chunk % 50 == 0 or completed_in_chunk == total_in_chunk:
                            print(f"\r⏳ Chunk {chunk_index} | Rows: {total_rows_processed} | Domains: {completed_in_chunk}/{total_in_chunk} ({(completed_in_chunk/total_in_chunk)*100:.1f}%)", end='')
                else:
                    print(f"\r⏳ Chunk {chunk_index} | Rows: {total_rows_processed} | All domains cached...", end='')

                chunk_index += 1

            cohort_summary = self.finalize_domain_results(domain_results)

            with open(domain_output_csv, 'w', newline='', encoding='utf-8') as f_domain:
                domain_writer = csv.DictWriter(f_domain, fieldnames=fieldnames_domain, extrasaction='ignore')
                domain_writer.writeheader()
                for domain in sorted(domain_results):
                    domain_writer.writerow(domain_results[domain])

            # Re-open input and write final email-level CSV with enriched domain signals
            with open(email_output_csv, 'w', newline='', encoding='utf-8') as f_email:
                email_writer = csv.writer(f_email)
                f_in_re = open(input_file, 'r', newline='', encoding='utf-8-sig', errors='replace')
                try:
                    if file_type == 'csv':
                        email_writer.writerow((header or []) + fieldnames_domain + fieldnames_email_flags)
                        reader_re = csv.reader(f_in_re)
                        _ = next(reader_re, None)
                    else:
                        email_writer.writerow(["email"] + fieldnames_domain + fieldnames_email_flags)
                        reader_re = f_in_re

                    if skip_rows > 0:
                        for _ in range(skip_rows):
                            try:
                                next(reader_re)
                            except StopIteration:
                                break

                    for row in reader_re:
                        if file_type == 'csv':
                            entry = row[email_column] if len(row) > email_column else ""
                            out_row = list(row)
                        else:
                            entry = row.strip() if isinstance(row, str) else ""
                            out_row = [entry]

                        if entry:
                            d = self.extract_domain(entry)
                            res = domain_results.get(d) if d else None
                            if res:
                                out_row.extend([res.get(k, "") for k in fieldnames_domain])
                            else:
                                out_row.extend([""] * len(fieldnames_domain))

                            email_flags = self.assess_email_flags(
                                entry, row if file_type == 'csv' else [],
                                header if file_type == 'csv' else [],
                                engagement_col, opens_col, clicks_col,
                                res
                            )
                            out_row.extend([email_flags.get(k, "") for k in fieldnames_email_flags])
                        else:
                            out_row.extend([""] * len(fieldnames_domain))
                            out_row.extend([""] * len(fieldnames_email_flags))

                        email_writer.writerow(out_row)
                finally:
                    f_in_re.close()

            self.write_review_outputs(domain_results, review_output_csv, cluster_output_csv, cohort_output_json, cohort_summary)
            self.write_history(domain_results)

            print("\n")
            print("\n🎉 Analysis Complete!")
            if rows_skipped > 0:
                print(f"   ⏩ Rows skipped:         {rows_skipped}")
            print(f"   ✅ Total rows processed: {total_rows_processed}")
            print(f"   📄 Domain-level results saved to: {domain_output_csv}")
            print(f"   📄 Email-level results saved to:  {email_output_csv}")
            print(f"   📄 Review queue saved to:         {review_output_csv}")
            print(f"   📄 Cluster summary saved to:      {cluster_output_csv}")
            print(f"   📄 Cohort summary saved to:       {cohort_output_json}")
            print(f"   Cache stats: {self.cache_hits} hits, {self.cache_misses} misses")
        finally:
            if f_in:
                f_in.close()
            await self.cleanup()


# --------------------------------------------------------
# Library API
# --------------------------------------------------------

async def check_async(
    emails,
    *,
    timeout: Optional[float] = None,
    check_website: bool = CHECK_WEBSITE,
    whois: bool = False,
    catch_all: bool = False,
    history: bool = False,
    dns_qps: float = DNS_QPS,
    dns_concurrency: int = DNS_CONCURRENCY,
) -> List[dict]:
    """Check one or more addresses or domains and return a list of dicts.

    One dict per entry, in the order given, with "email" plus the same columns
    as the email-level CSV (FIELDNAMES_DOMAIN + FIELDNAMES_EMAIL_FLAGS). The
    verdict is in row["status"]: Valid, Suspicious, Parked, Disposable, Trap,
    Suppressed, Invalid or Unknown; row["reason"] says why.

    timeout: seconds allowed for the whole call. Anything unfinished comes back
        as status "Unknown". Set this when calling inside a web request.
    check_website: False skips the website fetch (DNS signals only, faster).
    history: True reads and writes the local run-history database. Off by
        default so a web process does not write to the package directory.

    Domain results are kept in memory for the life of the process; call
    clear_cache() to drop them.
    """
    if isinstance(emails, str):
        emails = [emails]
    analyzer = EmailDomainAnalyzer(
        enable_catch_all=catch_all,
        check_website=check_website,
        enable_whois=whois,
        dns_concurrency=dns_concurrency,
        dns_qps=dns_qps,
        enable_history=history,
    )
    return await analyzer.check_entries(list(emails), timeout=timeout)


def check(emails, **options) -> List[dict]:
    """Blocking version of check_async(); takes the same options.

        import MXray
        for row in MXray.check(["person@example.com"], timeout=5):
            if row["status"] == "Valid":
                ...
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(check_async(emails, **options))
    raise RuntimeError(
        "MXray.check() cannot run inside an active event loop; "
        "use 'await MXray.check_async(...)' there instead."
    )


def clear_cache() -> None:
    """Drop every in-memory DNS, website, WHOIS and domain result."""
    for cache in (DNS_CACHE, WEBSITE_CACHE, DOMAIN_RESULT_CACHE, WHOIS_CACHE):
        cache.cache.clear()


# --------------------------------------------------------
# Main
# --------------------------------------------------------

def main():
    try:
        print("==== Email Domain Analyzer (high-performance) ====")
        print("MX / A / SPF / DMARC + scoring + optional website/catch-all checks")

        parser = argparse.ArgumentParser(
            description="Analyze email domains for deliverability and spam-trap risk."
        )
        parser.add_argument("input_file", help="Path to input file")
        parser.add_argument(
            "file_type",
            nargs="?",
            choices=["txt", "csv"],
            help="Input type. Defaults from file extension."
        )
        parser.add_argument(
            "skip_rows",
            nargs="?",
            type=int,
            default=0,
            help="Number of data rows to skip for resume runs"
        )
        parser.add_argument(
            "--catch-all",
            action="store_true",
            dest="enable_catch_all",
            help="Enable low-volume SMTP catch-all probing against MX hosts"
        )
        parser.add_argument(
            "--dns-only",
            action="store_true",
            help="Disable website checks and only use DNS and optional SMTP signals"
        )
        parser.add_argument(
            "--whois",
            action="store_true",
            help="Enable WHOIS / registry-age enrichment for organizational domains"
        )
        parser.add_argument(
            "--no-history",
            action="store_true",
            help="Disable reading and writing local domain run history"
        )
        parser.add_argument(
            "--column",
            dest="email_column_name",
            help="CSV column name to analyze, e.g. recipient or recipientDomain"
        )
        parser.add_argument(
            "--dns-qps",
            type=float,
            default=DNS_QPS,
            help=f"Max DNS queries per second (default {DNS_QPS}; 0 = unlimited). "
                 "Raise only on a network that can take it; high rates can knock over a home router."
        )
        parser.add_argument(
            "--dns-concurrency",
            type=int,
            default=DNS_CONCURRENCY,
            help=f"Max concurrent DNS queries (default {DNS_CONCURRENCY})"
        )
        args = parser.parse_args()

        input_file = args.input_file
        file_type = args.file_type if args.file_type else ('csv' if input_file.lower().endswith('.csv') else 'txt')
        skip_rows = args.skip_rows
        email_column = 0

        analyzer = EmailDomainAnalyzer(
            enable_catch_all=args.enable_catch_all,
            check_website=not args.dns_only,
            enable_whois=args.whois,
            dns_concurrency=args.dns_concurrency,
            dns_qps=args.dns_qps,
            enable_history=not args.no_history,
        )

        output_csv = analyzer.generate_output_filename(input_file)
        if skip_rows > 0:
            stem, ext = os.path.splitext(output_csv)
            output_csv = f"{stem}_resumed_{skip_rows}{ext}"

        paths = analyzer._derive_output_paths(output_csv)
        print(f"\nAnalysis outputs:")
        print(f"  Domain CSV: {paths['domain']}")
        print(f"  Email CSV:  {paths['email']}")
        print(f"Website checks: {'off' if args.dns_only else 'on'}")
        print(f"Catch-all probing: {'on' if args.enable_catch_all else 'off'}")
        print(f"WHOIS enrichment: {'on' if args.whois else 'off'}")
        print(f"History tracking: {'off' if args.no_history else 'on'}")
        print(f"DNS throttle: {args.dns_qps:g} queries/sec, {args.dns_concurrency} concurrent")

        start = time.time()

        # Python 3.8+ for asyncio fix on Windows, though script assumes Unix/generic mostly
        if sys.platform == 'win32':
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

        asyncio.run(analyzer.process_entries_async(
            input_file,
            file_type,
            email_column,
            output_csv,
            skip_rows=skip_rows,
            email_column_name=args.email_column_name,
        ))

        elapsed = time.time() - start

        print(f"\nCompleted in {elapsed:.2f} seconds")
        print(f"Results saved to '{paths['domain']}' and '{paths['email']}'")

    except KeyboardInterrupt:
        print("\nInterrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"Error: {e}")
        logging.error(f"Application error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
