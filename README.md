# MXray.py

High-performance async email domain analyzer for deliverability diagnostics. Processes email lists or domain lists at scale, producing enriched CSVs with DNS records, MX provider classification, website status, spam trap detection, optional catch-all probing, domain risk scoring, and per-address risk flags.

## What It Does

Given an input file of email addresses or domains, the tool runs a full diagnostic pipeline on every unique domain:

1. **DNS lookups** — MX, A, NS, SPF, and DMARC (with cascading organizational domain fallback)
2. **MX provider classification** — Maps MX records to 70+ known providers and infrastructure rules (Google, Microsoft, Yahoo, Proofpoint, Mimecast, Barracuda, Amazon SES, trap networks, etc.)
3. **Website check** — HTTP fetch (with HTTPS fallback) for parking page detection, SEO spam/gambling detection, and hacked medical site identification
4. **Spam trap detection** — Matches MX records against known trap infrastructure (Erinn network, emaildbox.pro, catchservers, park-mx.above.com, inbound-mx, etc.). A trap MX outranks parking signals.
5. **Disposable email detection** — Identifies disposable/throwaway MX providers and shared rotating disposable MX IPs (Mailinator, Guerrilla Mail, TempMail, etc.)
6. **Parked domain detection** — Via MX patterns, NS patterns, and HTTP content analysis
7. **Typo detection** — Damerau-Levenshtein distance-1 matching against the MAGY 2025 canonical consumer domain list (Gmail, Outlook, Yahoo, iCloud, and ~300 regional variants), including cross-TLD typos like `gmail.con` and `gmail.cm`
8. **Null MX detection** — Flags RFC 7505 null MX records (domains that explicitly reject all mail)
9. **Optional catch-all probing** — With `--catch-all`, performs a low-volume SMTP `RCPT TO` probe against MX hosts and labels domains as `accept_all`, `rejects_random`, `inconclusive`, or `skipped`
10. **Risk scoring** — Produces domain-level and email-level risk scores and levels (`Low`, `Medium`, `High`, `Critical`) based on combined signals
11. **MX intelligence** — Maps MX hosts to provider, infrastructure family, risk tier, and signal flags using [`mx_rules.json`](mx_rules.json)
12. **Optional WHOIS enrichment** — With `--whois`, fetches organizational-domain registration age via port-43 WHOIS with automatic RDAP fallback (`rdap.org`)
13. **Cohort and cluster analysis** — Detects typo-heavy cohorts, risky infrastructure clusters, and repeated suspicious MX families across a client list
14. **Overrides and history** — Supports local allowlist/known-bad overrides and maintains a local SQLite per-domain history index for change detection

At the email level, it also flags:

- **Role accounts** — info@, admin@, postmaster@, sales@, etc.
- **Disposamail candidate pattern** — Exactly 10 ASCII-alphanumeric local-part characters containing 5–7 letters and 3–5 digits in any order, paired with a short `.com` domain not on the exact provider-exclusion list
- **Four-word research pattern** — Four nonempty ASCII-alphabetic, hyphen-separated local-part tokens within the 64-character mailbox limit, recorded separately without adding risk points
- **Engagement risk** — If engagement columns are present in the CSV, flags never-engaged, 12+ month stale, and 18+ month recycled trap risk addresses

## Requirements

- Python 3.8+
- `dnspython` (async DNS resolution)
- `aiohttp` (async HTTP)

```bash
pip install -r requirements.txt
```

Or install directly from GitHub, which adds an `mxray` command taking the same arguments as `python3 MXray.py`:

```bash
pip install git+https://github.com/tom-sather/MXray
mxray domains.txt
```

## Usage

```bash
# Basic — text file with one domain or email per line
python3 MXray.py domains.txt

# CSV with auto-detected email column
python3 MXray.py subscribers.csv csv

# CSV with an explicit email or domain column
python3 MXray.py subscribers.csv csv --column recipientDomain

# Resume a large run from row 150000
python3 MXray.py subscribers.csv csv 150000

# Add low-volume SMTP catch-all probing
python3 MXray.py subscribers.csv csv --catch-all

# DNS-only run (skip website fetches)
python3 MXray.py subscribers.csv csv --dns-only

# Add WHOIS / domain-age enrichment
python3 MXray.py subscribers.csv csv --whois
```

### Use from Python

`MXray.check()` runs the same analysis without reading or writing files and returns a list of dicts, one per entry, in the order given.

```python
import MXray

rows = MXray.check(["person@example.com", "info@example.org"], timeout=5)

for row in rows:
    if row["status"] == "Valid" and row["risk_level"] in ("Low", "Medium"):
        ...  # carry on
    else:
        ...  # row["reason"] and row["risk_factors"] say why
```

Each dict has `email` (the entry as given) followed by every column of the email-level CSV described under [Output](#output).

Check `risk_level` as well as `status`. `status` describes the domain's mail setup plus your own suppression lists (a listed domain reads `Suppressed`, never `Valid`). Other signals, such as a typo of a consumer domain that is not on a list, show up only in `risk_level` and `risk_factors`.

| Option | Default | Meaning |
|--------|---------|---------|
| `timeout` | none | Seconds allowed for the whole call. Domains not finished in time come back with `status` `Unknown` and are checked again on the next call. Set this whenever a person is waiting on the result. |
| `check_website` | `True` | `False` skips the website fetch (same as `--dns-only`); faster, fewer signals. |
| `whois` | `False` | Domain-age lookup (same as `--whois`). |
| `catch_all` | `False` | SMTP catch-all probe (same as `--catch-all`). |
| `history` | `False` | Read and write the local run-history database. |
| `dns_qps`, `dns_concurrency` | CLI defaults | DNS throttle. |

Notes:

- An entry with no usable domain comes back with `status` `Invalid` and no lookups made.
- A lookup that fails or times out returns `Unknown` rather than raising. Decide what `Unknown` means for you; for a signup form, letting the person through and rechecking later is the safe choice.
- Domain results stay in memory for the life of the process, so repeat checks of common domains are instant. Call `MXray.clear_cache()` to drop them.
- Inside async code, use `await MXray.check_async(...)`; it takes the same options.
- Column names are stable. New columns may be added at the end.

### Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `input_file` | Yes | — | Path to input file |
| `file_type` | No | Auto-detected from extension | `txt` (one entry per line) or `csv` |
| `skip_rows` | No | `0` | Number of data rows to skip (for resuming interrupted runs) |

### Flags

| Flag | Description |
|------|-------------|
| `--catch-all` | Enable low-volume SMTP catch-all probing against MX hosts |
| `--dns-only` | Skip website checks and only use DNS plus optional SMTP probing |
| `--whois` | Enable WHOIS / registry-age enrichment for organizational domains |
| `--no-history` | Disable reading and writing local domain run history |
| `--column NAME` | Analyze the named CSV column instead of auto-detecting it |
| `--dns-qps N` | Max DNS queries per second, retries included (default `100`, `0` = unlimited) |
| `--dns-concurrency N` | Max concurrent DNS queries (default `50`) |

### Input Formats

**Text file** — One email address or bare domain per line:
```
user@example.com
anotherdomain.org
someone@healthcare.edu
```

**CSV file** — Supports UTF-8 (including Excel UTF-8 BOM) CSVs and auto-detects the email or domain column from common recipient headers and up to the first 20 data rows. Use `--column NAME` when an export contains multiple address-like columns. It also auto-detects engagement columns (`time since last engagement`, `opens`, `clicks`) if present.

## Output

The tool produces two CSV files per run:

### Domain-level CSV (`*_domain_analysis_*.csv`)

One row per unique domain with fields:

| Field | Description |
|-------|-------------|
| `domain` | The domain analyzed |
| `has_mx` | Whether valid MX records exist |
| `has_a` | Whether A records exist |
| `has_spf` | Whether an SPF record exists |
| `has_dmarc` | Whether a DMARC record exists (checked at domain and org domain) |
| `mx_category` | Provider classification (Google, Microsoft, Yahoo, Proofpoint, etc.) |
| `mx_provider` | Specific named provider or infrastructure label |
| `mx_family` | Normalized infrastructure family / parent domain for the MX |
| `mx_risk_tier` | MX risk tier such as `low`, `contextual`, `elevated`, or `high` |
| `mx_signal_flags` | Pipe-delimited MX flags such as `forwarding`, `routing`, `shared-hosting`, or `known-bad` |
| `website_status` | `live`, `parked`, `spam`, `dead`, `error`, `skipped`, or `unknown` |
| `website_details` | Detail string (HTTP status, parking phrase, spam type) |
| `redirect_url` | Final URL after redirects |
| `catch_all_status` | `accept_all`, `rejects_random`, `inconclusive`, or `skipped` |
| `catch_all_details` | Catch-all probe detail string |
| `is_disposable_mx` | MX matches a known disposable email provider |
| `is_trap_mx` | MX matches known spam trap infrastructure |
| `possible_typo_of` | If within 1 edit of a MAGY domain, shows the canonical match |
| `domain_age` | Human-readable domain age string |
| `domain_created_at` | Parsed creation date in `YYYY-MM-DD` when available |
| `domain_age_days` | Parsed age in days when available |
| `whois_status` | `ok`, `skipped`, `unsupported`, `unparsed`, or `error` |
| `whois_details` | WHOIS lookup detail string |
| `override_status` | `allowlisted`, `known_bad`, or blank |
| `override_reason` | Explanation of the override source |
| `cluster_family` | Cluster key used for MX-family grouping |
| `cluster_size` | Number of domains in the MX-family cluster |
| `cluster_risky_domains` | Number of risky domains in the cluster |
| `cluster_risky_ratio` | Risky-domain ratio within the cluster |
| `cluster_flag` | Cluster label such as `risky-cluster` |
| `cohort_total_domains` | Number of unique domains in the run |
| `cohort_typo_ratio` | Portion of domains flagged as typo domains |
| `cohort_risky_cluster_ratio` | Portion of domains in risky MX clusters |
| `cohort_typo_anomaly` | Whether the run crossed the cohort typo threshold |
| `cohort_risky_cluster_anomaly` | Whether the run crossed the risky-cluster threshold |
| `historical_seen_before` | Whether the domain existed in the local history file |
| `historical_last_risk_level` | Previous risk level from history |
| `historical_last_risk_score` | Previous risk score from history |
| `historical_status_changed` | Whether status or risk level changed since history; reported as context without adding risk points |
| `status` | Final classification: `Valid`, `Invalid`, `Parked`, `Trap`, `Disposable`, `Suspicious`, `Suppressed`, `Unknown`. `Suppressed` means the domain is in `domain_known_bad.csv` or `domain_suppressions.csv` and its DNS would otherwise have read `Valid` or `Unknown` |
| `reason` | Human-readable explanation of the status |
| `risk_score` | Domain spam-trap / deliverability risk score from 0-100 |
| `risk_level` | `Low`, `Medium`, `High`, or `Critical` |
| `risk_factors` | Pipe-delimited explanation of signals that contributed to the score |

### Email-level CSV (`*_email_analysis_*.csv`)

One row per input row. Preserves all original columns and appends the domain-level fields plus:

| Field | Description |
|-------|-------------|
| `is_role_account` | Local part matches a known role account (info, admin, postmaster, etc.) |
| `is_disposamail_pattern` | `Candidate` when the LHS plus short `.com` structural pattern matches and the domain is not on the exact provider-exclusion list; otherwise `False`; no score impact |
| `engagement_risk` | Risk flag based on engagement data (if columns are present) |
| `email_risk_score` | Combined mailbox-level risk score from 0-100 |
| `email_risk_level` | `Low`, `Medium`, `High`, or `Critical` |
| `email_risk_factors` | Pipe-delimited explanation of the email-level score |
| `is_four_word_pattern` | Four nonempty ASCII-alphabetic, hyphen-separated local-part tokens; syntax-only research flag with no score impact |

## Configuration

Tunable constants at the top of the script:

| Constant | Default | Description |
|----------|---------|-------------|
| `DNS_CONCURRENCY` | 50 | Max concurrent DNS queries (override with `--dns-concurrency`) |
| `DNS_QPS` | 100 | Max DNS queries per second, retries included (override with `--dns-qps`, 0 = unlimited) |
| `HTTP_CONCURRENCY` | 40 | Max concurrent HTTP requests |
| `SMTP_CONCURRENCY` | 20 | Max concurrent SMTP catch-all probes |
| `WHOIS_CONCURRENCY` | 20 | Max concurrent WHOIS lookups |
| `QUERY_TIMEOUT` | 5s | DNS query timeout |
| `CONN_TIMEOUT` | 5s | HTTP connection timeout |
| `SMTP_TIMEOUT` | 8s | SMTP connection / response timeout |
| `WHOIS_TIMEOUT` | 8s | WHOIS connection / response timeout |
| `MAX_HTML_SIZE` | 128 KB | Max HTML bytes read per website check |
| `CHECK_WEBSITE` | `True` | Set to `False` for DNS-only runs (much faster) |
| `DISPOSAMAIL_RHS_MAX_LABEL_LENGTH` | `12` | Provisional maximum length for the candidate pattern's `.com` domain label |

DNS resolution uses Google (8.8.8.8), Cloudflare (1.1.1.1), and Quad9 (9.9.9.9) public resolvers by default.

### Address-pattern interpretation

These address-shape fields are heuristics for review and measurement. They do not prove that an address is disposable or a spam trap, and they are not standalone suppression instructions.

- `Candidate` means the currently machine-testable structural pieces matched; it is not a confidence claim about mailbox ownership.
- The LHS rule interprets “5–7 letters, 3–5 numbers” as character counts in any order. Confirm whether Spamhaus instead meant an alphabetic block followed by a numeric block.
- Listed consumer-provider domains are excluded by exact domain membership; this list is not exhaustive. A custom domain is not excluded merely because it uses Google or Microsoft MX infrastructure.
- The 12-character RHS limit is provisional. The code does not attempt to label a domain as linguistic "nonsense" without a validated model or examples.
- The four-word flag currently tests the LHS independently; it does not inherit the first pattern's `.com` or consumer-provider conditions unless further examples support that relationship.
- Both address patterns are intentionally unscored while evidence is collected. Corroborate them with acquisition, confirmation, complaint, bounce, engagement, domain, and cluster evidence before acting.
- Compatibility note: `is_disposamail_pattern` now emits `Candidate`/`False`; the former `Strong`/`Weak` values represented broader, unsupported behavior and are no longer emitted. The new four-word field is appended after the pre-existing email-level columns.

## MX Rules

MX intelligence is driven by [`mx_rules.json`](mx_rules.json). Each rule can define:

- `name`
- `family`
- `category`
- `risk_tier`
- `risk_weight`
- `flags`
- `patterns`

That lets you tune suspicious provider heuristics without editing Python. Patterns match on DNS label boundaries (with optional single-label `*` wildcards such as `inbound-smtp.*.amazonaws.com`), and `Trap Network`, `Disposable`, and `Parking` categories flow directly into domain status classification.

## Performance

The tool is designed for large list processing (100K–1M+ rows). Key design choices:

- **Fully async** — DNS and HTTP run concurrently via `asyncio` with semaphore- and QPS-controlled concurrency
- **Domain-level deduplication** — Each unique domain is processed once, then cached and mapped back to all rows
- **O(1) LRU caching** — `OrderedDict`-backed caches for DNS (100K capacity, including negative TXT results), website (50K), WHOIS (100K), and domain analysis results (500K)
- **Chunked streaming** — Processes input in 50K-row chunks to bound memory usage
- **Resolver recycling** — Resets the `dnspython` async resolver cleanly between chunks
- **Lazy SQLite history** — Queries only domains seen in the current run instead of loading the entire history file into memory
- **Second-pass scoring** — Unique domains are processed first, then overrides, cohort/cluster, and history signals are applied before final CSV export

History changes are informational because a change may be an improvement or a deterioration. A domain whose previous recorded level was `High` or `Critical` retains a small historical-risk weight, but the change itself does not raise the score.

## Catch-All Notes

Catch-all probing is off by default. It opens an SMTP session against the highest-priority MX hosts (sorted by RFC 5321 preference), sends `EHLO` / `HELO`, `MAIL FROM`, and one random `RCPT TO`, then stops before `DATA`.

- Treat `accept_all` as a strong risk signal, not proof of a spam trap
- Treat `rejects_random` as helpful but not definitive
- Treat `inconclusive` as normal on some providers, especially from residential IPs or rate-limited networks
- Use the feature carefully on large lists; some providers tarpit or throttle SMTP probes

## WHOIS Notes

WHOIS enrichment is off by default. It queries the organizational domain, resolves and caches the TLD's WHOIS server from IANA, parses the creation date in UTC (using Verisign's `domain <name>` syntax where required), and falls back to RDAP (`rdap.org`) when port-43 WHOIS is unavailable or unparsed.

- Treat WHOIS age as a helpful extra signal, not a required one
- Some TLDs do not expose a parseable creation date
- Some registries rate-limit or block repeated lookups
- `unparsed` and `unsupported` are normal outcomes on part of the domain universe

## Overrides And Tuning

Local override files:

- [`domain_allowlist.csv`](domain_allowlist.csv)
- [`domain_known_bad.csv`](domain_known_bad.csv)
- [`domain_suppressions.csv`](domain_suppressions.csv)

Use them for:

- Domains that look suspicious but are legitimate for your clients (`domain_allowlist.csv` always takes precedence)
- Confirmed spam-trap or known-bad domains (`domain_known_bad.csv`) and bulk suppression exports (`domain_suppressions.csv`; canonical MAGY consumer mailbox domains are automatically protected from bulk suppression matches)
- Quick tuning without changing Python code

## Additional Outputs

Each run also writes:

- `*_review_queue_*.csv` — Domains that are high risk, critical, overridden, or cluster-flagged
- `*_cluster_summary_*.csv` — MX-family cluster rollup
- `*_cohort_summary_*.json` — Run-level anomaly summary
- `mxray_history.sqlite` — Local SQLite history index (migrated automatically from legacy `mxray_history.jsonl` if present) used for fast per-domain change detection without loading the full history into memory

## Running Tests

```bash
python3 -m unittest discover -v
```

## Repo Layout

Primary project files live at the repo root.

- `MXray.py` — main analyzer
- `README.md` — current documentation
- `mx_rules.json` — MX provider/risk rules
- `domain_allowlist.csv` / `domain_known_bad.csv` / `domain_suppressions.csv` — local tuning inputs
- `pyproject.toml` — packaging, so the repo installs with `pip`
- `test_mxray_columns.py` / `test_mxray_patterns.py` / `test_mxray_fixes.py` / `test_mxray_check.py` — unit test suite

Older prototype scripts and historical docs are kept in [`legacy/`](legacy).
