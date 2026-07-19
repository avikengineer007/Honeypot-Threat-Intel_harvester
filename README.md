# Honeypot + Threat Intel Harvester

A lightweight SSH/HTTP honeypot that captures real-world attacker interactions, automatically extracts structured IOCs, classifies attacker TTPs, and exposes them as a queryable threat-intel feed — with an optional integration hook into [Sentrywatch](../sentrywatch/)'s IP reputation system.

---

## Architecture

```
 ┌────────────────────┐   ┌─────────────────────┐
 │  SSH Honeypot       │   │  HTTP Honeypot        │
 │  (simulated shell,  │   │  (bait endpoints,     │
 │   no real exec)     │   │   common CVE paths)   │
 └────────┬───────────┘   └──────────┬────────────┘
          │                           │
          └───────────┬───────────────┘
                      ▼
           ┌──────────────────────┐
           │   Session Store       │
           │   (SQLite, raw logs)  │
           └──────────┬───────────┘
                      ▼
           ┌──────────────────────┐
           │   IOC Extractor       │
           │   (deterministic      │
           │    regex/parsers)     │
           └──────────┬───────────┘
                      ▼
           ┌──────────────────────┐
           │   TTP Classifier      │◄── Claude (advisory only,
           │   (rule-first)        │    unclassified residue)
           └──────────┬───────────┘
                      ▼
           ┌──────────────────────┐
           │  Threat-Intel Store   │
           │  (IOCs + TTP labels)  │
           └────────┬─────────────┘
          ┌─────────┴──────────┐
          ▼                    ▼
 ┌─────────────────┐  ┌──────────────────┐
 │  Export          │  │  Sentrywatch Hook │
 │  (JSON/CSV/STIX) │  │  (off by default) │
 └─────────────────┘  └──────────────────┘
          │
          ▼
 ┌─────────────────┐
 │  Terminal UI     │
 │  (rich-based)    │
 └─────────────────┘
```

---

## Containment-First Design

> **This is the most important section.** Running a honeypot that can be pivoted into a real foothold is worse than running nothing at all.

Every design decision starts with the question: *what happens if an attacker sends us something unexpected?*

### Zero Real Execution
The SSH honeypot presents a convincing fake shell — an attacker can type `ls`, `cat /etc/passwd`, `wget http://...` — but **no command is ever passed to the host OS**. The `_execute_fake_cmd()` dispatcher is a pure Python dict lookup with hardcoded string responses. There is no `os.system()`, no `subprocess`, no `eval()`. The `SandboxGuard.assert_zero_host_exec()` method exists specifically to document and verify this invariant in tests.

### Input Sanitization at the Boundary
All attacker input passes through `SandboxGuard.sanitize_input()` before being stored:
- ANSI escape sequences stripped (prevents terminal injection in the TUI)
- Non-printable bytes filtered (only standard whitespace + ASCII 32–126 stored)
- Input is capped to safe lengths before persistence

### Rate Limiting
`SandboxGuard.is_rate_limited()` enforces a sliding-window connection limit per IP (default: 50 connections / 60 seconds). Attackers cannot exhaust threads or fill the database at unbounded rates.

### Audit Completeness
Every session, IOC extraction, classification, and export event is written to a **SHA-256 hash-chained audit log**. The chain is verifiable with `python main.py audit-verify`. Tampering with any stored event breaks the chain.

### Containment Tests
`tests/test_isolation.py` explicitly fires common command-injection and container-escape payloads at `_execute_fake_cmd()` and asserts they return safe strings — never triggering real host execution.

---

## Deterministic Rules vs. LLM Advisory

The classifier follows the same philosophy as Sentrywatch's Decision Engine: **deterministic rules always run first; the LLM only touches what the rules can't explain.**

| TTP Category | Detection Logic |
|---|---|
| `credential_stuffing` | ≥3 distinct AUTH_ATTEMPT events |
| `known_cve_probe` | Request path/payload matches CVE signature library |
| `web_shell_attempt` | POST/PUT + executable payload signatures (`eval(`, `base64_decode`, etc.) |
| `recon_scan` | Known scanner User-Agents (nmap, masscan, nikto, zgrab…) |
| **`unclassified`** | Doesn't match any rule → Claude advisory second-pass |

The `unclassified` category is a **deliberate design choice**. It's more correct to admit a session is ambiguous than to force it into a category. Claude's output for these sessions is:
- Clearly marked `method: llm_advisory` (italic/dim in the TUI — never looks like a rule result)
- Stored with `confidence: low/medium/high` from the LLM's own self-assessment
- Never treated as authoritative for the Sentrywatch push threshold calculation

---

## Sentrywatch Integration

The optional Sentrywatch hook writes high-severity IPs into Sentrywatch's `ip_reputation` table as **pre-seeded negative reputation entries**. Key design properties:

1. **Off by default** — `sentrywatch_hook_enabled = False` in config. No data crosses the boundary without operator intent.
2. **Threshold-gated** — only IPs above `sentrywatch_severity_threshold` (default: 70/100) are pushed.
3. **Data only, no decisions** — the hook writes a reputation score. It never calls Sentrywatch's Decision Engine or triggers a block directly. Sentrywatch's own deterministic logic still governs whether an IP is blocked.
4. **Audited** — every push is logged in the hash-chained audit log with the IP, score, and target DB path.

This preserves the principle that **no automated system trusts another automated system to trigger enforcement** — data flows between them, but enforcement authority stays singular and deterministic.

---

## Quick Start

### Install
```bash
pip install -r requirements.txt
```

### Run (with Terminal UI)
```bash
python main.py run
```
Starts SSH honeypot on `:2222` and HTTP honeypot on `:8080`. Press **1–6** to switch views, **q** to quit.

### Run headless (no TUI)
```bash
python main.py run --no-tui
```

### Query captured data
```bash
# List top attacker IPs
python main.py query

# Look up a specific IP
python main.py query --ip 192.168.1.100
```

### Export threat-intel feed
```bash
# JSON feed (default)
python main.py export --format json --output feed.json

# CSV
python main.py export --format csv --output feed.csv

# STIX 2.1-lite bundle
python main.py export --format stix --output feed.stix.json
```

### Verify audit log integrity
```bash
python main.py audit-verify
# → [OK] Audit log hash-chain VALIDATED (N events verified intact).
```

### Push high-severity IPs to Sentrywatch
```bash
# Must enable hook in config first
python main.py sentrywatch-push
```

### Show active config
```bash
python main.py config
```

---

## Configuration

All configuration lives in [`config.py`](config.py) as a Pydantic model with environment variable override support.

| Setting | Default | Description |
|---|---|---|
| `ssh_host` / `ssh_port` | `0.0.0.0:2222` | SSH honeypot bind address |
| `http_host` / `http_port` | `0.0.0.0:8080` | HTTP honeypot bind address |
| `ssh_banner` | OpenSSH 8.9p1 | SSH version string presented to scanners |
| `ssh_hostname` | `prod-db-master-01` | Hostname shown in fake shell prompt |
| `http_server_header` | nginx/1.18.0 | Server header in HTTP responses |
| `bait_endpoints` | 12 common paths | CVE/CMS paths that attract probes |
| `cve_signatures` | 8 CVE patterns | Deterministic CVE detection rules |
| `sentrywatch_hook_enabled` | `False` | Must be explicitly enabled |
| `sentrywatch_severity_threshold` | `70` | Score threshold for Sentrywatch push |
| `anthropic_api_key` | `$ANTHROPIC_API_KEY` | Claude API key (optional) |

---

## Terminal UI Views

| Key | View | Description |
|---|---|---|
| `1` | **Live Dashboard** | Real-time session feed, top IPs, service status bar |
| `2` | **Session Detail** | Full transcript, IOCs, TTP classification for most recent session |
| `3` | **Threat-Intel Browser** | IP summary table + IOC artifact feed |
| `4` | **TTP Breakdown** | Aggregate TTP distribution with ASCII bar chart |
| `5` | **Audit Log** | Hash-chain verification status + event table |
| `6` | **Config** | Active configuration and bait endpoint list (read-only) |

LLM-advisory classified sessions always appear in **dim italic yellow** to distinguish them from bold green deterministic-rule results.

---

## Running Tests

```bash
pytest tests/ -v
```

Test coverage includes:
- `test_isolation.py` — containment: command-injection payloads against the fake shell, ANSI sanitization
- `test_ioc_ttp.py` — all four deterministic TTP rules (credential stuffing, CVE probe, web shell, recon scan) + IOC extraction
- `test_severity.py` — scoring formula boundary cases, TTP danger ordering, caps, diminishing returns
- `test_export_audit.py` — STIX/CSV export validation, Sentrywatch DB integration, hash-chain tamper detection

---

## Database Schema

SQLite database at `data/honeypot.db` with five tables: `sessions`, `iocs`, `ttp_classifications`, `ip_intel_summary`, `audit_log`. See [TRD §5](../docs/) for full schema.

---

## Project Structure

```
Honeypot+Threat Intel Harvester/
├── main.py                    # CLI entry point (run / query / export / audit-verify)
├── config.py                  # Pydantic config model
├── requirements.txt
├── conftest.py                # pytest sys.path setup
├── core/
│   ├── models.py              # Pydantic data models & enums
│   ├── database.py            # SQLite CRUD layer (DatabaseManager)
│   ├── audit.py               # SHA-256 hash-chained audit logger
│   └── isolation.py           # SandboxGuard (rate limiting, input sanitization)
├── services/
│   ├── manager.py             # HoneypotManager (starts/stops both services)
│   ├── ssh_honeypot.py        # Paramiko-based SSH honeypot with fake shell
│   └── http_honeypot.py       # aiohttp-based HTTP honeypot with bait endpoints
├── analytics/
│   ├── ioc_extractor.py       # Regex-based IOC extraction
│   ├── ttp_classifier.py      # Rule-first classifier with Claude fallback
│   └── severity.py            # Deterministic 0-100 severity score calculator
├── feed/
│   ├── exporter.py            # JSON / CSV / STIX-lite export
│   └── sentrywatch.py         # Optional push to Sentrywatch ip_reputation
├── ui/
│   ├── app.py                 # HoneypotTUIApp (Rich Live + keyboard navigation)
│   └── views/
│       ├── live_dashboard.py  # View 1: real-time session + IP feed
│       ├── session_detail.py  # View 2: full session deep-dive
│       ├── intel_browser.py   # View 3: IP summary + IOC artifact table
│       ├── ttp_breakdown.py   # View 4: TTP distribution metrics
│       ├── audit_viewer.py    # View 5: audit log + chain verification
│       └── config_view.py     # View 6: read-only config display
├── tests/
│   ├── test_isolation.py
│   ├── test_ioc_ttp.py
│   ├── test_severity.py
│   └── test_export_audit.py
└── data/
    └── honeypot.db            # SQLite store (auto-created on first run)
```
