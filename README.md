# FOEP: Forensic Open-Source Evidence Pipeline

[![Conference](https://img.shields.io/badge/IEEE-ICACT%202026-00629B.svg)](https://doi.org/10.1109/ICACT70625.2026.11748875)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

Official implementation of **"FOEP: Open-Source Intelligence to Digital Evidence Forensic Pipeline"**, published at the *2026 IEEE 3rd International Conference on Advanced Computing Technologies (ICACT 2026)*.

FOEP is a modular digital forensics and OSINT framework that combines a **Director-Agent asynchronous orchestration engine**, a **strict Pydantic evidence schema**, a **source-aware decay-and-boost credibility scoring engine**, and **Regional Threat Masking** over a **weighted Neo4j knowledge graph** to produce reproducible, court-ready investigative reports with chain-of-custody tracking and PII redaction.

---

## Citation

If you use FOEP in your research or work, please cite the paper:

```bibtex
@inproceedings{kumar2026foep,
  title     = {FOEP: Open-Source Intelligence to Digital Evidence Forensic Pipeline},
  author    = {Kumar, Bathina Bharath and Subha, K. J.},
  booktitle = {2026 International Conference on Advanced Computing Technologies (ICACT)},
  year      = {2026},
  pages     = {1--5},
  publisher = {IEEE},
  doi       = {10.1109/ICACT70625.2026.11748875},
  note      = {ISBN: 979-8-3195-0552-1}
}
```

**Authors:**
- **Bathina Bharath Kumar** — Department of Networking and Communications, School of Computing, SRM Institute of Science and Technology, Kattankulathur – 603203, Tamil Nadu, India (`bharathkumarbathina06@gmail.com`)
- **Subha K J\*** *(Corresponding Author)* — Department of Networking and Communications, School of Computing, SRM Institute of Science and Technology, Kattankulathur – 603203, Tamil Nadu, India (`subhak5@srmist.edu.in`)

---

## Research Motivation & Key Contributions

Manual OSINT workflows suffer from schema drift, slow sequential collection, and correlation failures across disparate tools. Existing automated frameworks (*Search-to-Report* and *Script-to-Forensics*) frequently mix unrelated indicators across concurrent investigations, causing **attribute leakage**.

FOEP addresses three core requirements of digital forensic investigations:
1. **Entity Consistency** — Targets (IPs, domains, emails, hashes, handles) retain deterministic identities and attributes across sources and time.
2. **Narrative and Spatial Coherence** — Observations are linked into weighted relationships that expose coherent threat infrastructure.
3. **Multi-Source Disentanglement** — Unrelated indicators and cross-case artifacts are isolated rather than merged globally.

### Core Technical Contributions
- **Director-Agent Architecture (`src/foep/core/director.py`)**: Dispatches independent OSINT collectors concurrently using `asyncio`, bounded concurrency, per-task timeouts, daemon-thread isolation for synchronous collectors, and fault isolation so a slow or failing source never stalls the pipeline.
- **Unified Pydantic Evidence Schema (`src/foep/normalize/schema.py`)**: Immutable (`frozen=True`), strictly validated `Evidence` records enforcing `evidence_id` (`source::key`), `entity_type`, `entity_value`, `observation_type`, `source`, `credibility_score` (0–100), `metadata`, and optional SHA-256 hashes.
- **Source-Aware Decay-and-Boost Credibility Engine (`src/foep/credibility/scorer.py`)**:
  ```text
  Score = Base(source) + Corroboration + ThreatBoost - AgePenalty - ConflictPenalty
  ```
  - **Corroboration Boost**: `+5` per additional independent source within the same case (capped at `+20`).
  - **Threat Boost**: Rewards indicators tied to known malware families (`+15`, e.g., Emotet, Cobalt Strike), C2 infrastructure (`+15`), and high-severity CVEs (`+10`, CVSS ≥ 7.0), capped at `+25`. Administrative keys (e.g., `case_id`) are excluded to prevent false-positive boosts.
  - **Age Decay Penalty**: `-2` points per day for evidence **older than 30 days** (`age_grace_days=30`, capped at `-30`).
  - **Conflict Penalty**: `-15` when sources strongly disagree on credibility or conflict with forensic artifacts.
  - Clamped to `[10, 100]`, with every adjustment term recorded in `metadata["credibility_adjustments"]`.
- **Regional Threat Masking & Weighted Knowledge Graph (`src/foep/correlate/masking.py`, `src/foep/correlate/graph_db.py`)**:
  - Enforces strict cross-case isolation (`case_id` mismatch → `effective_weight = 0.0`, `case_isolated = True`).
  - Computes BFS hop distance from `--focus` entities (including subdomain and parent–child extraction links).
  - Keeps high-confidence in-region evidence `active` while attenuating low-confidence or distant nodes (`faded` / `masked`) for auditability without deleting data.
  - Computes normalized edge weights (`0.0–1.0`) for Neo4j `:LINKED_TO` relationships (`weight`, `effective_weight`, `mask_status`, `corroboration_count`, `threat_boost`, `case_id`).

---

## System Architecture

```mermaid
flowchart TB
    A["CLI Orchestrator (foep)"] --> B["Stage 1: Evidence Ingestion Engine<br/>(FOEPDirector + asyncio, 15+ OSINT & Forensic Sources)"]
    B --> C["Pydantic Evidence Schema<br/>(Validation, Immutability, Deterministic IDs)"]
    C --> D["Stage 2: Correlation & Credibility Engine<br/>(EntityExtractor, EntityLinker, Decay-and-Boost Scorer)"]
    D --> E["Regional Threat Masking<br/>(Case Isolation, Hop Distance, Weight Attenuation)"]
    E --> F["Stage 3a: Weighted Neo4j Knowledge Graph<br/>(Optional Persistence & Cypher Queries)"]
    E --> G["Stage 3b: Forensic Reporting<br/>(PII Redaction, SHA-256 Chain of Custody, HTML/PDF)"]
```

---

## Installation

Core installation uses lightweight pure-Python packages only (no Docker, Neo4j, or GTK required):

```bash
git clone https://github.com/BharathKumar19406/FOEP.git
cd FOEP
pip install -e .
```

### Optional Extras
Install additional capabilities only when needed:

```bash
pip install -e ".[graph]"      # Neo4j weighted knowledge graph driver
pip install -e ".[pdf]"        # WeasyPrint PDF export (requires GTK/Pango system libraries)
pip install -e ".[forensics]"  # dfVFS & Volatility 3 disk/memory forensics
pip install -e ".[dashboard]"  # Streamlit dashboard
pip install -e ".[all]"        # All optional dependencies
pip install -e ".[dev]"        # Testing & developer tools
```

### API Keys (Optional)
`config/config.yaml` ships with empty credential fields. Free/public collectors (DNS, IPGeolocation, GitHub public profiles, GitLab public search, Archive.org, URLScan public, OTX public, mock HIBP) work without keys. Provide authenticated keys via environment variables:

```bash
export VIRUSTOTAL_API_KEY="..."
export SHODAN_API_KEY="..."
export OTX_API_KEY="..."
export ABUSEIPDB_API_KEY="..."
export CENSYS_API_ID="..."
export CENSYS_API_SECRET="..."
export URLSCAN_API_KEY="..."
export GITHUB_API_TOKEN="..."
export TWITTER_BEARER_TOKEN="..."
export HIBP_API_KEY="..."
export NEO4J_URI="bolt://localhost:7687"
export NEO4J_USERNAME="neo4j"
export NEO4J_PASSWORD="..."
```

---

## Usage

### Unified End-to-End Command
```bash
foep run \
  --case-id SUNBURST-2020 \
  --log solarwinds_dns.log \
  --domain avsvmcloud.com \
  --focus avsvmcloud.com \
  --output-dir reports/
```

*(If `foep` is not on your `PATH`, invoke `python -m scripts.foep_cli` with the same arguments.)*

Outputs generated in `reports/`:
- `foep_report_<CASE_ID>.html` — forensic report with redacted PII, credibility context, and custody details
- `evidence_<CASE_ID>.json` — normalized, scored, and masked `Evidence` records
- `custody_<CASE_ID>.json` — SHA-256 chain-of-custody manifest

### Stage-by-Stage Commands
```bash
# Phase 1: Concurrent Ingestion
foep ingest --domain avsvmcloud.com --social github:trailofbits --case-id CASE-01 --output evidence.json

# Phase 2: Correlation, Decay-and-Boost Scoring, & Regional Threat Masking
foep correlate --input evidence.json --output correlated.json --case-id CASE-01 --focus avsvmcloud.com

# Standalone Regional Threat Masking
foep mask --input correlated.json --output masked.json --case-id CASE-01 --focus avsvmcloud.com --max-hops 2

# Phase 3: Forensic Report Generation (HTML or PDF)
foep report --input correlated.json --output reports/ --case-id CASE-01 --format html
```

### Supported CLI Flags (`foep run` / `foep ingest`)
- **Forensic sources:** `--disk`, `--memory`, `--log`, `--log-dir`
- **OSINT & Threat Intelligence:** `--domain`, `--social`, `--twitter`, `--linkedin`, `--breach`, `--code`, `--vt-hash`, `--otx-ip`, `--otx-domain`, `--otx-hash`, `--abuseipdb`, `--shodan-ip`, `--censys-ip`, `--censys-cert`, `--urlscan-url`, `--urlscan-domain`, `--dumpstar-email`, `--dumpstar-username`, `--dumpstar-phone`, `--archive-org`
- **Orchestration & Masking:** `--max-concurrency`, `--focus`, `--confidence-threshold`, `--fade-factor`, `--max-hops`, `--no-masking`

---

## Real-World Case Walkthrough: SolarWinds SUNBURST (Dec 2020)

Given a server DNS log containing a public CISA/FireEye indicator (`avsvmcloud.com` subdomain + SHA-256 hash `019085a76ba7110fff2e2705d22f87b6c59b1f7e034079a40552b968a3562a67`) alongside benign browser traffic (`fonts.googleapis.com`), FOEP executes the complete investigation in one command:

```text
2020-12-13T08:15:22Z host=orion-srv-01 query=7c3a.appsync-api.us-east-1.avsvmcloud.com src=10.0.12.44 dll=SolarWinds.Orion.Core.BusinessLayer.dll sha256=019085a76ba7110fff2e2705d22f87b6c59b1f7e034079a40552b968a3562a67 note="SUNBURST C2 beacon"
2020-12-13T09:02:10Z host=workstation-07 user=jsmith query=fonts.googleapis.com src=10.0.12.88 note="Normal browser traffic"
```

Observed results against live public infrastructure:
- `dns::avsvmcloud.com` resolved live to **`20.140.0.1`** (`Microsoft Corporation`, United States — the sinkhole IP) and was corroborated by `archiveorg` (`70 → 80`, `+10` corroboration).
- **Regional Threat Masking** (`--focus avsvmcloud.com`):
  - **Active (`11` items):** SUNBURST beacon log (`+15` `c2_infrastructure` boost, `dist=1`), subdomain `7c3a.appsync-api.us-east-1.avsvmcloud.com` (`dist=0`), CISA SHA-256 hash (`dist=2`), infected host `10.0.12.44` (`dist=2`), `avsvmcloud.com` (`dist=0`), sinkhole `20.140.0.1` (`dist=1–2`).
  - **Masked (`3` noise items):** `workstation-07` log, `fonts.googleapis.com`, and `10.0.12.88` (`dist=None`, `weight=0.06`).
  - **Isolated (`2` cross-case items):** Indicators belonging to a separate `case_id` sharing `avsvmcloud.com` (`effective_weight=0.00`).

---

## Live Verification Snapshot (Public No-Key Sources)

| Target | Collector | Live Output |
|---|---|---|
| `avsvmcloud.com` | `domains` (`dns` + `ipgeolocation`) | Resolved to `20.140.0.1` (`Microsoft Corporation`, US) |
| `185.220.101.132` | `ipgeolocation` + `otx` | `Stiftung Erneuerbare Freiheit` (DE); `pulse_count: 50` |
| `trailofbits` | `social.github` | `22` items (`302` public repos, `3545` followers, public contact) |
| `https://www.cisa.gov` | `archiveorg` | Wayback snapshot record retrieved |
| `solarwinds.com` | `urlscan` | Domain scan record retrieved |
| `CVE-2021-44228` | `code_repos` (GitLab public) | Matched `innovision-public/log4j-shell-poc` |

---

## Paper Evaluation Summary

As reported in the IEEE ICACT 2026 paper across **50 real-world forensic scenarios** (Corporate Threat Intelligence: 15, Social Media Impersonation: 12, Domain Squatting: 10, Breach Response: 8, Malicious Infrastructure: 5):

| Metric | Manual Baseline | FOEP | Improvement |
|---|---:|---:|---|
| Average Collection Time | 28.7 min | 4.2 min | 85.4% reduction |
| Report Generation Time | 45.0 min | 1.8 min | 96.0% reduction |
| Total Investigation Time | 73.7 min | 6.0 min | 87.0%–98.7% reduction |

| Indicator Category | Detection Rate | Avg. Confidence |
|---|---:|---:|
| Emotet C2 IPs | 100% | 95.2 |
| Malware Hashes | 100% | 97.8 |
| Exposed Services (Shodan) | 96% | 82.4 |
| Phishing Domains | 92% | 88.7 |

**Credibility Scoring Validation:** 89% agreement within ±10 points, MAE `6.3` (100-point scale), Pearson `r = 0.91`.

---

## Repository Structure

```text
FOEP/
├── config/config.yaml            # Pipeline, credibility, masking, and redaction config
├── scripts/
│   ├── foep_cli.py               # Unified CLI (run | ingest | correlate | mask | report)
│   ├── foep_ingest.py            # Concurrent OSINT & forensic ingestion CLI
│   ├── foep_correlate.py         # Correlation, scoring, & masking CLI
│   ├── foep_report.py            # HTML/PDF forensic report CLI
│   └── threat_detection_demo.py  # Threat detection & verdict pipeline script
├── src/foep/
│   ├── core/                     # config.py, director.py (asyncio), pipeline.py
│   ├── normalize/                # schema.py (Pydantic), hash_utils.py, transformer.py
│   ├── ingest/                   # forensic/ (disk, memory, logs) & osint/ (14 collectors)
│   ├── correlate/                # extractor.py, linker.py, masking.py, graph_db.py
│   ├── credibility/              # sources.py, scorer.py (decay-and-boost)
│   ├── threat/                   # threat_schema.py, parsers, detectors, verdict templates
│   └── report/                   # redactor.py, custody.py, generator.py, templates/
├── dashboard/                    # Optional Streamlit monitoring dashboard
└── tests/                        # Unit and integration test suites
```

---

## Testing

```bash
pytest tests/unit/test_resume_features.py tests/unit/test_normalize.py -v
```

---

## Ethics, Privacy & License

FOEP is intended strictly for authorized digital forensics, incident response, threat intelligence, and academic research. Automated PII redaction aligns with GDPR and CCPA/CPRA evidence-handling principles. All API credentials should be supplied via environment variables rather than committed to configuration files.

Released under the MIT License.
