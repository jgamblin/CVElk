# CVElk - Vulnerability Intelligence Platform

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Elasticsearch 9.5](https://img.shields.io/badge/Elasticsearch-9.5-005571.svg)](https://www.elastic.co/)

A modern vulnerability intelligence platform that aggregates CVE data from multiple authoritative sources into Elasticsearch with a Kibana dashboard. **Auto-updates every 15 minutes** to keep your data fresh.

![CVElk Dashboard](https://raw.githubusercontent.com/jgamblin/CVElk/main/Images/Dashboard.png)

## ✨ Features

- **387,000+ CVEs** available from the CVE List V5 repository
- **Auto-Updating** - Watch mode syncs every 15 minutes automatically
- **19-Panel Kibana Dashboard** with real-time vulnerability intelligence
- **4 Data Sources** - CVE List V5, NVD, EPSS, and CISA KEV
- **Simple Setup** - 4 commands to get running
- **Modern Python CLI** - Beautiful interface with rich output

## 🚀 Quick Start

```bash
# 1. Configure and start secure Elasticsearch and Kibana
cp docker/.env.example docker/.env
# Edit docker/.env and set strong passwords and a 32+ character encryption key.
cd docker && docker compose up -d && cd ..

# Point the CLI at the same settings and trust the stack's self-signed CA
ln -s docker/.env .env
docker cp cvelk-es01:/usr/share/elasticsearch/config/certs/ca/ca.crt docker/certs/ca.crt

# 2. Install the CLI and sync CVE data (the first run downloads every NVD record; later runs fetch only changes)
pip install .
cvelk sync

# 3. Set up the dashboard
cvelk setup

# 4. Open the dashboard
open http://localhost:5601/app/dashboards#/view/cvelk-main-dashboard
```

### 🔄 Auto-Update Mode

Keep your CVE data fresh with automatic updates:

```bash
# Start watching for updates (every 15 minutes)
cvelk watch

# Custom interval (every 5 minutes)
cvelk watch --interval 5

# Skip NVD enrichment
cvelk watch --skip-nvd
```

The watch mode runs continuously and, after the first successful run, processes
only CVEs whose CVE List V5 or NVD record changed. NVD enrichment is on by
default: unless `cvelk sync` already built the local NVD cache (see below), the
first update downloads every NVD record into it; later updates fetch only NVD
changes.

To run watch mode in Docker next to the stack, start the Compose `watch`
profile. It pulls the CVElk image from the GitHub Container Registry
(`ghcr.io/jgamblin/cvelk`), imports the Kibana dashboard once
(`kibana-setup`), and runs watch mode with its data in a Docker volume,
restarting with the stack:

```bash
cd docker && docker compose --profile watch up -d && cd ..
docker logs -f cvelk-watch
```

The stack runs the `2.0` tag, which moves to each 2.0.x patch release; run
`docker compose --profile watch pull` in `docker/` to update, then `up -d` again.
Set `CVELK_IMAGE` in `docker/.env` to pin a release such as
`ghcr.io/jgamblin/cvelk:2.0.0` or to run a local build. The development stack
in `docker-compose.dev.yml` builds the image from source instead.

Set `WATCH_INTERVAL` (minutes) in `docker/.env` to change the interval. The first
update clones the CVE List V5 repository and downloads all of NVD, so expect it
to take about half an hour without an NVD API key. To re-import the dashboard later,
run `docker compose run --rm kibana-setup` in `docker/`.

The image's health check reports the watch container as unhealthy when an
update stops making progress for 30 minutes, when no update starts within the
interval plus 5 minutes, or after three failed updates in a row
(`docker ps` shows the status). Containers running other commands always pass.

## 📊 Data Sources

CVElk aggregates vulnerability data from four authoritative sources:

| Source | Description | Records | Update Frequency |
|--------|-------------|---------|------------------|
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Official CVE Project repository - primary source for CVE records | ~387,000 CVEs | **Every 7 minutes** |
| [NVD](https://nvd.nist.gov/) | NIST National Vulnerability Database - CVSS scores, CWEs, references | ~320,000 CVEs | Real-time API |
| [EPSS](https://www.first.org/epss/) | Exploit Prediction Scoring System - probability of exploitation | ~430,000 scores | **Daily** |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known Exploited Vulnerabilities - actively exploited CVEs | ~1,700 CVEs | As needed |

> **Note**: The CVE List V5 is the authoritative source maintained by the CVE Project and updates every 7 minutes. CVElk's `watch` command syncs every 15 minutes by default to capture all updates.

### Data Enrichment

Each CVE record is enriched with:

- **CVSS Scores** - Base scores from CVSS v2.0, v3.0, v3.1, and v4.0
- **Severity Levels** - Critical, High, Medium, Low based on CVSS
- **CWE Mappings** - Common Weakness Enumeration classifications
- **EPSS Score** - Probability of exploitation in the next 30 days
- **KEV Status** - Whether the CVE is in CISA's Known Exploited Vulnerabilities catalog
- **KEV Details** - Date added, ransomware usage, required action deadline
- **SSVC Decisions** - CISA's Exploitation (none, poc, active), Automatable (yes, no) and Technical Impact (partial, total) assessments from its ADP container, indexed as `ssvcExploitation`, `ssvcAutomatable` and `ssvcTechnicalImpact`
- **Attack Vectors** - Network, Adjacent, Local, Physical
- **Vulnerability Status** - Published, Modified, Analyzed, Rejected

## 📈 Dashboard Panels

The CVElk dashboard provides comprehensive vulnerability intelligence:

| Panel | Description |
|-------|-------------|
| **Total CVEs** | Total count of indexed vulnerabilities |
| **Critical** | CVEs with CVSS score ≥ 9.0 |
| **High** | CVEs with CVSS score 7.0-8.9 |
| **Medium** | CVEs with CVSS score 4.0-6.9 |
| **In CISA KEV** | Known exploited vulnerabilities |
| **High EPSS (>75)** | CVEs with >75% exploitation probability |
| **CVEs Over Time** | Stacked bar chart by severity over time |
| **Severity Distribution** | Donut chart breakdown |
| **Top Weakness Types (CWE)** | Most common vulnerability categories |
| **Top CNA Publishers** | Most active CVE Numbering Authorities |
| **CVSS Version Distribution** | Breakdown of v2.0/v3.0/v3.1/v4.0 |
| **Attack Vector** | Network vs Local vs Adjacent vs Physical |
| **EPSS Score Distribution** | Histogram of exploitation probabilities |
| **KEV Cumulative Growth** | Area chart of KEV additions over time |
| **CVSS Score Distribution** | Histogram of base scores |
| **Vulnerability Status** | Published, Modified, Analyzed breakdown |
| **SSVC Exploitation** | Table of CVEs by CISA's assessment: none, proof of concept, or active exploitation |
| **SSVC Automatable** | Whether exploitation can be automated |
| **SSVC Technical Impact** | Partial or total control of the affected system |

## 📖 CLI Commands

```bash
# Full sync from all sources (recommended for initial setup)
cvelk sync

# Watch mode - auto-update every 15 minutes
cvelk watch

# Watch with custom interval
cvelk watch --interval 5      # Every 5 minutes
cvelk watch --interval 30     # Every 30 minutes

# Sync specific years only
cvelk sync --years 2024 --years 2023

# Process only CVE files changed since the last successful V5 sync
cvelk sync-v5 --incremental

# Skip NVD enrichment (much faster)
cvelk sync --skip-nvd

# Refresh NVD data only: re-index CVEs whose NVD record changed since the last update
cvelk sync-nvd
cvelk sync-nvd --days 30      # Also re-check NVD changes from the last 30 days
cvelk sync-nvd --full         # Re-download all of NVD and re-index every CVE

# Skip EPSS or KEV enrichment
cvelk sync --skip-epss --skip-kev

# Set up Kibana dashboard
cvelk setup

# Show statistics
cvelk stats

# Search for CVEs
cvelk search "log4j"
cvelk search CVE-2021-44228

# Show configuration
cvelk config
```

## ⚙️ Configuration

Configure via environment variables or a `.env` file in the directory you run
`cvelk` from. Environment variables take precedence over `.env`. For the secure
Docker deployment, copy `docker/.env.example` to `docker/.env`, set the required
passwords and `ENCRYPTION_KEY`, and symlink it to `.env` so the CLI uses the same
values. The development Compose file does not require credentials and is intended
for local testing only.

| Variable | Description | Default |
|----------|-------------|---------|
| `ELASTICSEARCH_HOST` | Elasticsearch URL | `http://localhost:9200` |
| `KIBANA_HOST` | Kibana URL | `http://localhost:5601` |
| `KIBANA_PUBLIC_URL` | Kibana URL for the dashboard link `cvelk setup` prints, when `KIBANA_HOST` only works inside a container network | `KIBANA_HOST` |
| `NVD_API_KEY` | NVD API key (higher NVD rate limit) | - |
| `NVD_TIMEOUT` | Seconds to wait for one NVD API page | `60` |
| `NVD_MAX_RETRIES` | Attempts per NVD API page before giving up | `8` |
| `DATA_DIR` | Where the CVE List V5 clone, NVD cache and sync state live | `./data` |
| `LOG_LEVEL` | Logging level (`DEBUG` adds one line per indexed batch; `--verbose` also sets `DEBUG`) | `INFO` |

### NVD API Key (Recommended)

Get a free API key for substantially faster NVD fetching:

1. Visit [NVD API Key Request](https://nvd.nist.gov/developers/request-an-api-key)
2. Set `NVD_API_KEY=your-key` in your environment

Without key: 5 requests/30 seconds | With key: 50 requests/30 seconds

### NVD Cache

NVD records are kept in `nvd-cache.sqlite3` in the data directory. The first
NVD-enriched sync downloads every record; if it is interrupted, the next sync
continues where it stopped. Later syncs ask NVD only for records modified since
the previous sync, then re-index those CVEs. `cvelk sync-nvd` does the same
without the rest of a sync, rebuilding each changed CVE from its CVE List V5
record so V5 fields such as SSVC are kept. Rate-limit responses (HTTP 403 and
429) and server errors are retried with backoff. Run `cvelk sync-nvd --full` to
force a complete re-download.

EPSS values stored in Elasticsearch use percentages from `0` to `100`.
For example, `75` means a 75% exploitation probability.

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Data Sources                             │
├─────────────────┬─────────────────┬───────────────┬─────────────┤
│  CVE List V5    │    NVD API      │    EPSS       │  CISA KEV   │
│   (Primary)     │  (Enrichment)   │   (Scores)    │  (Exploited)│
│  ~387K CVEs     │  ~387K CVEs     │  ~369K scores │  ~1.7K CVEs │
└────────┬────────┴────────┬────────┴───────┬───────┴──────┬──────┘
         │                 │                │              │
         └─────────────────┴────────────────┴──────────────┘
                                   │
                            ┌──────▼──────┐
                            │   CVElk     │
                            │  (Python)   │
                            └──────┬──────┘
                                   │
                      ┌────────────▼────────────┐
                      │     Elasticsearch       │
                      │          9.6.0          │
                      │      CVE documents      │
                      │     updated by sync     │
                      └────────────┬────────────┘
                                   │
                      ┌────────────▼────────────┐
                      │        Kibana           │
                      │          9.6.0          │
                      │    19-Panel Dashboard   │
                      └─────────────────────────┘
```

## 🧪 Development

```bash
# Clone and install
git clone https://github.com/jgamblin/CVElk.git
cd CVElk
pip install -e ".[dev]"

# Development commands
make lint        # Run linter
make test        # Run tests
make format      # Format code
make type-check  # Type checking

# Integration tests against a running stack (defaults to the dev stack on
# localhost; each run uses its own index and Kibana space and removes them)
make test-integration
```

## 📜 License

MIT License - see [LICENSE](https://github.com/jgamblin/CVElk/blob/main/LICENSE) for details.

## 👤 Author

**Jerry Gamblin** - [@jgamblin](https://twitter.com/jgamblin)

## 🙏 Acknowledgments

- [CVE Project](https://github.com/CVEProject/cvelistV5) - Authoritative CVE repository
- [NIST NVD](https://nvd.nist.gov/) - National Vulnerability Database
- [FIRST.org EPSS](https://www.first.org/epss/) - Exploit Prediction Scoring
- [CISA](https://www.cisa.gov/) - Known Exploited Vulnerabilities catalog
- [Elastic](https://www.elastic.co/) - Elasticsearch and Kibana
