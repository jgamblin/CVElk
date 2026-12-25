# Changelog

All notable changes to CVElk will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Compose Uses the Published Image** - The `watch` and `kibana-setup` services in `docker/docker-compose.yml` pull `ghcr.io/jgamblin/cvelk:2.0` instead of building the image from source. Set `CVELK_IMAGE` in `docker/.env` to pin a release or run a local build. `docker-compose.dev.yml` still builds from source.

## [2.0.0] - 2026-12-24

First tagged release of the v2 rewrite. If you ran CVElk from `main` before this release: re-run `cvelk sync` and `cvelk setup` to pick up the new fields and dashboard panels, rename `KIBANA_PASSWORD` to `KIBANA_SYSTEM_PASSWORD` in `docker/.env` for the secure Compose stack, and note that `watch` now includes NVD enrichment by default.

### Added
- **CVE List V5 Source** - CVEs come from the CVEProject/cvelistV5 repository, the authoritative CVE source, with NVD, EPSS, KEV and SSVC data merged in
- **NVD 2.0 API Support** - Complete migration from deprecated NVD 1.1 feeds to NVD 2.0 REST API
- **CISA KEV Integration** - Automatic enrichment with Known Exploited Vulnerabilities data
- **CVSS v4.0 Support** - Parse and store CVSS 4.0 scores alongside v3.x and v2.0
- **Modern CLI** - New command-line interface built with Typer and Rich
- **Async Architecture** - Asynchronous HTTP clients for improved performance
- **Pydantic Models** - Type-safe data validation throughout
- **Rate Limiting** - Automatic rate limiting with NVD API key support
- **Retry Logic** - Exponential backoff for transient failures
- **Docker Security** - Production-ready Docker setup with TLS and authentication
- **CI/CD Pipeline** - GitHub Actions for unit tests, integration tests against Elasticsearch and Kibana, security scanning, and releases
- **Release Packages** - Releases ship as a multi-architecture Docker image on GHCR (`ghcr.io/jgamblin/cvelk`), with the wheel and sdist attached to the GitHub release. CVElk is not published to PyPI; install the CLI from a clone with `pip install .`.
- **NVD Cache** - NVD records are kept in `nvd-cache.sqlite3` in the data directory. The first NVD-enriched sync downloads every record and resumes where it stopped if interrupted; later syncs fetch only records modified since the previous one and re-index those CVEs. `sync` and `watch` no longer re-download all of NVD or hold it in memory, and watch mode stays incremental with NVD enabled.
- **Watch Service in Docker Compose** - Both Compose files have an opt-in `watch` profile (`docker compose --profile watch up -d`) that imports the Kibana dashboard once (`kibana-setup`) and runs `cvelk watch` next to the stack, with its data in a Docker volume. `WATCH_INTERVAL` sets the interval in minutes.
- **`KIBANA_PUBLIC_URL`** - Sets the Kibana address in the dashboard link `cvelk setup` prints, for when `KIBANA_HOST` is only reachable inside a container network. The Compose `kibana-setup` service uses it to print a `localhost` link instead of the internal service name.
- **Watch Health Check** - The Docker image's health check now reports a watch container as unhealthy when an update stops making progress, no update starts on schedule, or three updates in a row fail. It used to pass whenever Python could import CVElk.
- **SSVC Fields** - CISA's SSVC decision points from the CVE List V5 ADP container are indexed as `ssvcExploitation` (none, poc, active), `ssvcAutomatable` (yes, no) and `ssvcTechnicalImpact` (partial, total), with `ssvcRole`, `ssvcVersion` and `ssvcTimestamp`. CISA's decision is preferred when a CNA also publishes one. The dashboard gains three SSVC panels and `cvelk search` shows the exploitation status. Re-run `cvelk sync` (or `cvelk sync-v5`) to fill the fields on existing documents, and `cvelk setup` to import the new panels.
- **Mapping Updates for Existing Indexes** - Syncs add fields introduced since an index was created to its mapping, so new fields get their intended types instead of dynamic `text` mappings.

### Changed
- **Project Structure** - Reorganized as proper Python package with `src/` layout
- **Dependencies** - Updated all dependencies to latest versions
- **Configuration** - Environment-based configuration with Pydantic Settings
- **NVD in Watch Mode** - `cvelk watch` now includes NVD enrichment by default; use `--skip-nvd` to turn it off. Updates fetch only NVD changes, so this costs one or two NVD requests per update once the NVD cache exists.
- **`sync-nvd` Uses the NVD Cache** - `cvelk sync-nvd` updates the NVD cache and re-indexes the CVEs whose NVD record changed since the last update, instead of the last 7 days. `--days N` also re-checks changes from the last N days, and `--full` re-downloads all of NVD and re-indexes every CVE. It needs the CVE List V5 repository, which it clones or updates.
- **NVD Scores** - NVD's own (Primary) CVSS scores and CWE are preferred over the CNA's (Secondary) ones when NVD lists both.
- **NVD Retries** - HTTP 403 rate-limit responses are retried, and each page gets up to `NVD_MAX_RETRIES` attempts (default 8) with longer backoff. The default `NVD_TIMEOUT` is now 60 seconds.
- **Elastic Stack 9.6.0** - Updated Elasticsearch and Kibana development and production deployments, and the integration tests in CI.
- **Quieter Sync Logs** - The two log lines per indexed batch (about 900 in a full sync) are now debug messages, and output without a terminal no longer starts with a spinner character. Failed documents are still logged as warnings.
- **Python 3.15 Image** - The Docker image runs on Python 3.15, and CI tests Python 3.11 through 3.14.
- **NVD Rate Limits** - Configured rate limits now control the NVD client, with API-key defaults preserved.
- **Incremental V5 Sync** - Watch mode can process only CVE files changed since the last successful repository sync.
- **EPSS Feed Host** - The default `EPSS_URL` is now `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, where the FIRST EPSS daily feed is published. The old `epss.cyentia.com` address only redirects there. Set `EPSS_URL` yourself only if you mirror the feed.
- **EPSS Units** - Dashboard thresholds and documentation now use the stored 0-100 percentage scale.
- **Dashboard Refresh** - Kibana 9 severity-aware palettes and priority-risk filtering improve analyst triage.
- **Unscored CVEs** - CVEs without a CVSS score are indexed with a null `baseScore` and `baseSeverity` instead of `0.0`/`NONE`, and the `cvssVersion` runtime field reports them as `Unscored`. Re-run `cvelk sync` to update existing documents.
- **Shared Sync Pipeline** - `sync`, `sync-v5`, `sync-nvd` and `watch` use one pipeline that indexes in batches. `sync-nvd` no longer holds every CVE in memory and gains `--batch-size`.
- **Kibana System Password** - The secure Compose stack now reads `KIBANA_SYSTEM_PASSWORD` for the `kibana_system` user, so `KIBANA_PASSWORD` is free for the CLI's own Kibana login. Rename the variable in an existing `docker/.env`.

### Fixed
- **Incremental Syncs After an Index Reset** - If the Elasticsearch index was deleted or the stack was reset while CVElk's data directory was kept, `watch`, `sync-v5 --incremental` and `sync-nvd` re-indexed only recent changes and left the index nearly empty. They now load every CVE when the index is empty.
- **`sync-nvd` Erasing V5 Data** - `sync-nvd` indexed bare NVD records over complete documents, which wiped SSVC fields, CVSS scores only the CNA provides, and the CNA's description. It now rebuilds each CVE from its CVE List V5 record with NVD data merged in, the same way `sync` does.
- **`LOG_LEVEL` Ignored** - The `LOG_LEVEL` setting from `.env.example` had no effect; it now sets the log level (`--verbose` still forces `DEBUG`).
- **Dev Stack Kibana Health** - The development Compose file marked Kibana healthy while it still answered "not ready"; it now waits until Kibana serves the app.
- **Watch Logs in Containers** - Without a terminal, watch mode no longer redraws its countdown every second, which wrote about 900 updates to the container log between syncs.
- **`cvelk setup` in Other Kibana Spaces** - Setup failed with a data view conflict when `KIBANA_SPACE_ID` named a space other than the default one and the default space already had the dashboard, because Kibana requires these IDs to be unique across spaces. Other spaces now get their own data view and dashboard IDs (`cves-data-view-<space>`, `cvelk-main-dashboard-<space>`); the default space keeps the existing IDs.
- **Deleted V5 Records Left in the Index** - When an incremental sync saw a deleted record and a new, similar one, git reported them as a rename, so the deleted CVE was never removed from the index. Changes are now listed without rename detection.
- **`sync-nvd --days` Over 120** - Longer ranges are split into the 120-day windows the NVD API accepts instead of failing.
- **Slow V5 Updates After Downtime** - Shallow clones now fetch only the newest commit. `git pull` downloaded every commit since the last update, which took over 10 minutes after two months without syncing. The last synced commit is pinned with a git ref so incremental diffs keep working.
- **`.env` Loading** - Prefixed settings such as `ELASTICSEARCH_HOST` in `.env` were ignored; only the `ELASTICSEARCH__HOST` form worked.
- **Docker Sync** - The image now includes `git`, which the CVE List V5 sync needs.
- **Stale EPSS/KEV in Watch Mode** - Incremental syncs now re-apply EPSS scores and KEV status to unchanged CVEs once per new feed release, and clear KEV fields for CVEs removed from the catalog.
- **Rejected CVEs** - Rejected CVEs, and records deleted from the CVE List V5 repository, are removed from the index.
- **EPSS Score Date** - The score date in the EPSS feed header is parsed again.
- **NVD CWE Placeholders** - `NVD-CWE-Other` and `NVD-CWE-noinfo` are kept as-is instead of becoming `CWE-NVD-CWE-Other`.
- **Sync Results Visible Immediately** - Syncs refresh the index when they finish, so `cvelk stats` and searches see the new documents without waiting for the 30-second refresh interval.
- **`cvelk stats` Before First Sync** - Explains that the index does not exist yet instead of printing a raw 404.
- **Example Configuration** - `docker/.env.example` now works for both Compose and the CLI (HTTP Kibana URL, CA certificate path).

### Removed
- **NVD 1.1 Feeds** - Removed deprecated JSON feed support (EOL December 2023)
- **Legacy Script** - Replaced `CVElk.sh` with proper Python CLI
- **Unused Code** - The standalone `setup_dashboard.py` script, the unused dashboard copy in the Docker image, the programmatic dashboard fallback in `KibanaService`, and the unused `parse_cve_v5_record` parser. `cvelk setup` now requires the dashboard NDJSON file.
- **Root `docker-compose.yml`** - It ran Elasticsearch 8.17, which the 9.x client cannot connect to. Use `docker/docker-compose.yml` or `docker/docker-compose.dev.yml`.
- **Unused Dependencies** - `pandas`, `Pillow`, `fonttools` and `requests` (and their stub packages).

## [1.0.0] - 2022-10-28

### Added
- Initial release
- NVD 1.1 JSON feed support
- EPSS score enrichment
- Basic Kibana dashboard
- Docker Compose deployment

---

[Unreleased]: https://github.com/jgamblin/CVElk/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/jgamblin/CVElk/compare/3e226c99d05fa97a9b1340c3ad667cd317a9d353...v2.0.0
[1.0.0]: https://github.com/jgamblin/CVElk/tree/3e226c99d05fa97a9b1340c3ad667cd317a9d353
