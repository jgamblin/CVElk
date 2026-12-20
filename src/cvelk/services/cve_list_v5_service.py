"""CVE List V5 service for fetching CVE data from the official CVE repository.

This service clones/updates the CVE List V5 repository and parses CVE JSON 5.x records.
The repository is the authoritative source for CVE data, updated every 7 minutes.

Repository: https://github.com/CVEProject/cvelistV5
Documentation: https://github.com/CVEProject/cve-schema
"""

import json
import subprocess
from collections.abc import Generator, Iterable
from pathlib import Path
from typing import Any

from loguru import logger

from cvelk.config import Settings
from cvelk.models.cve import CVE
from cvelk.utils.sync_state import SyncState

# Git ref that keeps the last synced commit from being garbage collected
SYNC_REF = "refs/cvelk/last-sync"


class CVEListV5Service:
    """Service for fetching and parsing CVE data from CVE List V5 repository.

    The CVE List V5 repository contains all CVE records in JSON 5.x format.
    Records may have:
    - CNA container (CVE Numbering Authority) - primary CVE info
    - ADP containers (Authorized Data Publishers) - enrichment data
      - CISA-ADP: SSVC scores, KEV data, vulnrichment (CVSS, CWE, CPE)
      - CVE Program Container: Additional references
    """

    def __init__(self, settings: Settings):
        """Initialize CVE List V5 service.

        Args:
            settings: Application settings.
        """
        self.settings = settings
        self.repo_path = settings.cve_list_v5.local_path
        self.repo_url = settings.cve_list_v5.repo_url
        self.use_shallow = settings.cve_list_v5.use_shallow_clone
        self.years_filter = settings.cve_list_v5.years
        self.state = SyncState(settings.data_dir / "cvelist-v5-sync.json")

    def clone_or_update(self) -> bool:
        """Clone the CVE List V5 repository or update if it exists.

        Returns:
            True if successful, False otherwise.
        """
        if self.repo_path.exists() and (self.repo_path / ".git").exists():
            return self._update_repo()
        return self._clone_repo()

    def _clone_repo(self) -> bool:
        """Clone the CVE List V5 repository.

        Returns:
            True if successful, False otherwise.
        """
        try:
            # Ensure parent directory exists
            self.repo_path.parent.mkdir(parents=True, exist_ok=True)

            cmd = ["git", "clone"]
            if self.use_shallow:
                cmd.extend(["--depth", "1"])
            cmd.extend([self.repo_url, str(self.repo_path)])

            logger.info(f"Cloning CVE List V5 repository to {self.repo_path}...")
            subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=True,
            )
            logger.info("Repository cloned successfully")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to clone repository: {e.stderr}")
            return False
        except Exception as e:
            logger.error(f"Unexpected error cloning repository: {e}")
            return False

    def _update_repo(self) -> bool:
        """Update the existing CVE List V5 repository to the latest upstream commit.

        Shallow clones fetch only the newest commit. A plain ``git pull`` would
        download every commit since the last update, which takes a very long
        time after a few weeks without syncing. The commit of the last successful
        sync stays available for diffing because ``save_sync_commit`` pins it.

        Returns:
            True if successful, False otherwise.
        """
        logger.info("Updating CVE List V5 repository...")
        before = self.current_commit()
        fetch = ["git", "fetch", "origin", "HEAD"]
        if self.use_shallow:
            fetch[2:2] = ["--depth", "1"]
        try:
            for cmd in (fetch, ["git", "reset", "--hard", "FETCH_HEAD"]):
                subprocess.run(
                    cmd,
                    cwd=self.repo_path,
                    capture_output=True,
                    text=True,
                    check=True,
                )
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to update repository: {e.stderr}")
            return False
        except OSError as e:
            logger.error(f"Unexpected error updating repository: {e}")
            return False

        if self.current_commit() == before:
            logger.info("Repository is already up to date")
        else:
            logger.info("Repository updated successfully")
        return True

    def iter_cve_files(
        self,
        changed_only: bool = False,
        also_ids: Iterable[str] = (),
    ) -> Generator[Path, None, None]:
        """Iterate over all CVE JSON files in the repository.

        Args:
            changed_only: Only yield files changed since the last successful sync.
                Without a checkpoint this falls back to every file.
            also_ids: With ``changed_only``, also yield the files for these CVE IDs
                (for example CVEs whose NVD record changed).

        Yields:
            Path to each CVE JSON file.
        """
        cves_dir = self.repo_path / "cves"
        if not cves_dir.exists():
            logger.error(f"CVE directory not found: {cves_dir}")
            return

        if changed_only:
            changed_files = self._changed_cve_files()
            if changed_files is not None:
                seen = {path.name for path in changed_files}
                extra_files = [
                    path for path in self._files_for_ids(also_ids) if path.name not in seen
                ]
                yield from changed_files
                yield from extra_files
                return

        # Filter by years if specified
        year_dirs = sorted(cves_dir.iterdir())
        for year_dir in year_dirs:
            if not year_dir.is_dir():
                continue

            # Extract year from directory name (e.g., "2024")
            try:
                year = int(year_dir.name)
            except ValueError:
                continue

            # Apply year filter if specified
            if self.years_filter and year not in self.years_filter:
                continue

            # Iterate through xxx directories (e.g., 0xxx, 1xxx, etc.)
            for range_dir in sorted(year_dir.iterdir()):
                if not range_dir.is_dir():
                    continue

                # Yield all JSON files in this range directory
                yield from sorted(range_dir.glob("CVE-*.json"))

    def cve_file_path(self, cve_id: str) -> Path | None:
        """Return where a CVE's record lives in the repository, or None for a malformed ID.

        Records are grouped by year and thousands, e.g. ``cves/2024/12xxx/CVE-2024-12345.json``.
        """
        parts = cve_id.strip().upper().split("-")
        if len(parts) != 3 or parts[0] != "CVE" or not (parts[1] + parts[2]).isdigit():
            return None
        year, number = parts[1], parts[2]
        return (
            self.repo_path
            / "cves"
            / year
            / f"{int(number) // 1000}xxx"
            / f"CVE-{year}-{number}.json"
        )

    def _files_for_ids(self, cve_ids: Iterable[str]) -> list[Path]:
        """Return existing record files for CVE IDs, honoring the years filter."""
        files: list[Path] = []
        for cve_id in sorted(set(cve_ids)):
            path = self.cve_file_path(cve_id)
            if path is None or not path.exists():
                continue
            if self.years_filter and int(path.parent.parent.name) not in self.years_filter:
                continue
            files.append(path)
        return files

    def _changed_cve_files(self) -> list[Path] | None:
        """Return CVE files added or modified since the last successful sync.

        Returns ``None`` when no usable checkpoint exists, which tells callers
        to fall back to a complete scan.
        """
        names = self._diff_since_checkpoint("d")
        if names is None:
            return None

        changed_files = [
            self.repo_path / name for name in names if (self.repo_path / name).exists()
        ]
        return sorted(changed_files)

    def removed_cve_ids(self) -> list[str]:
        """Return IDs of CVE records deleted from the repository since the last sync."""
        names = self._diff_since_checkpoint("D") or []
        return sorted(Path(name).stem for name in names)

    def _diff_since_checkpoint(self, diff_filter: str) -> list[str] | None:
        """List CVE JSON files changed since the checkpoint, honoring the years filter.

        Args:
            diff_filter: ``git diff --diff-filter`` value, e.g. ``"D"`` for deleted
                files or ``"d"`` for everything except deletions.

        Returns:
            Repository-relative paths, or ``None`` when there is no usable checkpoint.
        """
        previous_commit = self.load_sync_commit()
        if not previous_commit:
            return None

        try:
            # --no-renames: CVE records look alike, so git would otherwise report a
            # deleted record plus a new one as a rename and hide the deletion.
            result = subprocess.run(
                [
                    "git",
                    "diff",
                    "--name-only",
                    "--no-renames",
                    f"--diff-filter={diff_filter}",
                    previous_commit,
                    "HEAD",
                    "--",
                    "cves",
                ],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as e:
            logger.warning(f"Unable to calculate changed CVE files: {e}")
            return None

        names: list[str] = []
        for name in result.stdout.splitlines():
            parts = Path(name).parts
            if not name.endswith(".json") or not Path(name).name.startswith("CVE-"):
                continue
            if self.years_filter:
                try:
                    if int(parts[1]) not in self.years_filter:
                        continue
                except (IndexError, ValueError):
                    continue
            names.append(name)
        return names

    def current_commit(self) -> str | None:
        """Return the current repository commit hash."""
        try:
            result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError):
            return None
        return result.stdout.strip() or None

    def load_sync_commit(self) -> str | None:
        """Load the commit recorded by the last successful sync."""
        return self.state.get("commit")

    def save_sync_commit(self) -> bool:
        """Record the current repository commit after a successful sync.

        The commit is also pinned with a git ref so garbage collection keeps it
        for the next incremental diff, even after later shallow updates.
        """
        commit = self.current_commit()
        if not commit:
            return False
        try:
            subprocess.run(
                ["git", "update-ref", SYNC_REF, commit],
                cwd=self.repo_path,
                capture_output=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as e:
            logger.warning(f"Unable to pin sync commit {commit}: {e}")
        return self.state.set("commit", commit)

    def count_cves(self) -> int:
        """Count total CVE files in the repository.

        Returns:
            Number of CVE JSON files.
        """
        count = 0
        for _ in self.iter_cve_files():
            count += 1
        return count

    def parse_cve_file(self, file_path: Path) -> CVE | None:
        """Parse a single CVE JSON file.

        Args:
            file_path: Path to the CVE JSON file.

        Returns:
            Parsed CVE object, or None if parsing fails.
        """
        try:
            with file_path.open() as f:
                data = json.load(f)
            return CVE.from_cve_v5(data)
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in {file_path}: {e}")
            return None
        except Exception as e:
            logger.error(f"Failed to parse {file_path}: {e}")
            return None

    def iter_cves(
        self,
        changed_only: bool = False,
        also_ids: Iterable[str] = (),
    ) -> Generator[CVE, None, None]:
        """Iterate over CVEs in the repository.

        Args:
            changed_only: Only parse records changed since the last successful sync.
            also_ids: With ``changed_only``, also parse the records for these CVE IDs.

        Yields:
            Parsed CVE objects.
        """
        for file_path in self.iter_cve_files(changed_only=changed_only, also_ids=also_ids):
            cve = self.parse_cve_file(file_path)
            if cve:
                yield cve

    def iter_cves_for_ids(self, cve_ids: Iterable[str]) -> Generator[CVE, None, None]:
        """Parse the records for specific CVE IDs.

        IDs without a record in the repository, or outside the years filter,
        are skipped.
        """
        for file_path in self._files_for_ids(cve_ids):
            cve = self.parse_cve_file(file_path)
            if cve:
                yield cve

    def get_stats(self) -> dict[str, Any]:
        """Get statistics about the CVE List V5 repository.

        Returns:
            Dictionary with repository stats.
        """
        cves_dir = self.repo_path / "cves"

        if not cves_dir.exists():
            return {
                "status": "not_cloned",
                "repo_path": str(self.repo_path),
            }

        # Count CVEs by year
        year_counts: dict[int, int] = {}
        total = 0

        for file_path in self.iter_cve_files():
            total += 1
            # Extract year from path (e.g., cves/2024/0xxx/CVE-2024-0001.json)
            try:
                year = int(file_path.parts[-3])
                year_counts[year] = year_counts.get(year, 0) + 1
            except (ValueError, IndexError):
                pass

        # Get latest commit info
        commit_info = self._get_commit_info()

        return {
            "status": "ready",
            "repo_path": str(self.repo_path),
            "total_cves": total,
            "cves_by_year": dict(sorted(year_counts.items())),
            "years_filter": self.years_filter,
            **commit_info,
        }

    def _get_commit_info(self) -> dict[str, str]:
        """Get information about the latest commit.

        Returns:
            Dictionary with commit hash and date.
        """
        try:
            result = subprocess.run(
                ["git", "log", "-1", "--format=%H|%ci|%s"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True,
            )
            parts = result.stdout.strip().split("|", 2)
            if len(parts) >= 3:
                return {
                    "commit_hash": parts[0][:12],
                    "commit_date": parts[1],
                    "commit_message": parts[2][:100],
                }
        except Exception:
            pass
        return {}
