#!/usr/bin/env python3
"""
Intelligence Engine - a lean CVE threat-intelligence CLI.

Aggregates data from:
  - NVD 2.0 API           (CVE metadata, CVSS, references)
  - CISA KEV catalog      (known-exploited list)
  - GitHub code search    (public PoC repositories)
  - Exploit-DB references (surfaced via NVD reference tags)

Usage:
    python cve.py CVE-2024-3094
    python cve.py --recent --days 7 --min-cvss 8.0
    python cve.py --start-date 2024-05-01 --end-date 2024-05-15 --min-cvss 7.0
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

import requests
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
GITHUB_SEARCH = "https://api.github.com/search/repositories"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
USER_AGENT = "intelligence-engine/1.0 (+cve-cli)"
HTTP_TIMEOUT = 20

# Best-effort: switch stdout/stderr to UTF-8 on Windows so rich's box-drawing
# and ellipsis characters render correctly instead of crashing cp1252.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass

console = Console()


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class CVERecord:
    cve_id: str
    description: str
    published: str
    cvss_score: float | None
    cvss_severity: str
    references: list[str] = field(default_factory=list)
    exploit_db_refs: list[str] = field(default_factory=list)
    in_kev: bool = False
    kev_date_added: str | None = None
    github_poc_count: int = 0
    github_poc_url: str | None = None

    # Derived
    risk_score: int = 0
    classification: str = "No Public Exploit"

    @property
    def has_exploit(self) -> bool:
        return self.in_kev or self.github_poc_count > 0 or bool(self.exploit_db_refs)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json"})
    if api_key := os.environ.get("NVD_API_KEY"):
        s.headers["apiKey"] = api_key
    if gh_token := os.environ.get("GITHUB_TOKEN"):
        # Set per-request for GitHub only; we override Authorization there.
        s.headers["X-GitHub-Token-Available"] = "1"
        s.gh_token = gh_token  # type: ignore[attr-defined]
    return s


def _get_json(session: requests.Session, url: str, *, params=None, headers=None,
              retries: int = 3) -> dict | None:
    """GET with simple backoff. Returns None on permanent failure."""
    for attempt in range(retries):
        try:
            r = session.get(url, params=params, headers=headers, timeout=HTTP_TIMEOUT)
        except requests.RequestException as e:
            if attempt == retries - 1:
                console.print(f"[yellow]warn:[/] request to {url} failed: {e}")
                return None
            time.sleep(1.5 * (attempt + 1))
            continue

        if r.status_code == 200:
            try:
                return r.json()
            except ValueError:
                return None
        if r.status_code in (403, 429):
            # Rate-limited; back off and retry.
            time.sleep(2 ** attempt + 1)
            continue
        if 500 <= r.status_code < 600 and attempt < retries - 1:
            time.sleep(1.5 * (attempt + 1))
            continue
        return None
    return None


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------

def _parse_nvd_item(item: dict) -> CVERecord:
    cve = item["cve"]
    cve_id = cve["id"]

    # Description (prefer English).
    description = ""
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            description = d.get("value", "")
            break

    # CVSS: prefer v3.1 > v3.0 > v2.
    score = None
    severity = "UNKNOWN"
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = (
                data.get("baseSeverity")
                or entries[0].get("baseSeverity")
                or _severity_from_score(score)
            )
            break

    # References, with Exploit-DB tagging.
    refs: list[str] = []
    edb_refs: list[str] = []
    for ref in cve.get("references", []):
        url = ref.get("url", "")
        if not url:
            continue
        refs.append(url)
        tags = [t.lower() for t in ref.get("tags", [])]
        if "exploit" in tags or "exploit-db" in url.lower() or "exploit-db" in tags:
            edb_refs.append(url)

    return CVERecord(
        cve_id=cve_id,
        description=description.strip(),
        published=cve.get("published", ""),
        cvss_score=float(score) if score is not None else None,
        cvss_severity=severity,
        references=refs,
        exploit_db_refs=edb_refs,
    )


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def fetch_cve_by_id(session: requests.Session, cve_id: str) -> CVERecord | None:
    data = _get_json(session, NVD_API, params={"cveId": cve_id})
    if not data:
        return None
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return None
    return _parse_nvd_item(vulns[0])


def fetch_cves_range(
    session: requests.Session,
    start: datetime,
    end: datetime,
    min_cvss: float | None = None,
    limit: int = 50,
) -> list[CVERecord]:
    """Fetch CVEs published in [start, end]. NVD requires <=120 days windows."""
    if (end - start).days > 119:
        raise ValueError("NVD restricts pubDate windows to <= 120 days.")

    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": min(limit * 4, 2000),  # over-fetch then filter
    }
    if min_cvss is not None and min_cvss >= 7.0:
        # NVD only supports HIGH/CRITICAL filter natively.
        params["cvssV3Severity"] = "CRITICAL" if min_cvss >= 9.0 else "HIGH"

    data = _get_json(session, NVD_API, params=params)
    if not data:
        return []

    records = [_parse_nvd_item(v) for v in data.get("vulnerabilities", [])]

    if min_cvss is not None:
        records = [r for r in records if (r.cvss_score or 0) >= min_cvss]

    records.sort(key=lambda r: (r.cvss_score or 0), reverse=True)
    return records[:limit]


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------

def load_kev_index(session: requests.Session) -> dict[str, str]:
    """Returns {cve_id: dateAdded}."""
    data = _get_json(session, CISA_KEV_URL)
    if not data:
        return {}
    return {v["cveID"]: v.get("dateAdded", "") for v in data.get("vulnerabilities", [])}


# ---------------------------------------------------------------------------
# GitHub PoC search
# ---------------------------------------------------------------------------

def search_github_pocs(session: requests.Session, cve_id: str) -> tuple[int, str | None]:
    """Returns (repo_count, top_repo_url). Best-effort: silent failure."""
    headers = {"Accept": "application/vnd.github+json"}
    if token := getattr(session, "gh_token", None):
        headers["Authorization"] = f"Bearer {token}"

    params = {"q": f"{cve_id} in:name,description,readme", "per_page": 5, "sort": "stars"}
    data = _get_json(session, GITHUB_SEARCH, params=params, headers=headers, retries=2)
    if not data:
        return 0, None

    total = int(data.get("total_count", 0))
    top = None
    items = data.get("items") or []
    if items:
        top = items[0].get("html_url")
    return total, top


# ---------------------------------------------------------------------------
# Enrichment + scoring
# ---------------------------------------------------------------------------

def enrich(record: CVERecord, session: requests.Session, kev: dict[str, str]) -> None:
    if record.cve_id in kev:
        record.in_kev = True
        record.kev_date_added = kev[record.cve_id]

    count, url = search_github_pocs(session, record.cve_id)
    record.github_poc_count = count
    record.github_poc_url = url

    record.risk_score = compute_risk_score(record)
    record.classification = classify(record)


def compute_risk_score(r: CVERecord) -> int:
    """
    Normalized 0-100 risk:
      - CVSS contributes up to 70 points (cvss * 7).
      - KEV (actively exploited) adds 25.
      - PoC availability adds up to 15 (capped, log-ish scale).
      - Recency boost: <30d => +5, <7d => +10.
    """
    score = 0.0

    if r.cvss_score is not None:
        score += min(r.cvss_score, 10.0) * 7.0  # 0..70

    if r.in_kev:
        score += 25

    if r.github_poc_count > 0:
        score += min(15, 5 + r.github_poc_count)
    elif r.exploit_db_refs:
        score += 10

    age_days = _age_days(r.published)
    if age_days is not None:
        if age_days <= 7:
            score += 10
        elif age_days <= 30:
            score += 5

    return max(0, min(100, int(round(score))))


def classify(r: CVERecord) -> str:
    if r.in_kev:
        return "Actively Exploited"
    if r.github_poc_count >= 3 or r.exploit_db_refs:
        return "Likely Exploited"
    if r.github_poc_count > 0:
        return "PoC Available"
    return "No Public Exploit"


def _age_days(published: str) -> int | None:
    if not published:
        return None
    try:
        dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "NONE": "dim",
    "UNKNOWN": "dim",
}


def _risk_color(score: int) -> str:
    if score >= 85:
        return "bold red"
    if score >= 70:
        return "red"
    if score >= 50:
        return "yellow"
    if score >= 30:
        return "cyan"
    return "green"


def _classification_color(label: str) -> str:
    return {
        "Actively Exploited": "bold red",
        "Likely Exploited": "red",
        "PoC Available": "yellow",
        "No Public Exploit": "green",
    }.get(label, "white")


def render_table(records: Iterable[CVERecord]) -> None:
    table = Table(
        title="Intelligence Engine - CVE Risk Report",
        title_style="bold cyan",
        header_style="bold white on grey23",
        show_lines=False,
        expand=True,
    )
    table.add_column("CVE ID", style="bold", no_wrap=True)
    table.add_column("CVSS", justify="center")
    table.add_column("Risk", justify="center")
    table.add_column("Exploit", justify="center")
    table.add_column("Classification")
    table.add_column("Description", overflow="ellipsis", max_width=60)

    for r in records:
        cvss_text = Text(
            f"{r.cvss_score:.1f}" if r.cvss_score is not None else "n/a",
            style=SEVERITY_COLOR.get(r.cvss_severity, "white"),
        )
        risk_text = Text(str(r.risk_score), style=_risk_color(r.risk_score))
        exploit_text = (
            Text("YES", style="bold red") if r.has_exploit
            else Text("no", style="green")
        )
        cls_text = Text(r.classification, style=_classification_color(r.classification))
        desc = (r.description or "").replace("\n", " ").strip()
        if len(desc) > 200:
            desc = desc[:197] + "..."

        table.add_row(r.cve_id, cvss_text, risk_text, exploit_text, cls_text, desc)

    console.print(table)


def render_detail(r: CVERecord) -> None:
    sev_color = SEVERITY_COLOR.get(r.cvss_severity, "white")
    risk_color = _risk_color(r.risk_score)
    cls_color = _classification_color(r.classification)

    header = Text()
    header.append(r.cve_id, style="bold white")
    header.append("   ")
    header.append(
        f"CVSS {r.cvss_score:.1f} ({r.cvss_severity})"
        if r.cvss_score is not None else "CVSS n/a",
        style=sev_color,
    )
    header.append("   ")
    header.append(f"Risk {r.risk_score}/100", style=risk_color)
    header.append("   ")
    header.append(r.classification, style=cls_color)

    body = Text()
    body.append("Published:  ", style="bold")
    body.append((r.published or "unknown") + "\n")
    body.append("Exploit:    ", style="bold")
    body.append(
        "YES\n" if r.has_exploit else "no\n",
        style="bold red" if r.has_exploit else "green",
    )
    if r.in_kev:
        body.append("CISA KEV:   ", style="bold")
        body.append(f"listed (added {r.kev_date_added})\n", style="red")
    if r.github_poc_count:
        body.append("GitHub PoC: ", style="bold")
        body.append(f"{r.github_poc_count} repo(s)")
        if r.github_poc_url:
            body.append(f"  →  {r.github_poc_url}", style="cyan")
        body.append("\n")
    if r.exploit_db_refs:
        body.append("Exploit-DB: ", style="bold")
        body.append(", ".join(r.exploit_db_refs[:2]) + "\n", style="cyan")
    body.append("\n")
    body.append("Description:\n", style="bold")
    body.append((r.description or "(no description)") + "\n")

    console.print(Panel(body, title=header, border_style=risk_color, padding=(1, 2)))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="intelligence-engine",
        description="Aggregate and enrich CVE intel from NVD, CISA KEV, and GitHub.",
    )
    p.add_argument("cve", nargs="?", help="Specific CVE ID, e.g. CVE-2024-3094")
    p.add_argument("--recent", action="store_true", help="Fetch recently published CVEs")
    p.add_argument("--days", type=int, default=7, help="Lookback days for --recent (default: 7)")
    p.add_argument("--start-date", help="Start date YYYY-MM-DD (inclusive)")
    p.add_argument("--end-date", help="End date YYYY-MM-DD (inclusive)")
    p.add_argument("--min-cvss", type=float, default=None, help="Minimum CVSS score")
    p.add_argument("--limit", type=int, default=25, help="Max results to enrich/show")
    p.add_argument("--no-github", action="store_true", help="Skip GitHub PoC search")
    return p


def _parse_date(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)


def _single_cve_flow(session, kev, cve_id):
    cve_id = cve_id.upper()
    if not CVE_RE.match(cve_id):
        console.print(f"[red]error:[/] '{cve_id}' is not a valid CVE ID")
        return 2

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  transient=True, console=console) as progress:
        progress.add_task(description=f"Fetching {cve_id} from NVD...", total=None)
        record = fetch_cve_by_id(session, cve_id)
    if not record:
        console.print(f"[red]not found:[/] {cve_id} (NVD returned no data)")
        return 1

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  transient=True, console=console) as progress:
        progress.add_task(description="Enriching with KEV + GitHub PoC...", total=None)
        enrich(record, session, kev)

    render_detail(record)
    return 0


def _range_flow(session, kev, start, end, min_cvss, limit, skip_github):
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  transient=True, console=console) as progress:
        progress.add_task(
            description=f"Fetching CVEs {start.date()}..{end.date()} from NVD...",
            total=None,
        )
        records = fetch_cves_range(session, start, end, min_cvss=min_cvss, limit=limit)

    if not records:
        console.print("[yellow]No CVEs matched the given filters.[/]")
        return 0

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  console=console, transient=True) as progress:
        task = progress.add_task("Enriching", total=len(records))
        for r in records:
            if skip_github:
                # Still apply KEV + scoring without GitHub.
                if r.cve_id in kev:
                    r.in_kev = True
                    r.kev_date_added = kev[r.cve_id]
                r.risk_score = compute_risk_score(r)
                r.classification = classify(r)
            else:
                enrich(r, session, kev)
            progress.advance(task)

    records.sort(key=lambda r: r.risk_score, reverse=True)
    render_table(records)

    actively = sum(1 for r in records if r.in_kev)
    pocs = sum(1 for r in records if r.github_poc_count > 0)
    console.print(
        f"\n[bold]Summary:[/] {len(records)} CVEs  "
        f"[red]{actively} actively exploited[/]  "
        f"[yellow]{pocs} with public PoCs[/]"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    session = _session()

    console.print(
        "[bold cyan]┌─ Intelligence Engine ─[/]"
        "[dim] CVE threat-intel aggregator[/]"
    )

    # Load KEV once.
    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  transient=True, console=console) as progress:
        progress.add_task(description="Loading CISA KEV catalog...", total=None)
        kev = load_kev_index(session)
    if not kev:
        console.print("[yellow]warn:[/] CISA KEV unavailable; continuing without it.")

    if args.cve:
        return _single_cve_flow(session, kev, args.cve)

    if args.recent or args.start_date or args.end_date:
        if args.start_date and args.end_date:
            start = _parse_date(args.start_date)
            end = _parse_date(args.end_date) + timedelta(days=1) - timedelta(seconds=1)
        else:
            end = datetime.now(timezone.utc)
            start = end - timedelta(days=max(1, args.days))
        try:
            return _range_flow(
                session, kev, start, end, args.min_cvss, args.limit, args.no_github
            )
        except ValueError as e:
            console.print(f"[red]error:[/] {e}")
            return 2

    # No args: show help-ish guidance.
    console.print(
        Panel.fit(
            Text.from_markup(
                "[bold]Usage examples[/]\n\n"
                "  [cyan]python cve.py CVE-2024-3094[/]\n"
                "  [cyan]python cve.py --recent --days 7 --min-cvss 8.0[/]\n"
                "  [cyan]python cve.py --start-date 2024-05-01 --end-date 2024-05-15[/]\n\n"
                "[dim]Set NVD_API_KEY and GITHUB_TOKEN env vars to raise rate limits.[/]"
            ),
            border_style="cyan",
            title="Intelligence Engine",
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        console.print("\n[dim]interrupted[/]")
        sys.exit(130)
