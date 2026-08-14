#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
import dataclasses
from pathlib import Path
from typing import Any, Optional

_DEFAULT_SKILL = Path.home() / ".claude" / "skills" / "open-tor"
SKILL_ROOT = Path(os.getenv("OPENTOR_SKILL_ROOT", str(_DEFAULT_SKILL)))
SCRIPTS_DIR = SKILL_ROOT / "scripts"

if not SCRIPTS_DIR.is_dir():
    sys.stderr.write(
        f"[tor-mcp] OpenTor engine not found at: {SCRIPTS_DIR}\n"
        f"[tor-mcp] Set OPENTOR_SKILL_ROOT to the engine directory.\n"
    )
    sys.exit(1)

sys.path.insert(0, str(SCRIPTS_DIR))

try:
    from dotenv import load_dotenv

    load_dotenv(SKILL_ROOT / ".env")
except ImportError:
    pass

import torcore
import engines as engines_mod
import osint
import research
import crawl as crawl_mod

try:
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:
    from mcp.server.fastmcp import FastMCP as _Server

mcp = _Server("tor-mcp")

MODES = ("threat_intel", "ransomware", "personal_identity", "corporate")


def _plain(obj: Any) -> Any:
    """Make anything the engine returns JSON-safe."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return _plain(dataclasses.asdict(obj))
    if isinstance(obj, dict):
        return {str(k): _plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_plain(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


def _require_tor() -> Optional[dict]:
    """Return an error payload if Tor is unreachable, else None.

    Checked before every network tool. Without it, a stopped Tor daemon
    surfaces as a generic SOCKS connection error per call, which reads
    like the .onion site is down rather than the local proxy.
    """
    try:
        status = torcore.check_tor()
    except Exception as exc:
        return {"ok": False, "error": f"tor check failed: {exc}",
                "hint": "Is the Tor daemon installed?"}
    if not status.get("tor_active"):
        return {
            "ok": False,
            "error": "Tor SOCKS proxy is not reachable.",
            "tor_status": _plain(status),
            "hint": (f"Start Tor, then retry. This server expects SOCKS on "
                     f"{torcore.TOR_SOCKS_HOST}:{torcore.TOR_SOCKS_PORT} "
                     f"(set by TOR_SOCKS_PORT in the engine's .env). "
                     f"Port 9150 = Tor Browser must be open; "
                     f"port 9050 = standalone tor.exe / Expert Bundle."),
        }
    return None


@mcp.tool()
def tor_status() -> dict:
    """Check the local Tor connection and report the current exit IP.

    Call this first in any session. Every other network tool depends on
    it, and a stopped daemon is by far the most common failure.
    """
    try:
        return {"ok": True, **_plain(torcore.check_tor())}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def tor_new_identity() -> dict:
    """Request a fresh Tor circuit (new exit node / apparent IP).

    Use when an engine starts rate-limiting or returning captchas.
    Requires the Tor control port (default 9051) to be enabled; returns
    an error explaining that if it is not.
    """
    try:
        return {"ok": True, **_plain(torcore.renew_identity())}
    except Exception as exc:
        return {"ok": False, "error": str(exc),
                "hint": "Control port 9051 must be enabled in torrc."}


@mcp.tool()
def onion_search(query: str, max_results: int = 20,
                 mode: str = "", engines: str = "") -> dict:
    """Search .onion search engines and return scored, deduplicated hits.

    Paid placements and page furniture are filtered out, results are
    merged across engines and scored. Prefer short queries (<=5 words):
    these engines do poor natural-language matching.

    Args:
        query:       Search keywords.
        max_results: Cap on unique results.
        mode:        One of threat_intel, ransomware, personal_identity,
                     corporate. Selects which engines to use. Empty = all.
        engines:     Comma-separated engine names to force a specific set.
                     Overrides `mode`. Empty = automatic.

    Note: each engine round-trip is 30-60s over Tor. This runs them in
    parallel, but expect the call to take up to a minute.
    """
    if (err := _require_tor()):
        return err
    eng_list = [e.strip() for e in engines.split(",") if e.strip()] or None
    try:
        out = osint.search_darkweb(
            query=query,
            engines=eng_list,
            max_results=max_results,
            mode=mode or None,
        )
        return {"ok": True, **_plain(out)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def list_engines() -> dict:
    """List the configured .onion search engines and the analysis modes.

    Useful before calling `onion_search` with an explicit engine set, and
    for seeing which engines each mode routes to.
    """
    return {
        "ok": True,
        "engines": [e["name"] for e in engines_mod.SEARCH_ENGINES],
        "modes": _plain(engines_mod.list_modes()),
    }


@mcp.tool()
def engine_health() -> dict:
    """Ping every search engine through Tor; report up/down and latency.

    .onion engines die and change address constantly. When a search
    returns little, run this before concluding the topic has no coverage
    the more likely explanation is that half the engines are down.
    Results feed the reliability history used by ranking.
    """
    if (err := _require_tor()):
        return err
    try:
        rows = engines_mod.check_engines()
        up = sum(1 for r in rows if r.get("status") == "up")
        return {"ok": True, "up": up, "total": len(rows),
                "engines": _plain(rows)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def onion_fetch(url: str, max_chars: int = 8000) -> dict:
    """Fetch one URL over Tor and return its text content.

    Works for .onion and clearnet URLs alike; everything is routed
    through the Tor SOCKS proxy.

    Args:
        url:       Target URL.
        max_chars: Truncation limit for the returned text.
    """
    if (err := _require_tor()):
        return err
    try:
        return {"ok": True, **_plain(torcore.fetch(url, max_chars=max_chars))}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "url": url}


@mcp.tool()
def onion_batch_fetch(urls: list[str], max_workers: int = 4) -> dict:
    """Fetch several URLs concurrently over Tor.

    Args:
        urls:        URLs to fetch.
        max_workers: Parallel workers. Capped at 5, because Tor circuits
                     are the bottleneck and more threads make it slower.
    """
    if (err := _require_tor()):
        return err
    if not urls:
        return {"ok": False, "error": "no urls given"}
    try:
        out = osint.batch_scrape(urls, max_workers=min(max_workers, 5))
        return {"ok": True, "count": len(out), "pages": _plain(out)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def triage_results(results: list[dict], max_check: int = 12) -> dict:
    """Check which results are actually reachable, and re-sort live first.

    Dead .onion addresses are the norm, not the exception: leak sites
    rotate constantly. One cheap request per result saves following a
    dead link into a long investigation.

    Args:
        results:   Result dicts from `onion_search` (need a `url` key).
        max_check: How many of the top results to probe.
    """
    if (err := _require_tor()):
        return err
    try:
        return {"ok": True,
                "results": _plain(research.triage(results, max_check=max_check))}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def extract_iocs(text: str, include_private_ips: bool = False) -> dict:
    """Extract indicators of compromise and other entities from raw text.

    Finds hashes (md5/sha1/sha256), IPs, domains, emails, URLs, CVEs,
    crypto wallets, ATT&CK techniques, messaging handles and more.
    Defanged input (`evil[.]com`, `hxxp://`) is normalised first.

    Args:
        text:                Raw text: a fetched page, a paste, a report.
        include_private_ips: Keep RFC1918 addresses (default: drop them).
    """
    try:
        return {"ok": True,
                "entities": _plain(osint.extract_entities(
                    text, include_private_ips=include_private_ips))}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def plan_queries(target: str, mode: str = "threat_intel",
                 max_queries: int = 8) -> dict:
    """Expand one target into a diverse, deduplicated set of search queries.

    A single query finds a single slice. This produces query variants
    (aliases, domain forms, breach/leak phrasings) suited to the target
    type, which is what makes coverage broad rather than lucky.

    Args:
        target:      Company, domain, actor name, email, .onion address...
        mode:        threat_intel | ransomware | personal_identity | corporate
        max_queries: Cap. Each query costs 30-60s, so this matters.
    """
    try:
        return {"ok": True, **_plain(research.plan_queries(
            target, mode=mode, max_queries=max_queries))}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def classify_target(target: str) -> dict:
    """Identify what kind of target a string is (domain, email, onion, ...).

    Determines how `plan_queries` should expand it.
    """
    try:
        return {"ok": True, "target": target,
                "kind": research.classify_target(target)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def investigate(target: str, mode: str = "threat_intel", rounds: int = 2,
                budget_s: int = 240, max_queries: int = 5,
                fetch_top: int = 4, case_id: str = "") -> dict:
    """Run a multi-round dark web investigation and return a dossier.

    Round 1 searches a planned query set; each later round pivots on the
    entities the previous round uncovered. Everything observed is written
    to the findings ledger with source, method and timestamp.

    The dossier contains OBSERVATIONS ONLY. Interpreting them, deciding
    what is a real leak versus a resold old dump, is the caller's job.

    `budget_s` is a hard stop, not a hint. When it expires the partial
    dossier is returned with `budget_exhausted` set, so nothing is lost.
    Keep it below your MCP client's request timeout.

    Args:
        target:      What to investigate.
        mode:        threat_intel | ransomware | personal_identity | corporate
        rounds:      Pivot rounds.
        budget_s:    Hard wall-clock budget in seconds.
        max_queries: Queries per round.
        fetch_top:   How many top results to fetch in full per round.
        case_id:     Ledger case to append to. Empty = new case.
    """
    if (err := _require_tor()):
        return err
    try:
        out = research.investigate(
            target=target,
            mode=mode,
            rounds=rounds,
            budget_s=budget_s,
            max_queries=max_queries,
            fetch_top=fetch_top,
            case_id=case_id or None,
            do_triage=True,
            progress=False,
        )
        return {"ok": True, **_plain(out)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def crawl_onion(seed_url: str, max_depth: int = 2, max_pages: int = 40,
                terms: str = "", stay_on_domain: bool = True,
                case_id: str = "") -> dict:
    """Spider a .onion site from a seed URL, mapping it and pulling entities.

    Link following is priority-guided: when `terms` is given, matching
    links are crawled before the rest, so a capped crawl spends its
    budget on relevant pages instead of the site's footer.

    Args:
        seed_url:       Starting .onion URL.
        max_depth:      Link-follow depth.
        max_pages:      Hard page cap. Keep low, because each page is a
                        Tor round-trip and 100 pages can exceed 30 minutes.
        terms:          Comma-separated keywords to prioritise.
        stay_on_domain: Only follow same-host links.
        case_id:        Findings-ledger case to attribute discoveries to.
    """
    if (err := _require_tor()):
        return err
    term_list = [t.strip() for t in terms.split(",") if t.strip()] or None
    try:
        result = crawl_mod.crawl(
            seed_url=seed_url,
            max_depth=max_depth,
            max_pages=max_pages,
            stay_on_domain=stay_on_domain,
            extract_entities=True,
            terms=term_list,
            case_id=case_id or None,
        )
        return {"ok": True, **_plain(result)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def export_findings(results: list[dict], fmt: str = "json", query: str = "",
                    report_text: str = "", save_to: str = "") -> dict:
    """Format findings for handoff, optionally writing them to a file.

    Args:
        results:     Result dicts to export.
        fmt:         json | csv | stix | misp | text. Use stix or misp to
                     hand results to a threat-intel platform.
        query:       Investigation query, used in report headers.
        report_text: Full narrative report, embedded in stix/misp output.
        save_to:     Absolute path to write to. Empty = return inline only.
    """
    try:
        text = osint.format_output(results, fmt=fmt, query=query,
                                   report_text=report_text)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    written = None
    if save_to:
        try:
            path = Path(save_to)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            written = str(path)
        except Exception as exc:
            return {"ok": False, "error": f"format ok but write failed: {exc}",
                    "content": text}

    return {"ok": True, "format": fmt, "written_to": written,
            "content": text if not written else text[:2000]}


if __name__ == "__main__":
    mcp.run()
