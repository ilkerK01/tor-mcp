#!/usr/bin/env python3
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import server


def _payload(res):
    """Pull the plain dict out of a CallToolResult across SDK versions."""
    data = getattr(res, "structuredContent", None)
    if data:
        return data
    content = getattr(res, "content", None) or []
    for block in content:
        text = getattr(block, "text", None)
        if text:
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return {"text": text}
    return {"raw": str(res)}


async def call(name, args):
    return _payload(await server.mcp.call_tool(name, args))


def show(title, data, limit=600):
    print(f"\n--- {title} ---")
    print(json.dumps(data, ensure_ascii=False)[:limit])


async def main() -> int:
    failures = []

    def check(name, cond):
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")
        if not cond:
            failures.append(name)

    st = await call("tor_status", {})
    show("tor_status", st)
    tor_up = bool(st.get("tor_active"))
    check("tor_status returns a verdict", "tor_active" in st or "error" in st)

    eng = await call("list_engines", {})
    show("list_engines", eng)
    check("engine list non-empty", len(eng.get("engines", [])) > 0)
    check("modes present", len(eng.get("modes", {})) > 0)

    for target, expect_any in (("evil-corp.com", True), ("a@b.com", True)):
        res = await call("classify_target", {"target": target})
        show(f"classify_target({target})", res)
        check(f"classify {target}", bool(res.get("kind")))

    sample = (
        "Contact admin@evil-corp.com or visit hxxp://bad[.]site/leak . "
        "Exploit CVE-2024-3094 dropped payload "
        "d41d8cd98f00b204e9800998ecf8427e and "
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 . "
        "Ransom to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa via T1059.001 . "
        "Mirror: http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
    )
    iocs = await call("extract_iocs", {"text": sample})
    show("extract_iocs", iocs, 900)
    ents = iocs.get("entities", {})
    flat = json.dumps(ents).lower()
    check("found the email", "evil-corp.com" in flat)
    check("found the CVE", "cve-2024-3094" in flat)
    check("refanged the defanged domain", "bad.site" in flat)
    check("found a hash", "d41d8cd98f00b204e9800998ecf8427e" in flat)
    check("found the onion", "juhanurmihxlp77nkq" in flat)

    plan = await call("plan_queries",
                      {"target": "evil-corp.com", "mode": "ransomware",
                       "max_queries": 4})
    show("plan_queries", plan)
    check("queries planned", bool(plan.get("queries")))

    rows = [{"title": "Leak listing", "url": "http://x.onion/a", "engine": "Ahmia"}]
    for fmt in ("json", "csv", "text"):
        out = await call("export_findings",
                         {"results": rows, "fmt": fmt, "query": "evil-corp"})
        check(f"export {fmt}", bool(out.get("content")))

    if not tor_up:
        guard = await call("onion_search", {"query": "test", "max_results": 3})
        show("onion_search (Tor down)", guard)
        check("network tool guards on Tor down", guard.get("ok") is False)
    else:
        print("\n[skip] Tor is UP, guard path not exercised.")

    print("\n" + "=" * 55)
    if failures:
        print(f"FAILED ({len(failures)}): " + ", ".join(failures))
        return 1
    print("ALL CHECKS PASSED")
    print("Tor: " + ("connected" if tor_up else "NOT running (network tools idle)"))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
