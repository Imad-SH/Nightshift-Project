"""
Threat intel summary: one digest per indicator from the threat-intelligence lookups, for the Judge and the
analyst. Each service says "malicious" for different reasons (VirusTotal for 1 engine out of 90, OTX for 6
threat reports, AbuseIPDB above 50%), so each answer is weighed by what it means:

- how strongly it flags the indicator (strong, moderate, weak), by the service's own numbers;
- services that did not answer (error, rate limit) are said so, never counted as clean;
- known-benign classifications (GreyNoise: business service, benign scanner);
- how old the most recent bad report is: reputations of cloud and residential addresses go stale.

The digest's level for an indicator: strong, moderate, weak, clean, known benign, or unknown. Computed in
code, so the same results always give the same summary.
"""
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

STRONG, MODERATE, WEAK = "strong", "moderate", "weak"
LEVELS = ("strong", "moderate", "weak", "clean", "known_benign", "unknown")
STALE_DAYS = 90
# Curated databases that only list confirmed malicious indicators
CURATED = {"ThreatFox", "URLhaus", "MalwareBazaar"}
INFORMATIONAL = {"Shodan", "NVD", "MxToolbox", "Local Analysis"}

DETECTIONS = re.compile(r"Detections:\s*(\d+)\s*/\s*(\d+)")


HEX = re.compile(r"^[A-Fa-f0-9]+$")
CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)


def normalize_type(ioc: str, hint: str = "") -> str:
    """The indicator's kind from its value (services label it differently: "file(md5)", "IPv4"...)."""
    import ipaddress
    v = (ioc or "").strip()
    if HEX.match(v) and len(v) in (32, 40, 64, 128):
        return {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}[len(v)]
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if CVE.match(v):
        return "cve"
    if "@" in v:
        return "email"
    h = (hint or "").lower()
    if "\\" in v or "/" in v:
        return h or "file_path"
    return "domain" if "." in v else (h or "unknown")


def _parse(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    s = str(value).strip().replace("Z", "+00:00").replace(" UTC", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    if " " in s and "T" not in s:
        s = s.replace(" ", "T", 1)
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _age(t: Optional[datetime], now: datetime) -> str:
    if t is None:
        return ""
    days = (now - t).days
    if days < 1:
        return "today"
    if days < 2:
        return "yesterday"
    if days < 60:
        return f"{days} days ago"
    months = days // 30
    if months < 24:
        return f"{months} months ago"
    return f"{days // 365} years ago"


def _failed(r: Dict[str, Any]) -> bool:
    tags = r.get("category_tags") or []
    summary = str(r.get("tactical_summary") or "")
    return r.get("status") == "error" or "API_ERROR" in tags or summary.startswith("Provider Error") or bool(r.get("error"))


def assess(r: Dict[str, Any]) -> Tuple[str, str]:
    """(how this service's answer weighs: strong/moderate/weak/clean/benign/none/failed/info, short text)."""
    tool = str(r.get("tool") or "Unknown")
    verdict = str(r.get("verdict") or "unknown").lower()
    score = r.get("risk_score") or 0
    try:
        score = float(score)
    except (TypeError, ValueError):
        score = 0.0
    summary = str(r.get("tactical_summary") or "")
    if _failed(r):
        reason = "rate limit" if "429" in summary or "Rate" in summary else "error"
        return "failed", f"{tool} ({reason})"
    if tool in INFORMATIONAL:
        return "info", tool
    if r.get("known_benign"):
        return "benign", f"{tool}: {summary.split(' — ')[0].rstrip('.')}"
    if tool == "VirusTotal":
        m = r.get("engines_malicious")
        n = r.get("engines_total")
        if m is None:
            found = DETECTIONS.search(summary)
            m, n = (int(found.group(1)), int(found.group(2))) if found else (None, None)
        if m is None:
            return ("clean", "VirusTotal") if verdict == "safe" else ("none", "VirusTotal")
        if m == 0:
            return "clean", f"VirusTotal 0 of {n} engines"
        strength = STRONG if m >= 10 else MODERATE if m >= 3 else WEAK
        return strength, f"VirusTotal {m} of {n} engines"
    if tool == "AbuseIPDB":
        reports = r.get("reports")
        extra = f", {reports} reports" if reports else ""
        if score >= 75:
            return STRONG, f"AbuseIPDB {score:.0f}%{extra}"
        if score >= 25:
            return MODERATE, f"AbuseIPDB {score:.0f}%{extra}"
        if score > 0:
            return WEAK, f"AbuseIPDB {score:.0f}%{extra}"
        return "clean", "AbuseIPDB 0%"
    if tool == "AlienVault OTX":
        pulses = r.get("pulses")
        if pulses is None:
            pulses = int(score // 10)
        if pulses == 0:
            return "clean", "OTX no threat reports"
        # Threat reports include broad scanner and research lists: never strong on their own
        return (MODERATE if pulses >= 10 else WEAK), f"OTX {pulses} threat reports"
    if tool == "GreyNoise":
        if verdict == "malicious":
            return MODERATE, "GreyNoise: malicious scanner"
        if verdict == "safe" and "not seen" in summary.lower():
            return "none", "GreyNoise: not seen scanning"
        return ("clean", "GreyNoise") if verdict == "safe" else ("none", "GreyNoise")
    if tool in CURATED:
        if verdict == "malicious":
            return STRONG, f"{tool}: {summary[:80].rstrip('.')}"
        if verdict == "suspicious":
            return MODERATE, f"{tool}: {summary[:80].rstrip('.')}"
        return "none", f"{tool}: not listed"
    # Hybrid Analysis, URLScan, EmailRep, custom sources: their own verdict and score
    if verdict == "malicious":
        return (STRONG if score >= 75 else MODERATE), f"{tool} {score:.0f}" if score else tool
    if verdict == "suspicious":
        return WEAK, tool
    if verdict == "safe":
        return "clean", tool
    return "none", tool


def _error_of(r: Dict[str, Any]) -> str:
    """Why a service did not answer, in its own words without the "Provider Error:" prefix."""
    text = str(r.get("error") or r.get("tactical_summary") or "").strip()
    text = re.sub(r"^(Provider Error|API_ERROR|Error)\s*:\s*", "", text, flags=re.I)
    return text[:200] or "The service returned an error."


def _detail(r: Dict[str, Any], weight: str, now: datetime) -> str:
    """What this service said about the indicator, as one short phrase (the table's detail column)."""
    tool = str(r.get("tool") or "")
    summary = str(r.get("tactical_summary") or "").strip()
    verdict = str(r.get("verdict") or "").lower()
    if weight == "failed":
        return "Not counted in the verdict"
    try:
        score = float(r.get("risk_score") or 0)
    except (TypeError, ValueError):
        score = 0.0
    out = ""
    if tool == "VirusTotal":
        m, n = r.get("engines_malicious"), r.get("engines_total")
        if m is None:
            found = DETECTIONS.search(summary)
            m, n = (int(found.group(1)), int(found.group(2))) if found else (None, None)
        out = f"{m} of {n} engines flag it" if m is not None else (summary[:120] or "No detection data")
    elif tool == "AbuseIPDB":
        reports = r.get("reports")
        out = f"{score:.0f}% abuse confidence" + (f", {reports} reports" if reports else "")
    elif tool == "AlienVault OTX":
        pulses = r.get("pulses")
        if pulses is None:
            pulses = int(score // 10)
        out = "No threat reports" if pulses == 0 else f"In {pulses} threat {'report' if pulses == 1 else 'reports'}"
    elif tool == "GreyNoise":
        out = ("Seen scanning the internet, classified malicious" if verdict == "malicious"
               else "Not seen scanning the internet" if "not seen" in summary.lower()
               else summary.split(" — ")[0][:120])
    elif tool in CURATED:
        out = summary[:120] if verdict in ("malicious", "suspicious") else "Not in its database"
    else:
        out = summary.split(" — ")[0][:140] or (f"Score {score:.0f}" if score else "")
    t = _parse(r.get("last_reported"))
    if weight in (STRONG, MODERATE, WEAK) and t:
        out += f" (last reported {_age(t, now)})"
    return out


SOURCE_RESULT = {STRONG: "flagged", MODERATE: "flagged", WEAK: "flagged", "clean": "clean", "benign": "known_benign",
                 "none": "not_seen", "failed": "no_answer", "info": "info"}


def _sources(records: List[Dict[str, Any]], now: datetime) -> List[Dict[str, Any]]:
    """One row per service for the analyst's table: what it said, how it weighs, its page, why it failed."""
    out, seen = [], set()
    for r in records:
        tool = str(r.get("tool") or "Unknown")
        if tool in seen:
            continue
        seen.add(tool)
        weight, _ = assess(r)
        url = str(r.get("reference_link") or "")
        result = SOURCE_RESULT.get(weight, "not_seen")
        if weight == "none":
            # No opinion: a curated database that does not list it, GreyNoise that has not seen it, or a
            # service that looked but gave no verdict (URLScan describes the page without judging it)
            result = "not_listed" if tool in CURATED else "not_seen" if tool == "GreyNoise" else "no_verdict"
        row = {"tool": tool, "result": result,
               "strength": weight if weight in (STRONG, MODERATE, WEAK) else None,
               "detail": _detail(r, weight, now),
               "url": url if url.startswith(("http://", "https://")) else None}
        if weight == "failed":
            row["error"] = _error_of(r)
        out.append(row)
    order = {"flagged": 0, "known_benign": 1, "clean": 2, "info": 3, "no_verdict": 4, "not_listed": 5, "not_seen": 6,
             "no_answer": 7}
    strength = {STRONG: 0, MODERATE: 1, WEAK: 2}
    return sorted(out, key=lambda s: (order.get(s["result"], 9), strength.get(s["strength"] or "", 3), s["tool"]))


def summarize(external_intel: List[Dict[str, Any]], now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """One digest per indicator, most concerning first."""
    now = now or datetime.now(timezone.utc)
    by_ioc: Dict[str, List[Dict[str, Any]]] = {}
    for r in external_intel or []:
        ioc = str(r.get("ioc") or "").strip()
        if not ioc or r.get("tool") == "Local Analysis":
            continue
        by_ioc.setdefault(ioc, []).append(r)

    out = []
    for ioc, records in by_ioc.items():
        flags: Dict[str, List[str]] = {STRONG: [], MODERATE: [], WEAK: []}
        clean, benign, failed, unseen = [], [], [], []
        bad_dates: List[datetime] = []
        for r in records:
            weight, text = assess(r)
            if weight in flags:
                flags[weight].append(text)
                t = _parse(r.get("last_reported"))
                if t:
                    bad_dates.append(t)
            elif weight == "clean":
                clean.append(text)
            elif weight == "benign":
                benign.append(text)
            elif weight == "failed":
                failed.append(text)
            elif weight == "none":
                unseen.append(text)
        flagged = flags[STRONG] + flags[MODERATE] + flags[WEAK]
        answered = len(flagged) + len(clean) + len(benign) + len(unseen)
        # Each service's own page for the indicator, to check it there
        links, seen_tools = [], set()
        for r in records:
            url, tool = str(r.get("reference_link") or ""), str(r.get("tool") or "")
            if url.startswith(("http://", "https://")) and tool and tool not in seen_tools:
                seen_tools.add(tool)
                links.append({"tool": tool, "url": url})
        latest = max(bad_dates) if bad_dates else None
        stale = latest is not None and (now - latest).days > STALE_DAYS

        if flags[STRONG] or len(flags[MODERATE]) >= 2:
            level = STRONG
        elif flags[MODERATE] or len(flags[WEAK]) >= 2:
            level = MODERATE
        elif flags[WEAK]:
            level = WEAK
        elif benign:
            level = "known_benign"
        elif clean:
            level = "clean"
        else:
            level = "unknown"
        # A known-benign classification or old reports take a level off a flag that is not strong
        if level in (MODERATE, WEAK) and benign:
            level = WEAK if level == MODERATE else "known_benign"
        if stale and level in (STRONG, MODERATE) and not any(t in " ".join(flags[STRONG]) for t in CURATED):
            level = MODERATE if level == STRONG else WEAK

        parts = []
        if flagged:
            label = {STRONG: "strong", MODERATE: "moderate", WEAK: "weak"}[level] if level in (STRONG, MODERATE, WEAK) else "weak"
            parts.append(f"Flagged by {len(flagged)} of {answered} {'source' if answered == 1 else 'sources'} ({label}): "
                         + ", ".join(flags[STRONG] + flags[MODERATE] + flags[WEAK]) + ".")
        elif answered:
            parts.append(f"Not flagged by any of {answered} {'source' if answered == 1 else 'sources'}.")
        if clean:
            parts.append("Clean: " + ", ".join(clean) + ".")
        if benign:
            parts.append("Known benign: " + "; ".join(benign) + ".")
        if unseen and not flagged:
            parts.append("Not seen: " + ", ".join(unseen) + ".")
        if failed:
            parts.append("Didn't answer: " + ", ".join(failed) + ".")
        if latest:
            parts.append(f"Most recent bad report: {_age(latest, now)}" + (" (old: weighs less)." if stale else "."))
        out.append({
            "ioc": ioc,
            "type": normalize_type(ioc, records[0].get("type") or ""),
            "level": level,
            "flagged": len(flagged),
            "answered": answered,
            "failed": [f.split(" (")[0] for f in failed],
            "known_benign": bool(benign),
            "last_bad_report": latest.isoformat() if latest else None,
            "stale": stale,
            "links": links,
            "sources": _sources(records, now),
            "text": " ".join(parts) if parts else "No threat-intelligence answer for this indicator.",
        })
    order = {lvl: i for i, lvl in enumerate(LEVELS)}
    return sorted(out, key=lambda s: (order.get(s["level"], 9), s["ioc"]))


def judge_text(summaries: List[Dict[str, Any]]) -> str:
    """The summaries as the Judge reads them."""
    if not summaries:
        return "No public indicators were checked."
    names = {"strong": "STRONG", "moderate": "MODERATE", "weak": "WEAK", "clean": "CLEAN",
             "known_benign": "KNOWN BENIGN", "unknown": "UNKNOWN"}
    return "\n".join(f"- {s['ioc']} ({s['type']}): {names.get(s['level'], s['level'])}. {s['text']}" for s in summaries[:12])
