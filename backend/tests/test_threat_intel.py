"""Threat intel summary: each service's answer weighed by what it means, one line per indicator."""
from datetime import datetime, timedelta, timezone

from app.services.threat_intel import judge_text, summarize

NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)
IP = "203.0.113.7"


def vt(m, n=94, ioc=IP, when=None):
    return {"ioc": ioc, "type": "ip", "tool": "VirusTotal", "verdict": "malicious" if m else "safe",
            "risk_score": int(m / n * 100), "engines_malicious": m, "engines_total": n,
            "tactical_summary": f"Detections: {m}/{n}.", "last_reported": (when or NOW - timedelta(days=2)).isoformat()}


def abuse(score, ioc=IP):
    return {"ioc": ioc, "type": "ip", "tool": "AbuseIPDB", "verdict": "malicious" if score > 50 else "safe",
            "risk_score": score, "reports": 12 if score else 0, "tactical_summary": f"Abuse confidence: {score}%.",
            "last_reported": (NOW - timedelta(days=1)).isoformat() if score else None}


def test_one_engine_on_a_business_service_is_not_malicious():
    greynoise = {"ioc": IP, "type": "ip", "tool": "GreyNoise", "verdict": "unknown", "known_benign": True,
                 "tactical_summary": "Known Business Service (Amazon) — not observed mass-scanning."}
    [s] = summarize([vt(1), abuse(0), greynoise], NOW)
    assert s["level"] == "known_benign"
    assert "Flagged by 1 of 3 sources" in s["text"] and "VirusTotal 1 of 94 engines" in s["text"]
    assert "Known benign: GreyNoise: Known Business Service (Amazon)" in s["text"]


def test_curated_database_is_strong_and_services_that_failed_are_named():
    tf = {"ioc": IP, "type": "ip", "tool": "ThreatFox", "verdict": "malicious", "risk_score": 90,
          "tactical_summary": "ThreatFox: botnet_cc (Mirai). Confidence: 90"}
    failed = {"ioc": IP, "type": "ip", "tool": "AlienVault OTX", "verdict": "unknown", "category_tags": ["API_ERROR"],
              "tactical_summary": "Provider Error: Too Many Requests (Status 429)"}
    [s] = summarize([tf, failed, abuse(0)], NOW)
    assert s["level"] == "strong" and s["failed"] == ["AlienVault OTX"]
    assert "Didn't answer: AlienVault OTX (rate limit)" in s["text"]


def test_agreement_and_single_sources():
    [both] = summarize([vt(12), abuse(80)], NOW)
    assert both["level"] == "strong"
    [one] = summarize([abuse(40)], NOW)
    assert one["level"] == "moderate"
    [clean] = summarize([vt(0), abuse(0)], NOW)
    assert clean["level"] == "clean" and clean["text"].startswith("Not flagged by any of 2 sources")


def test_old_reports_weigh_less():
    [s] = summarize([vt(5, when=NOW - timedelta(days=400))], NOW)
    assert s["level"] == "weak" and s["stale"] and "13 months ago (old: weighs less)" in s["text"]


def test_nothing_answered_is_unknown_not_clean():
    err = {"ioc": IP, "type": "ip", "tool": "VirusTotal", "status": "error", "verdict": "unknown",
           "tactical_summary": "Provider Error: timeout (Status 0)"}
    [s] = summarize([err], NOW)
    assert s["level"] == "unknown" and s["answered"] == 0 and "Didn't answer: VirusTotal" in s["text"]


def test_most_concerning_first_and_judge_text():
    out = summarize([vt(0, ioc="198.51.100.1"), vt(20, ioc="198.51.100.2")], NOW)
    assert [s["ioc"] for s in out] == ["198.51.100.2", "198.51.100.1"]
    assert judge_text(out).startswith("- 198.51.100.2 (ip): STRONG.")


def test_each_service_gets_a_row_with_its_answer_link_and_error():
    failed = {"ioc": IP, "type": "ip", "tool": "Shodan", "verdict": "unknown",
              "tactical_summary": "Provider Error: Access Forbidden/Invalid API Key (403)"}
    flagged = dict(vt(41), reference_link=f"https://www.virustotal.com/gui/search/{IP}")
    [s] = summarize([abuse(0), failed, flagged], NOW)
    rows = {r["tool"]: r for r in s["sources"]}
    assert [r["tool"] for r in s["sources"]] == ["VirusTotal", "AbuseIPDB", "Shodan"]   # flagged first, no answer last
    assert rows["VirusTotal"]["result"] == "flagged" and rows["VirusTotal"]["strength"] == "strong"
    assert rows["VirusTotal"]["detail"].startswith("41 of 94 engines flag it (last reported")
    assert rows["VirusTotal"]["url"].startswith("https://www.virustotal.com/")
    assert rows["AbuseIPDB"] == {"tool": "AbuseIPDB", "result": "clean", "strength": None,
                                 "detail": "0% abuse confidence", "url": None}
    assert rows["Shodan"]["result"] == "no_answer"
    assert rows["Shodan"]["error"] == "Access Forbidden/Invalid API Key (403)"


def test_services_without_an_opinion_say_which_kind():
    urlhaus = {"ioc": IP, "type": "ip", "tool": "URLhaus", "verdict": "safe", "tactical_summary": "Not found."}
    urlscan = {"ioc": IP, "type": "ip", "tool": "URLScan", "verdict": "unknown",
               "tactical_summary": "Contacted 2 IPs in IE. Hosted by Microsoft."}
    greynoise = {"ioc": IP, "type": "ip", "tool": "GreyNoise", "verdict": "safe",
                 "tactical_summary": "IP not seen in GreyNoise internet background noise."}
    [s] = summarize([urlhaus, urlscan, greynoise], NOW)
    rows = {r["tool"]: (r["result"], r["detail"]) for r in s["sources"]}
    assert rows["URLhaus"] == ("not_listed", "Not in its database")
    assert rows["URLScan"] == ("no_verdict", "Contacted 2 IPs in IE. Hosted by Microsoft.")
    assert rows["GreyNoise"] == ("not_seen", "Not seen scanning the internet")
