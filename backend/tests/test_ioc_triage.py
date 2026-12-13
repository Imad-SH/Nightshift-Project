"""Which indicators are looked up, and flagged ones reused from earlier scans instead of asked again."""
import asyncio
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from app.agents.agent_investigator import AgentInvestigator
from app.services import ioc_triage
from app.services.ioc_store import key_of


def test_rule_skips_infrastructure_but_not_shared_hosting():
    assert ioc_triage.rule_decision("microsoft.com", "domain")
    assert ioc_triage.rule_decision("https://management.core.windows.net/", "url")
    assert ioc_triage.rule_decision("login.microsoftonline.com", "domain")
    # Anyone can host anything here: always looked up
    assert ioc_triage.rule_decision("https://evil.blob.core.windows.net/a.exe", "url") is None
    assert ioc_triage.rule_decision("phish.azurewebsites.net", "domain") is None
    # Lookalikes are not infrastructure
    assert ioc_triage.rule_decision("micros0ft-login.com", "domain") is None
    assert ioc_triage.rule_decision("13.213.53.18", "ip") is None


class FakeLLM:
    def __init__(self, answer=None, fail=False):
        self.answer, self.fail, self.prompts = answer, fail, []

    async def ainvoke(self, prompt):
        self.prompts.append(prompt)
        if self.fail:
            raise RuntimeError("provider down")
        return SimpleNamespace(content=json.dumps(self.answer), response_metadata={})


CANDIDATES = [
    {"ioc": "microsoft.com", "type": "domain"},
    {"ioc": "jinglepay.com", "type": "domain"},
    {"ioc": "13.213.53.18", "type": "ip"},
    {"ioc": "d41d8cd98f00b204e9800998ecf8427e", "type": "md5"},
    {"ioc": "C:\\Windows\\Temp\\a.exe", "type": "file_path"},
]


def test_the_ai_skips_with_reasons_and_unsure_means_check():
    # Candidates the AI sees: jinglepay.com [1], 13.213.53.18 [2], the hash [3] (microsoft.com went to the rule)
    llm = FakeLLM({"skip": [{"number": 1, "why": "The organisation's own mail domain."},
                            {"number": 2},                       # no reason: checked anyway
                            {"number": 9, "why": "out of range"}]})
    to_check, decisions, notes = asyncio.run(ioc_triage.triage(CANDIDATES, "alert", [(llm, "m")]))
    by_ioc = {d["ioc"]: d for d in decisions}
    assert by_ioc["microsoft.com"]["decision"] == "skip" and by_ioc["microsoft.com"]["by"] == "rule"
    assert by_ioc["jinglepay.com"]["decision"] == "skip" and by_ioc["jinglepay.com"]["by"] == "ai"
    assert by_ioc["13.213.53.18"]["decision"] == "check"
    assert [c["ioc"] for c in to_check] == ["13.213.53.18", "d41d8cd98f00b204e9800998ecf8427e", "C:\\Windows\\Temp\\a.exe"]
    assert "microsoft.com" not in llm.prompts[0]           # the rule's skips never reach the model
    assert "d41d8cd98f00b204e9800998ecf8427e" not in llm.prompts[0]   # hashes are always looked up
    assert notes == []


def test_without_the_model_everything_but_infrastructure_is_checked():
    to_check, decisions, notes = asyncio.run(ioc_triage.triage(CANDIDATES, "alert", [(FakeLLM(fail=True), "m")]))
    assert {c["ioc"] for c in to_check} == {"jinglepay.com", "13.213.53.18", "d41d8cd98f00b204e9800998ecf8427e",
                                            "C:\\Windows\\Temp\\a.exe"}
    assert notes and "every remaining indicator was checked" in notes[0].lower()


def test_flagged_indicators_are_reused_and_say_so():
    when = datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc)
    row = SimpleNamespace(checked_at=when, first_flagged_at=when, records=[
        {"ioc": "13.213.53.18", "type": "ip", "tool": "AbuseIPDB", "verdict": "malicious", "risk_score": 90,
         "reports": 40, "tactical_summary": "Abuse confidence: 90%.", "reference_link": "https://www.abuseipdb.com/check/13.213.53.18"}])
    stored = {key_of("13.213.53.18", "ip"): row}
    records = AgentInvestigator._reused_records(stored)
    assert records[0]["from_store"] == when.isoformat() and records[0]["_refined"]
    from app.services.threat_intel import summarize
    summaries = summarize(records)
    decisions = [{"ioc": "13.213.53.18", "type": "ip", "decision": "check", "why": "", "by": "ai"}]
    AgentInvestigator._mark_stored(summaries, stored, decisions)
    s = summaries[0]
    assert s["text"].startswith("From the check of Dec 01, 2026, kept because it was flagged")
    assert s["from_store"]["checked_at"] == when.isoformat()
    assert s["links"] == [{"tool": "AbuseIPDB", "url": "https://www.abuseipdb.com/check/13.213.53.18"}]
    assert decisions[0]["decision"] == "stored"


def test_keys_are_case_insensitive_and_hashes_share_one_kind():
    assert key_of("Evil.COM", "domain") == key_of("evil.com", "domain")
    assert key_of("ABC", "md5") == "hash:abc" == key_of("abc", "sha256")
