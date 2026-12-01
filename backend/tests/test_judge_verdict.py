"""The judge's verdict: blocked_by names what stopped an Already Blocked threat, and is optional
(models that leave it out, and verdicts written before it existed, still parse)."""
import json

from langchain.output_parsers import PydanticOutputParser

from app.agents.agent_judge import AgentVerdict

BASE = {
    "verdict": "Already Blocked",
    "confidence_score": 90,
    "severity": "Low",
    "analysis_reasoning": "The phishing email was quarantined.",
    "key_evidence": ["DeliveryAction: Blocked"],
    "mitigation_steps": ["Block the sender"],
    "mitre_tactics": ["Initial Access"],
}


def parse(data: dict) -> dict:
    return PydanticOutputParser(pydantic_object=AgentVerdict).parse(json.dumps(data)).dict()


def test_blocked_by_is_kept():
    result = parse({**BASE, "blocked_by": "Microsoft Defender for Office 365"})
    assert result["blocked_by"] == "Microsoft Defender for Office 365"


def test_blocked_by_is_optional():
    result = parse(BASE)
    assert result["blocked_by"] == ""
    assert result["verdict"] == "Already Blocked"
