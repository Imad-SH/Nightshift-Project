"""Rules mapping: reading SIEM rule exports, mapping their tags to ATT&CK, AI answers, the Excel export."""
import io
import json
import re
import zipfile

import pytest
from openpyxl import Workbook, load_workbook
from openpyxl.utils import get_column_letter

from app.services import mitre_service as ms
from app.services.rules_mapping import ai
from app.services.rules_mapping.attack import AttackIndex, mappings_from_tags
from app.services.rules_mapping.excel import COVERED, build_workbook
from app.services.rules_mapping.mapping import new_suggestions, rules_from_files, suggestion_keys, summarize, take_answer
from app.services.rules_mapping.parsers import FIELD_SOURCES, ParseError, parse_upload

TACTICS = [
    ("TA0043", "reconnaissance", "Reconnaissance"), ("TA0001", "initial-access", "Initial Access"),
    ("TA0002", "execution", "Execution"), ("TA0003", "persistence", "Persistence"),
    ("TA0004", "privilege-escalation", "Privilege Escalation"), ("TA0005", "stealth", "Stealth"),
    ("TA0112", "defense-impairment", "Defense Impairment"), ("TA0006", "credential-access", "Credential Access"),
    ("TA0007", "discovery", "Discovery"), ("TA0011", "command-and-control", "Command and Control"),
]
TECHNIQUES = [
    ("T1595", "Active Scanning", ["reconnaissance"]), ("T1595.003", "Wordlist Scanning", ["reconnaissance"]),
    ("T1110", "Brute Force", ["credential-access"]), ("T1110.001", "Password Guessing", ["credential-access"]),
    ("T1110.003", "Password Spraying", ["credential-access"]),
    ("T1136", "Create Account", ["persistence"]), ("T1136.001", "Local Account", ["persistence"]),
    ("T1098", "Account Manipulation", ["persistence", "privilege-escalation"]),
    ("T1078", "Valid Accounts", ["initial-access", "persistence", "privilege-escalation", "stealth"]),
    ("T1059", "Command and Scripting Interpreter", ["execution"]), ("T1059.001", "PowerShell", ["execution"]),
    ("T1071", "Application Layer Protocol", ["command-and-control"]),
    ("T1046", "Network Service Discovery", ["discovery"]),
    ("T1562", "Impair Defenses", ["defense-impairment"]), ("T1562.001", "Disable or Modify Tools", ["defense-impairment"]),
]


def small_matrix():
    objects = [{"type": "x-mitre-collection", "x_mitre_version": "20.1"}]
    for tid, sn, name in TACTICS:
        objects.append({"type": "x-mitre-tactic", "id": f"x-mitre-tactic--{sn}", "x_mitre_shortname": sn, "name": name,
                        "external_references": [{"source_name": "mitre-attack", "external_id": tid}]})
    objects.append({"type": "x-mitre-matrix", "tactic_refs": [f"x-mitre-tactic--{sn}" for _, sn, _ in TACTICS]})
    for code, name, tactics in TECHNIQUES:
        objects.append({"type": "attack-pattern", "name": name, "x_mitre_is_subtechnique": "." in code,
                        "external_references": [{"source_name": "mitre-attack", "external_id": code}],
                        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics]})
    return ms.build_matrix({"objects": objects})


@pytest.fixture(scope="module")
def matrix():
    return small_matrix()


@pytest.fixture(scope="module")
def index(matrix):
    return AttackIndex(matrix, "20.1")


def rows(mappings):
    return [(m["tactic"], m["technique"], m["sub"]) for m in mappings]


def parse(name, text):
    data = text.encode() if isinstance(text, str) else text
    return parse_upload(name, data)


# ---- ATT&CK lookups ------------------------------------------------------------------------------

def test_tactic_names_ids_old_names_and_abbreviations(index):
    assert index.tactic_id("TA0006") == "TA0006"
    assert index.tactic_id("Credential Access") == "TA0006"
    assert index.tactic_id("CredentialAccess") == "TA0006"           # Sentinel
    assert index.tactic_id("attack.credential_access") == "TA0006"   # Sigma
    assert index.tactic_id("Defense Evasion") == "TA0005"            # renamed Stealth in ATT&CK v20
    assert index.tactic_id("TA9999") is None
    assert index.tactic_id("PrivEsc") == "TA0004"                    # an abbreviation in a Tactic field


def test_loose_tags_pair_techniques_with_their_tactics(index):
    maps, unknown, _ = mappings_from_tags(index, [], ["credential-access"], ["T1110.001"])
    assert rows(maps) == [("TA0006", "T1110", "T1110.001")]
    # A technique in several tactics follows the tagged one, or all of its own without a tag
    maps, _, _ = mappings_from_tags(index, [], ["persistence"], ["T1078"])
    assert rows(maps) == [("TA0003", "T1078", None)]
    maps, _, _ = mappings_from_tags(index, [], [], ["T1078"])
    assert [r[0] for r in rows(maps)] == ["TA0001", "TA0003", "TA0004", "TA0005"]
    # Unknown IDs are reported; a tactic with no technique stays as a tactic-only row
    maps, unknown, _ = mappings_from_tags(index, [], ["discovery"], ["T9999"])
    assert rows(maps) == [("TA0007", None, None)] and unknown == ["T9999"]


def test_a_pair_with_a_tactic_that_no_longer_carries_the_technique(index):
    # Exports written before ATT&CK v20 file Impair Defenses under Defense Evasion
    maps, _, _ = mappings_from_tags(index, [("Defense Evasion", "T1562.001")], [], [])
    assert rows(maps) == [("TA0112", "T1562", "T1562.001")]


def test_retired_ids_move_to_their_replacement(matrix):
    # MITRE revoked T1089 in favour of T1562.001; T1000 was replaced by T1089 before that (a chain)
    index = AttackIndex(matrix, "20.1", revoked={"T1089": "T1562.001", "T1000": "T1089", "T1999": "T8888"})
    maps, unknown, replaced = mappings_from_tags(index, [], ["defense-evasion"], ["T1089", "T1000", "T1999"])
    assert rows(maps) == [("TA0112", "T1562", "T1562.001")]
    assert replaced == {"T1089": "T1562.001", "T1000": "T1562.001"}
    assert unknown == ["T1999"]  # its replacement is not in this version either


# ---- readers ------------------------------------------------------------------------------------------

WAZUH = """<group name="syslog,sshd,">
  <rule id="5712" level="10" frequency="8" timeframe="120">
    <if_matched_sid>5710</if_matched_sid>
    <same_source_ip />
    <description>sshd: brute force trying to get access to the system.</description>
    <mitre><id>T1110</id></mitre>
    <group>authentication_failures,</group>
  </rule>
</group>
<group name="windows,">
  <rule id="60204" level="10">
    <if_sid>60103</if_sid>
    <description>Multiple Windows logon failures</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
  </rule>
</group>"""


def test_wazuh_rules_with_several_top_level_groups(index):
    [f] = parse("local_rules.xml", WAZUH)
    assert f.format == "Wazuh XML"
    assert [r.rule_id for r in f.rules] == ["5712", "60204"]
    assert f.rules[0].technique_ids == ["T1110"] and f.rules[0].severity == "Level 10"
    assert "if_matched_sid: 5710" in f.rules[0].logic and "frequency: 8" in f.rules[0].logic


def test_wazuh_rules_that_are_not_well_formed_are_read_leniently():
    broken = WAZUH.replace("<same_source_ip />", "<regex>a&b</regex>")
    [f] = parse("rules.xml", broken)
    assert f.format == "Wazuh XML" and len(f.rules) == 2 and f.warnings


def test_xml_with_entities_is_refused():
    with pytest.raises(ParseError):
        parse("evil.xml", '<!DOCTYPE x [<!ENTITY a "b">]><rule id="1"><description>&a;</description></rule>')


SIGMA = """title: Password spraying against Active Directory
id: 1a2b3c4d-0000-4000-8000-000000000001
description: Many accounts fail to log on from one source.
tags:
  - attack.credential-access
  - attack.t1110.003
  - attack.g0016
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4625}
  condition: selection | count(TargetUserName) by IpAddress > 20
falsepositives:
  - Misconfigured service accounts
level: high
---
title: Second rule without tags
logsource: {product: linux}
detection: {sel: {a: b}, condition: sel}
"""


def test_sigma_tags_and_multiple_documents(index):
    [f] = parse("rules.yml", SIGMA)
    assert f.format == "Sigma" and len(f.rules) == 2
    rule = f.rules[0]
    assert rule.technique_ids == ["T1110.003"] and rule.tactic_refs == ["credential-access"]
    assert rule.severity == "high" and "Misconfigured" in rule.false_positives
    assert "EventID: 4625" in rule.logic


def test_elastic_ndjson_export_pairs_tactics_and_techniques(index):
    rule = {"rule_id": "abc", "name": "Potential SSH brute force", "description": "d", "query": "event.outcome:failure",
            "severity": "medium", "threat": [{"framework": "MITRE ATT&CK", "tactic": {"id": "TA0006", "name": "Credential Access"},
                                               "technique": [{"id": "T1110", "subtechnique": [{"id": "T1110.001"}]}]}]}
    text = json.dumps(rule) + "\n" + json.dumps({"exported_count": 1, "missing_rules": []}) + "\n"
    [f] = parse("export.ndjson", text)
    assert f.format == "Elastic detection rules" and len(f.rules) == 1
    rules = rules_from_files(index, [f])
    assert rows(rules[0]["mappings"]) == [("TA0006", "T1110", None), ("TA0006", "T1110", "T1110.001")]


def test_sentinel_arm_template(index):
    arm = {"resources": [{"type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                          "properties": {"displayName": "Brute force then success", "query": "SigninLogs | ...",
                                         "severity": "High", "tactics": ["CredentialAccess", "InitialAccess"],
                                         "techniques": ["T1110"], "subTechniques": ["T1110.001"]}}]}
    [f] = parse("sentinel.json", json.dumps(arm))
    assert f.format == "Microsoft Sentinel (JSON)"
    mapped = rules_from_files(index, [f])[0]["mappings"]
    assert ("TA0006", "T1110", "T1110.001") in rows(mapped)
    assert ("TA0001", None, None) in rows(mapped)  # tagged tactic without one of these techniques


def test_splunk_savedsearches_with_annotations():
    conf = """[default]
dispatch.earliest_time = -24h

[ESCU - Windows Credential Dumping - Rule]
description = Detects LSASS access.
search = | tstats count from datamodel=Endpoint.Processes \\
  where Processes.process_name=procdump.exe
action.correlationsearch.annotations = {"mitre_attack": ["T1003.001"], "analytic_story": ["Credential Dumping"]}
"""
    [f] = parse("savedsearches.conf", conf)
    assert f.format == "Splunk savedsearches.conf"
    assert [r.name for r in f.rules] == ["ESCU - Windows Credential Dumping - Rule"]
    assert f.rules[0].technique_ids == ["T1003.001"] and "procdump.exe" in f.rules[0].logic


def test_splunk_escu_yaml_reads_attack_ids_at_top_level_and_under_tags():
    current = """name: Windows Credential Dumping
id: 0a1b2c3d-0000-0000-0000-000000000001
description: Detects LSASS access.
search: '| tstats count from datamodel=Endpoint.Processes where Processes.process_name=procdump.exe'
known_false_positives: Administrators debugging.
analytic_story:
    - Credential Dumping
mitre_attack_id:
    - T1003.001
"""
    older = """name: Brute Force Logons
id: 0a1b2c3d-0000-0000-0000-000000000002
search: '| tstats count from datamodel=Authentication'
tags:
  mitre_attack_id:
  - T1110
"""
    [f] = parse("current.yml", current)
    assert f.format == "Splunk ESCU" and f.rules[0].technique_ids == ["T1003.001"]
    assert "procdump.exe" in f.rules[0].logic
    [g] = parse("older.yml", older)
    assert g.format == "Splunk ESCU" and g.rules[0].technique_ids == ["T1110"]


def test_yaral_rules():
    text = '''rule ssh_brute_force {
  meta:
    author = "SOC"
    description = "Repeated SSH failures"
    mitre_attack_tactic = "Credential Access"
    mitre_attack_technique = "T1110.001"
  events:
    $e.metadata.event_type = "USER_LOGIN"
  condition:
    #e > 10
}'''
    [f] = parse("ssh.yaral", text)
    assert f.format == "Google SecOps YARA-L"
    rule = f.rules[0]
    assert rule.name == "ssh_brute_force" and rule.technique_ids == ["T1110.001"] and "Credential Access" in rule.tactic_refs


CSV_ABB = """LogRhythm AI Engine - Detection Rules & MITRE ATT&CK Mapping;;;;;;;
DETECTION RULE;;;;MITRE ATT&CK MAPPING;;;
Rule ID;Rule Name;Rule Description;Detection Logic;Tactic;Tactic ID;Technique;Technique ID
1000000006;[PrivEsc] Privilege escalation after attack;Compromise then account change;Block 1 ...;Persistence;TA0003;Create Account;T1136
;;;;Privilege Escalation;TA0004;Account Manipulation;T1098
1000000008;C2: Outbound IRC;IRC ports from an internal host;Block 1 ...;Command and Control;TA0011;Application Layer Protocol;T1071
"""


def test_csv_rule_lists_with_title_rows_and_continuation_rows(index):
    [f] = parse("abb.csv", CSV_ABB)
    assert f.format == "CSV" and [r.rule_id for r in f.rules] == ["1000000006", "1000000008"]
    mapped = rules_from_files(index, [f])
    assert rows(mapped[0]["mappings"]) == [("TA0003", "T1136", None), ("TA0004", "T1098", None)]


def test_files_record_where_each_field_was_read_from(index):
    # Tables: the header row's own words, so the rule's detail can say "from the “Rule Description” column"
    [f] = parse("abb.csv", CSV_ABB)
    assert f.fields["description"] == "the “Rule Description” column"
    assert f.fields["logic"] == "the “Detection Logic” column"
    assert f.fields["attack"] == "the “Tactic”, “Tactic ID”, “Technique” and “Technique ID” columns"
    assert "use_case" not in f.fields   # no such column in this file
    mapped = rules_from_files(index, [f])
    assert "tactics_from_name" not in mapped[0]
    # Other formats: where their reader takes each field from
    [w] = parse("local_rules.xml", WAZUH)
    assert w.fields == {} and FIELD_SOURCES["Wazuh XML"]["description"] == "the <description> element"
    wazuh = rules_from_files(index, [w])[0]
    assert wazuh["description"] == "" and wazuh["description_is_name"] is True


def test_excel_rule_list_with_merged_rule_cells(index):
    book = Workbook()
    ws = book.active
    ws.append(["Detection rules"])
    ws.append(["Rule ID", "Rule Name", "Tactic", "Technique", "Sub-technique ID"])
    ws.append(["1", "Distributed brute force", "Credential Access", "Brute Force", "T1110.001"])
    ws.append([None, None, "Initial Access", "Valid Accounts", None])
    ws.merge_cells("A3:A4")
    ws.merge_cells("B3:B4")
    ws.append(["2", "Untagged rule", None, None, None])
    other = book.create_sheet("Matrix")
    other.append(["TA0043: Reconnaissance"])
    out = io.BytesIO()
    book.save(out)
    [f] = parse("rules.xlsx", out.getvalue())
    assert [r.name for r in f.rules] == ["Distributed brute force", "Untagged rule"]
    mapped = rules_from_files(index, [f])
    # The technique named without an ID is found by its name
    assert rows(mapped[0]["mappings"]) == [("TA0001", "T1078", None), ("TA0006", "T1110", "T1110.001")]
    assert mapped[1]["mappings"] == []


def test_zip_archives_and_unknown_text():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("rules/wazuh.xml", WAZUH)
        z.writestr("rules/sigma.yml", SIGMA)
        z.writestr("__MACOSX/._sigma.yml", "junk")
        z.writestr("notes.txt", "Covers T1059.001 and T1071")
    files = parse("bundle.zip", buf.getvalue())
    assert sorted(f.format for f in files) == ["Sigma", "Text", "Wazuh XML"]
    text = next(f for f in files if f.format == "Text")
    assert text.rules[0].technique_ids == ["T1059.001", "T1071"]


def test_summary_counts(index):
    [f] = parse("rules.yml", SIGMA)
    rules = rules_from_files(index, [f])
    s = summarize(index, rules)
    assert s["rules"] == 2 and s["mapped"] == 1 and s["unmapped"] == 1 and s["tactic_only"] == 0
    assert s["techniques"] == 1 and s["subtechniques"] == 1
    assert next(t for t in s["coverage"] if t["id"] == "TA0006")["covered"] == 1


# ---- AI answers -----------------------------------------------------------------------------------------

def test_ai_answers_are_checked_against_attack(index):
    answer = """<think>reasoning</think>```json
{"rules": [{"key": "r1", "mappings": [
  {"tactic": "TA0043", "technique": "T1595", "subtechnique": "T1595.003", "confidence": 88, "reason": "Wordlist scan."},
  {"tactic": "TA0001", "technique": "T1046", "subtechnique": null, "confidence": "60", "reason": "Wrong tactic."},
  {"tactic": "TA0006", "technique": "T9999", "subtechnique": null, "confidence": 90, "reason": "Invented."},
  {"tactic": "TA0043", "technique": "T1595", "subtechnique": "T1595.003", "confidence": 70, "reason": "Duplicate."}
]}]}
```"""
    parsed = ai.parse_answer(answer)
    maps = ai.to_mappings(index, parsed["r1"])
    assert rows(maps) == [("TA0043", "T1595", "T1595.003"), ("TA0007", "T1046", None)]
    assert all(m["origin"] == "ai" and m["status"] == "pending" for m in maps)
    assert maps[1]["confidence"] == 60


def test_ai_prompt_lists_the_tactics_in_use(index):
    prompt = ai.build_prompt(index, [{"key": "r1", "name": "x", "mappings": []}])
    assert "TA0112 Defense Impairment" in prompt and '"key": "r1"' in prompt
    assert '"no_match"' in prompt   # the model is asked why when it proposes nothing


def test_the_ai_says_why_it_proposes_nothing(index):
    answer = """{"rules": [
      {"key": "r1", "mappings": [], "no_match": "  The rule checks a password policy setting,\\n not attacker activity.  "},
      {"key": "r2", "mappings": [{"tactic": "TA0006", "technique": "T1110", "subtechnique": null, "confidence": 80, "reason": "Failed logons."}]},
      {"key": "r3", "mappings": [], "no_match": ""}
    ]}"""
    reasons = ai.parse_no_match(answer)
    assert reasons == {"r1": "The rule checks a password policy setting, not attacker activity."}
    assert ai.parse_answer(answer)["r1"] == []   # proposals still read the same way

    # Nothing new: the reason is kept on the rule
    rule = {"key": "r1", "mappings": []}
    assert take_answer(rule, [], reasons["r1"]) == []
    assert rule["ai_no_match"] == reasons["r1"]
    # Asked again, the AI only repeats a rejected mapping and gives no reason: the old reason goes
    rejected = {"tactic": "TA0006", "technique": "T1110", "sub": None, "origin": "ai", "status": "rejected"}
    rule["mappings"] = [rejected]
    assert take_answer(rule, [dict(rejected, status="pending")]) == [] and "ai_no_match" not in rule
    # A later answer with a suggestion clears the reason
    rule = {"key": "r2", "mappings": [], "ai_no_match": "Too vague."}
    fresh = ai.to_mappings(index, ai.parse_answer(answer)["r2"])
    assert take_answer(rule, fresh, "ignored") == fresh and "ai_no_match" not in rule


# ---- Excel export ---------------------------------------------------------------------------------------

def saved_border(data: bytes, ref: str) -> dict:
    """The border styles a cell of the first sheet holds in the saved file: {"left": "thin", ...}."""
    z = zipfile.ZipFile(io.BytesIO(data))
    sheet, styles = z.read("xl/worksheets/sheet1.xml").decode(), z.read("xl/styles.xml").decode()
    xfs = re.findall(r"<xf [^>]*?/>|<xf [^>]*?>.*?</xf>", re.search(r"<cellXfs.*?</cellXfs>", styles, re.S).group(0), re.S)
    borders = re.findall(r"<border>.*?</border>|<border/>", re.search(r"<borders.*?</borders>", styles, re.S).group(0), re.S)
    xf = xfs[int(re.search(rf'<c r="{ref}"[^>]*?s="(\d+)"', sheet).group(1))]
    border = borders[int(re.search(r'borderId="(\d+)"', xf).group(1))]
    return {side: (m.group(1) if (m := re.search(rf'<{side} style="(\w+)"', border)) else None)
            for side in ("left", "right", "top", "bottom")}


def test_workbook_layout(index, matrix):
    [f] = parse("abb.csv", CSV_ABB)
    rules = rules_from_files(index, [f])
    # A pending AI suggestion is not exported
    rules[1]["mappings"].append({"id": "x", "tactic": "TA0007", "technique": "T1046", "sub": None,
                                 "origin": "ai", "status": "pending"})
    book = load_workbook(io.BytesIO(build_workbook("LogRhythm AI Engine", index, matrix, rules)))
    assert book.sheetnames == ["Detection rules", "Enterprise ATT&CK (v20) Mapping"]

    ws = book["Detection rules"]
    assert ws["A1"].value == "LogRhythm AI Engine – Detection Rules & MITRE ATT&CK Mapping"
    headers = [c.value for c in ws[3]]
    assert headers[:4] == ["Rule ID", "Rule Name", "Rule Description", "Detection Logic"]
    assert headers[-6:] == ["Tactic", "Tactic ID", "Technique", "Technique ID", "Sub-technique", "Sub-technique ID"]
    assert "Mapped by" not in headers  # the sheet has no provenance column
    assert "Use Case" not in headers  # empty for every rule
    assert "A4:A5" in {str(r) for r in ws.merged_cells.ranges}  # the rule spans its two mappings
    tactic_col = headers.index("Tactic") + 1
    assert [ws.cell(row=r, column=tactic_col).value for r in (4, 5, 6)] == ["Persistence", "Privilege Escalation", "Command and Control"]
    assert ws.max_row == 6 and ws.auto_filter.ref.startswith("A3")
    # Every cell has a drawn border, merged ones too, and each rule closes with a navy line across
    # all the columns (rule 1 spans rows 4-5, rule 2 is row 6). Read from the saved XML: openpyxl
    # rebuilds merged cells' borders when it loads a file.
    data = build_workbook("LogRhythm AI Engine", index, matrix, rules)
    for r in (4, 5, 6):
        for c in range(1, len(headers) + 1):
            border = saved_border(data, f"{get_column_letter(c)}{r}")
            assert border["left"] == border["right"] == "thin", (r, c)
    for r in (5, 6):
        assert {saved_border(data, f"{get_column_letter(c)}{r}")["bottom"] for c in range(1, len(headers) + 1)} == {"medium"}
    assert saved_border(data, "A4")["bottom"] is None                                   # inside the merged rule cell
    assert saved_border(data, f"{get_column_letter(tactic_col)}4")["bottom"] == "thin"  # between its two mappings

    mx = book["Enterprise ATT&CK (v20) Mapping"]
    assert mx["A1"].value == "TA0043: Reconnaissance"
    cells = {c.value: c for col in mx.iter_cols() for c in col if c.value}
    create = cells["T1136: Create Account"]
    assert create.fill.start_color.rgb.endswith(COVERED) and "1000000006" in create.comment.text
    assert cells["T1046: Network Service Discovery"].comment is None  # pending suggestion
    assert cells["T1136.001: Local Account"].fill.fill_type is None


def test_attack_comes_only_from_the_attack_fields_never_from_the_rule_name(index):
    # A tactic abbreviation or a technique ID in a rule's name or description is not a tag
    csv_text = "Rule ID;Rule Name;Rule Description\n1;[CredAcc] Password guessing T1110;Looks like T1110.001\n"
    [f] = parse("names.csv", csv_text)
    assert rules_from_files(index, [f])[0]["mappings"] == []
    # A column named like an ATT&CK field is read, even when its header is not a known one
    [g] = parse("mitre.csv", "Rule ID;Rule Name;MITRE mapping\n1;[C2] Outbound IRC;T1071\n")
    assert rows(rules_from_files(index, [g])[0]["mappings"]) == [("TA0011", "T1071", None)]
    assert g.fields["attack"] == "the “MITRE mapping” column"
    # Generic JSON and XML: only keys and elements named like ATT&CK fields
    [j] = parse("rules.json", json.dumps([{"name": "Brute force T1110", "description": "T1059", "mitre": {"technique": "T1071"}}]))
    assert j.rules[0].technique_ids == ["T1071"]
    xml = "<export><rule><name>Scan T1046</name><desc>T1059</desc><mitre_technique>T1595</mitre_technique></rule></export>"
    [x] = parse("rules.xml", xml)
    assert x.rules[0].technique_ids == ["T1595"]


def test_which_rules_an_ai_run_asks_about():
    def m(tactic, technique, origin, status):
        return {"id": f"{technique}{status}", "tactic": tactic, "technique": technique, "sub": None, "origin": origin, "status": status}
    rules = [
        {"key": "tagged", "mappings": [m("TA0006", "T1110", "tag", "accepted")]},
        {"key": "seen", "ai_done": True, "mappings": [m("TA0011", None, "tag", "accepted"), m("TA0011", "T1071", "ai", "rejected")]},
        {"key": "new", "mappings": []},
        {"key": "waiting", "mappings": [m("TA0007", "T1046", "ai", "pending")]},
    ]
    # Not mapped yet: the first run skips rules the AI already saw, asking again includes them
    assert suggestion_keys(rules) == ["new"]
    assert suggestion_keys(rules, again=True) == ["seen", "new"]
    # All rules: mapped ones too, but not those with suggestions waiting for review
    assert suggestion_keys(rules, "all") == ["tagged", "seen", "new"]
    # Picked one by one: whatever their state
    assert suggestion_keys(rules, wanted=["tagged", "missing"]) == ["tagged"]

    # Asking again never brings back what the rule has, or what an analyst rejected
    proposed = [m("TA0011", "T1071", "ai", "pending"), m("TA0011", "T1572", "ai", "pending"), m("TA0011", None, "ai", "pending")]
    assert [p["technique"] for p in new_suggestions(rules[1], proposed)] == ["T1572"]


def test_asking_again_tells_the_ai_what_the_rule_has_and_what_was_rejected(index):
    rule = {"key": "r1", "name": "[C2] Outbound IRC", "mappings": [
        {"id": "a", "tactic": "TA0011", "technique": None, "sub": None, "origin": "tag", "status": "accepted"},
        {"id": "b", "tactic": "TA0011", "technique": "T1071", "sub": None, "origin": "ai", "status": "rejected"},
    ]}
    prompt = ai.build_prompt(index, [rule])
    assert '"rejected_by_analyst": [\n   "TA0011 T1071 Application Layer Protocol"' in prompt
    assert "already_mapped" not in prompt.split("Rules:")[1]   # nothing accepted with a technique
    assert "Never propose a mapping listed" in prompt


def test_a_tactic_tag_gives_way_to_an_accepted_technique_in_the_export(index, matrix):
    rule = {"key": "r1", "rule_id": "1", "name": "[C2] Outbound IRC", "mappings": [
        {"id": "a", "tactic": "TA0011", "technique": None, "sub": None, "origin": "tag", "status": "accepted"},
        {"id": "b", "tactic": "TA0011", "technique": "T1071", "sub": None, "origin": "ai", "status": "accepted"},
        {"id": "c", "tactic": "TA0007", "technique": None, "sub": None, "origin": "tag", "status": "accepted"},
    ]}
    ws = load_workbook(io.BytesIO(build_workbook("Set", index, matrix, [rule])))["Detection rules"]
    headers = [c.value for c in ws[3]]
    tactic, technique = headers.index("Tactic"), headers.index("Technique ID")
    rows = [(r[tactic], r[technique]) for r in ws.iter_rows(min_row=4, values_only=True)]
    assert rows == [("Discovery", None), ("Command and Control", "T1071")]


# ---- the model rules mapping uses -------------------------------------------------------------------

def test_rules_mapping_model_follows_llm_settings(set_setting):
    set_setting("ai_architecture", "API")
    set_setting("agent3_model", "vendor/judge-model")
    set_setting("local_agent3_model", "llama3")
    set_setting("rules_mapping_model", "")
    set_setting("local_rules_mapping_model", "")
    # No model of its own: Agent-03's, in the environment LLM Settings select
    assert ai.current_choice() == {"source": "agent3", "architecture": "API", "model": "vendor/judge-model"}
    # Its own cloud model
    set_setting("rules_mapping_model", "vendor/fast-model")
    assert ai.current_choice() == {"source": "rules_mapping", "architecture": "API", "model": "vendor/fast-model"}
    # The local environment has its own field, and falls back to Agent-03's local model
    set_setting("ai_architecture", "LOCAL")
    assert ai.current_choice() == {"source": "agent3", "architecture": "LOCAL", "model": "llama3"}
    set_setting("local_rules_mapping_model", "qwen2.5:14b")
    assert ai.current_choice()["model"] == "qwen2.5:14b" and ai.model_info()["local"] is True


def test_administrator_instructions_reach_the_prompt(index, set_setting):
    set_setting("rules_mapping_prompt", "")
    assert "Additional instructions" not in ai.build_prompt(index, [{"key": "r1", "name": "x", "mappings": []}])
    set_setting("rules_mapping_prompt", "Our SIEM is LogRhythm; prefer sub-techniques.")
    prompt = ai.build_prompt(index, [{"key": "r1", "name": "x", "mappings": []}])
    assert "Additional instructions from the administrator:\nOur SIEM is LogRhythm; prefer sub-techniques." in prompt


def test_provider_errors_in_plain_words():
    assert "no model called" in ai.explain_error(Exception("Error code: 404 - model_not_found"), "x/y", "h")
    assert "refused the key" in ai.explain_error(Exception("Error code: 401 Unauthorized"), "x/y", "h")
    # Nebius answers 403 for a model the account may not use: that is not a key problem
    assert "no access" in ai.explain_error(Exception("Error code: 403 - You do not have access to model `q/m`."), "q/m", "h")
    assert "could not be reached" in ai.explain_error(Exception("Connection error."), "x/y", "api.example")


# ---- Sharing -------------------------------------------------------------------------------------------

def test_who_may_open_and_change_a_rule_set():
    from app.services.rules_mapping.store import EDIT, OWNER, VIEW, effective_role
    people = {"sara": "view", "omar": "edit"}
    # Private: the owner and the people it is shared with, each with their own access
    assert effective_role("imad", "private", "view", people, "imad") == OWNER
    assert effective_role("imad", "private", "view", people, "sara") == VIEW
    assert effective_role("imad", "private", "view", people, "omar") == EDIT
    assert effective_role("imad", "private", "view", people, "lina") is None
    # Shared with everyone: anyone signed in, with everyone's access unless theirs is stronger
    assert effective_role("imad", "shared", "view", people, "lina") == VIEW
    assert effective_role("imad", "shared", "view", people, "omar") == EDIT
    assert effective_role("imad", "shared", "edit", people, "sara") == EDIT
    # An unknown role never gives more than viewing
    assert effective_role("imad", "private", "view", {"x": "admin"}, "x") == VIEW
    assert effective_role("imad", "shared", None, {}, "lina") == VIEW
