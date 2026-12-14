"""
Reading SIEM rule exports. Each reader turns one file into rules with the ATT&CK tags the file
carries; mapping the tags onto the ATT&CK version in use happens afterwards (attack.py).

Recognised: Wazuh rule XML, Sigma YAML, Elastic detection rules (Kibana NDJSON export, JSON, the
detection-rules repository's TOML), Microsoft Sentinel (ARM template JSON, YAML), Splunk
(savedsearches.conf, ESCU YAML), Google SecOps YARA-L, CSV and Excel rule lists (one row per rule or
per mapping, merged cells included), and zip archives of any of these. Anything else falls back to a
generic reader: rule-like elements in XML or JSON, or the ATT&CK IDs found in the text.
"""
import csv
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

import yaml
from defusedxml import ElementTree as SafeET

from .attack import tactic_ids_in, technique_ids_in, norm

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

MAX_TEXT = 8000
MAX_ZIP_ENTRIES = 5000
MAX_ZIP_BYTES = 200 * 1024 * 1024


class ParseError(ValueError):
    """A file that cannot be read (shown to the user as is)."""


@dataclass
class ParsedRule:
    rule_id: str = ""
    name: str = ""
    description: str = ""
    use_case: str = ""
    logic: str = ""
    false_positives: str = ""
    severity: str = ""
    # (tactic reference, technique ID) pairs the source made itself, and loose tags
    pairs: List[Tuple[Optional[str], Optional[str]]] = field(default_factory=list)
    tactic_refs: List[str] = field(default_factory=list)
    technique_ids: List[str] = field(default_factory=list)
    # Technique names given without an ID (a spreadsheet column), resolved by name later
    technique_names: List[Tuple[Optional[str], str]] = field(default_factory=list)


@dataclass
class ParsedFile:
    name: str
    format: str
    rules: List[ParsedRule] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    # Where each field was read from, in words ("the “Rule Description” column"): the table readers
    # take it from the header row, the other formats from FIELD_SOURCES
    fields: Dict[str, str] = field(default_factory=dict)


# Where the readers below take each field from, per format (tables name their own columns)
_JSON_FIELDS = {"description": "the “description” field", "false_positives": "the “false_positives” field",
                "severity": "the “severity” field"}
_SENTINEL = {"name": "the “displayName” field", "description": "the “description” field", "logic": "the “query” field",
             "severity": "the “severity” field", "attack": "the “tactics” and “relevantTechniques” fields"}
_ELASTIC = {"name": "the “name” field", **_JSON_FIELDS, "logic": "the “query” field", "attack": "the “threat” field"}
FIELD_SOURCES: Dict[str, Dict[str, str]] = {
    "Wazuh XML": {"name": "the <description> element", "description": "the <description> element",
                  "logic": "the rule’s attributes and conditions (<if_sid>, <match>, <field> and the like)",
                  "severity": "the rule’s level attribute", "attack": "the <mitre> IDs"},
    "Elastic detection rules": _ELASTIC,
    "Elastic detection rules (TOML)": _ELASTIC,
    "Microsoft Sentinel (JSON)": _SENTINEL,
    "Microsoft Sentinel (YAML)": _SENTINEL,
    "Sigma": {"name": "the “title” field", "description": "the “description” field",
              "logic": "the “logsource” and “detection” sections", "false_positives": "the “falsepositives” field",
              "severity": "the “level” field", "attack": "the “attack.” tags"},
    "Splunk ESCU": {"name": "the “name” field", "description": "the “description” field", "logic": "the “search” field",
                    "false_positives": "the “known_false_positives” field", "attack": "the “mitre_attack_id” list"},
    "Splunk savedsearches.conf": {"name": "the stanza name", "description": "the “description” setting",
                                  "logic": "the “search” setting", "severity": "the “alert.severity” setting",
                                  "attack": "the MITRE annotations"},
    "Google SecOps YARA-L": {"name": "the “rule_name” meta value, or the rule’s name",
                             "description": "the “description” meta value",
                             "logic": "the rule’s events, match and condition sections",
                             "severity": "the “severity” meta value",
                             "attack": "the meta values that name MITRE tactics or techniques"},
}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return "\n".join(_text(v) for v in value if v not in (None, ""))
    if isinstance(value, dict):
        return yaml.safe_dump(value, sort_keys=False, allow_unicode=True, default_flow_style=False).strip()
    return str(value).strip()


def _clip(value: Any) -> str:
    text = _text(value)
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + " …"


def _decode(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig",):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            pass
    return data.decode("cp1252", errors="replace")


# ---- Wazuh XML ------------------------------------------------------------------------------

WAZUH_SKIP = {"description", "mitre", "group", "info", "options", "list"}


def _xml_root(text: str):
    """Wazuh rule files hold several top-level <group> elements: wrap them so they parse."""
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text)
    if "<!DOCTYPE" in body or "<!ENTITY" in body:
        raise ParseError("XML with a DOCTYPE or entities is not accepted")
    return SafeET.fromstring(f"<nightshift-root>{body}</nightshift-root>")


def _wazuh_rule(rule) -> ParsedRule:
    description = (rule.findtext("description") or "").strip()
    ids = [i.text.strip() for i in rule.findall("./mitre/id") if i.text]
    logic = []
    for attr in ("frequency", "timeframe"):
        if rule.get(attr):
            logic.append(f"{attr}: {rule.get(attr)}")
    for child in rule:
        if child.tag in WAZUH_SKIP:
            continue
        attrs = " ".join(f'{k}="{v}"' for k, v in child.attrib.items())
        logic.append(f"{child.tag}{(' ' + attrs) if attrs else ''}: {(child.text or '').strip()}".rstrip(": "))
    level = rule.get("level")
    return ParsedRule(rule_id=rule.get("id", ""), name=description or f"Rule {rule.get('id', '')}",
                      description=description, logic=_clip("\n".join(logic)),
                      severity=f"Level {level}" if level else "", technique_ids=ids)


def _wazuh_regex(text: str) -> List[ParsedRule]:
    """Wazuh rules from a file that is not well-formed XML (an unescaped '&' in a regex, for example)."""
    rules = []
    for m in re.finditer(r"<rule\b([^>]*)>(.*?)</rule>", text, re.DOTALL | re.IGNORECASE):
        attrs = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', m.group(1)))
        body = m.group(2)
        description = re.search(r"<description>(.*?)</description>", body, re.DOTALL)
        description = re.sub(r"\s+", " ", description.group(1)).strip() if description else ""
        ids = re.findall(r"<id>\s*(T\d{4}(?:\.\d{3})?)\s*</id>", body, re.IGNORECASE)
        logic = re.sub(r"<(description|mitre|group|info|options)\b.*?</\1>", "", body, flags=re.DOTALL)
        logic = "\n".join(l.strip() for l in re.sub(r"<[^>]+>", " ", logic).splitlines() if l.strip())
        rules.append(ParsedRule(rule_id=attrs.get("id", ""), name=description or f"Rule {attrs.get('id', '')}",
                                description=description, logic=_clip(logic),
                                severity=f"Level {attrs['level']}" if attrs.get("level") else "", technique_ids=ids))
    return rules


# ---- generic XML (LogRhythm, QRadar and other exports) ------------------------------------

NAME_KEYS = ("name", "title", "displayname", "rulename", "alarmname", "detectionname")
ID_KEYS = ("ruleid", "id", "guid", "uid", "identifier", "rulenumber")
DESC_KEYS = ("description", "desc", "details", "summary", "notes")
LOGIC_KEYS = ("query", "search", "logic", "condition", "expression", "criteria", "filter", "detection")


def _local(tag: str) -> str:
    return norm(tag.split("}")[-1])


def _attack_key(key: str) -> bool:
    """A field whose name says it holds ATT&CK tags ("mitre", "techniques", "attack.tactic", "tags")."""
    k = norm(str(key).split("}")[-1])
    return k in ("tag", "tags", "ttp", "ttps") or any(w in k for w in ("mitre", "attack", "attck", "technique", "tactic", "threat"))


def _attack_xml(el) -> str:
    """The text of a rule element's ATT&CK fields only: never its name, description or logic."""
    parts = [v for k, v in el.attrib.items() if _attack_key(k)]
    for child in el.iter():
        if child is el:
            continue
        if _attack_key(child.tag):
            parts.append(" ".join(child.itertext()))
        parts += [v for k, v in child.attrib.items() if _attack_key(k)]
    return " ".join(parts)


def _attack_json(obj: Any) -> str:
    """The values under a rule's ATT&CK keys only, at any depth."""
    parts: List[str] = []

    def walk(value: Any, inside: bool) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, inside or _attack_key(k))
        elif isinstance(value, list):
            for v in value:
                walk(v, inside)
        elif inside and value is not None:
            parts.append(str(value))

    walk(obj, False)
    return " ".join(parts)


def _xml_field(el, keys) -> str:
    for key in keys:
        for attr, value in el.attrib.items():
            if _local(attr) == key and value.strip():
                return value.strip()
    for child in el:
        if _local(child.tag) in keys:
            text = "".join(child.itertext()).strip()
            if text:
                return text
    return ""


def _generic_xml(root) -> List[ParsedRule]:
    rules = []
    for el in root.iter():
        tag = _local(el.tag)
        if "rule" not in tag or tag.endswith("rules") or tag.endswith("ruleset"):
            continue
        name = _xml_field(el, NAME_KEYS)
        if not name:
            continue
        tags = _attack_xml(el)
        rules.append(ParsedRule(rule_id=_xml_field(el, ID_KEYS), name=name,
                                description=_clip(_xml_field(el, DESC_KEYS)), logic=_clip(_xml_field(el, LOGIC_KEYS)),
                                technique_ids=technique_ids_in(tags), tactic_refs=tactic_ids_in(tags)))
    return rules


def parse_xml(name: str, text: str) -> ParsedFile:
    try:
        root = _xml_root(text)
    except ParseError:
        raise
    except Exception:
        if re.search(r"<rule\b", text, re.IGNORECASE):
            return ParsedFile(name, "Wazuh XML", _wazuh_regex(text),
                              ["The file is not well-formed XML; rules were read leniently."])
        raise ParseError("This XML file could not be read")
    wazuh = [r for r in root.iter("rule") if r.get("id") and (r.get("level") is not None or r.find("description") is not None)]
    if wazuh:
        return ParsedFile(name, "Wazuh XML", [_wazuh_rule(r) for r in wazuh])
    return ParsedFile(name, "XML", _generic_xml(root))


# ---- Elastic ---------------------------------------------------------------------------------

def _elastic_threat(threat: Any, rule: ParsedRule) -> None:
    for entry in threat or []:
        if not isinstance(entry, dict):
            continue
        tactic = (entry.get("tactic") or {})
        tactic_ref = tactic.get("id") or tactic.get("name")
        techniques = entry.get("technique") or []
        if not techniques and tactic_ref:
            rule.pairs.append((tactic_ref, None))
        for technique in techniques:
            if not isinstance(technique, dict):
                continue
            rule.pairs.append((tactic_ref, technique.get("id")))
            for sub in technique.get("subtechnique") or []:
                if isinstance(sub, dict):
                    rule.pairs.append((tactic_ref, sub.get("id")))


def _elastic_rule(obj: Dict[str, Any]) -> ParsedRule:
    rule = ParsedRule(rule_id=str(obj.get("rule_id") or obj.get("id") or ""), name=_text(obj.get("name")),
                      description=_clip(obj.get("description")),
                      logic=_clip(obj.get("query") or obj.get("threshold") or ""),
                      false_positives=_clip(obj.get("false_positives")),
                      severity=_text(obj.get("severity")))
    _elastic_threat(obj.get("threat"), rule)
    return rule


def _is_elastic(obj: Any) -> bool:
    return isinstance(obj, dict) and "name" in obj and ("threat" in obj or "rule_id" in obj) and "resources" not in obj


# ---- Microsoft Sentinel ------------------------------------------------------------------------

def _sentinel_rule(props: Dict[str, Any]) -> ParsedRule:
    techniques = list(props.get("techniques") or props.get("relevantTechniques") or []) + list(props.get("subTechniques") or [])
    return ParsedRule(rule_id=str(props.get("id") or props.get("alertRuleTemplateName") or ""),
                      name=_text(props.get("displayName") or props.get("name")),
                      description=_clip(props.get("description")), logic=_clip(props.get("query")),
                      severity=_text(props.get("severity")), tactic_refs=[str(t) for t in props.get("tactics") or []],
                      technique_ids=[str(t) for t in techniques])


def _sentinel_rules(obj: Any) -> List[ParsedRule]:
    """ARM template ({"resources": [...]}), the REST API's {"value": [...]}, or one rule."""
    items: List[Dict[str, Any]] = []
    if isinstance(obj, dict) and isinstance(obj.get("resources"), list):
        items = [r.get("properties") or {} for r in obj["resources"] if "alertRules" in str(r.get("type", ""))]
    elif isinstance(obj, dict) and isinstance(obj.get("value"), list):
        items = [r.get("properties") or r for r in obj["value"]]
    elif isinstance(obj, dict) and isinstance(obj.get("properties"), dict):
        items = [obj["properties"]]
    return [_sentinel_rule(p) for p in items if p.get("displayName") or p.get("name")]


# ---- generic JSON ---------------------------------------------------------------------------------

def _first(obj: Dict[str, Any], keys) -> str:
    lowered = {norm(k): v for k, v in obj.items()}
    for key in keys:
        value = lowered.get(key)
        if value not in (None, "", [], {}):
            return _text(value)
    return ""


def _generic_json(objs: Iterable[Any]) -> List[ParsedRule]:
    rules = []
    for obj in objs:
        if not isinstance(obj, dict):
            continue
        name = _first(obj, NAME_KEYS)
        if not name:
            continue
        tags = _attack_json(obj)
        rules.append(ParsedRule(rule_id=_first(obj, ID_KEYS), name=name, description=_clip(_first(obj, DESC_KEYS)),
                                logic=_clip(_first(obj, LOGIC_KEYS)), severity=_first(obj, ("severity", "level", "priority")),
                                technique_ids=technique_ids_in(tags), tactic_refs=tactic_ids_in(tags)))
    return rules


def _json_objects(obj: Any) -> List[Any]:
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        for key in ("rules", "data", "items", "detections", "results", "value"):
            if isinstance(obj.get(key), list):
                return obj[key]
        return [obj]
    return []


def parse_json_value(name: str, obj: Any) -> ParsedFile:
    sentinel = _sentinel_rules(obj)
    if sentinel:
        return ParsedFile(name, "Microsoft Sentinel (JSON)", sentinel)
    objs = _json_objects(obj)
    elastic = [o for o in objs if _is_elastic(o)]
    if elastic:
        return ParsedFile(name, "Elastic detection rules", [_elastic_rule(o) for o in elastic])
    return ParsedFile(name, "JSON", _generic_json(objs))


def parse_ndjson(name: str, text: str) -> ParsedFile:
    objs = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            objs.append(json.loads(line))
        except json.JSONDecodeError:
            raise ParseError("This NDJSON file has a line that is not JSON")
    # Kibana appends an export summary line ({"exported_count": ...}); it has no name and drops out
    elastic = [o for o in objs if _is_elastic(o)]
    if elastic:
        return ParsedFile(name, "Elastic detection rules", [_elastic_rule(o) for o in elastic])
    return ParsedFile(name, "JSON", _generic_json(objs))


def parse_toml(name: str, text: str) -> ParsedFile:
    if tomllib is None:  # pragma: no cover
        raise ParseError("TOML is not supported on this server")
    try:
        data = tomllib.loads(text)
    except Exception:
        raise ParseError("This TOML file could not be read")
    rule = data.get("rule") if isinstance(data.get("rule"), dict) else None
    if not rule:
        return ParsedFile(name, "TOML", [])
    return ParsedFile(name, "Elastic detection rules (TOML)", [_elastic_rule(rule)])


# ---- YAML: Sigma, Sentinel, Splunk ESCU -----------------------------------------------------------

def _sigma_rule(doc: Dict[str, Any]) -> ParsedRule:
    tags = [str(t) for t in doc.get("tags") or []]
    techniques, tactics = [], []
    for tag in tags:
        value = tag.lower()
        if not value.startswith("attack."):
            continue
        rest = value[len("attack."):]
        if re.fullmatch(r"t\d{4}(\.\d{3})?", rest):
            techniques.append(rest.upper())
        elif re.fullmatch(r"ta\d{4}", rest):
            tactics.append(rest.upper())
        elif not re.fullmatch(r"[gs]\d{4}", rest):  # groups and software are not mapped
            tactics.append(rest)
    logic = {"logsource": doc.get("logsource"), "detection": doc.get("detection")}
    return ParsedRule(rule_id=_text(doc.get("id")), name=_text(doc.get("title")), description=_clip(doc.get("description")),
                      logic=_clip({k: v for k, v in logic.items() if v}), false_positives=_clip(doc.get("falsepositives")),
                      severity=_text(doc.get("level")), tactic_refs=tactics, technique_ids=techniques)


def _yaml_rule(doc: Dict[str, Any]) -> Tuple[Optional[str], Optional[ParsedRule]]:
    if "detection" in doc and "title" in doc:
        return "Sigma", _sigma_rule(doc)
    if "query" in doc and ("relevantTechniques" in doc or "tactics" in doc):
        return "Microsoft Sentinel (YAML)", _sentinel_rule(doc)
    tags = doc.get("tags") if isinstance(doc.get("tags"), dict) else {}
    # Current ESCU files list the techniques at the top level; older ones nest them under "tags"
    attack_ids = doc.get("mitre_attack_id") or tags.get("mitre_attack_id") or []
    if isinstance(attack_ids, str):
        attack_ids = [attack_ids]
    if "search" in doc and ("mitre_attack_id" in doc or "mitre_attack_id" in tags or "name" in doc):
        return "Splunk ESCU", ParsedRule(
            rule_id=_text(doc.get("id")), name=_text(doc.get("name")), description=_clip(doc.get("description")),
            logic=_clip(doc.get("search")), false_positives=_clip(doc.get("known_false_positives")),
            technique_ids=[str(t) for t in attack_ids])
    if any(norm(k) in NAME_KEYS for k in doc):
        rules = _generic_json([doc])
        return ("YAML", rules[0]) if rules else (None, None)
    return None, None


def parse_yaml(name: str, text: str) -> ParsedFile:
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        raise ParseError("This YAML file could not be read")
    rules, formats = [], []
    for doc in docs:
        for item in (doc if isinstance(doc, list) else [doc]):
            if not isinstance(item, dict):
                continue
            fmt, rule = _yaml_rule(item)
            if rule:
                rules.append(rule)
                formats.append(fmt)
    fmt = max(set(formats), key=formats.count) if formats else "YAML"
    return ParsedFile(name, fmt, rules)


# ---- Splunk savedsearches.conf ---------------------------------------------------------------------

def parse_splunk_conf(name: str, text: str) -> ParsedFile:
    stanzas: List[Tuple[str, Dict[str, str]]] = []
    current: Optional[Dict[str, str]] = None
    key = None
    for raw in text.splitlines():
        line = raw.rstrip("\n")
        if key and current is not None and current[key].endswith("\\"):
            current[key] = current[key][:-1] + "\n" + line.strip()
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            key = None
            continue
        header = re.fullmatch(r"\[(.+)\]", stripped)
        if header:
            current = {}
            stanzas.append((header.group(1).strip(), current))
            key = None
            continue
        if current is not None and "=" in stripped:
            key, value = stripped.split("=", 1)
            key = key.strip()
            current[key] = value.strip()
    rules = []
    for stanza, keys in stanzas:
        if stanza == "default" or "search" not in keys:
            continue
        annotations = " ".join(v for k, v in keys.items() if "annotation" in k or "mitre" in k)
        rules.append(ParsedRule(rule_id=keys.get("action.correlationsearch.label", ""), name=stanza,
                                description=_clip(keys.get("description")), logic=_clip(keys.get("search")),
                                severity=keys.get("alert.severity", ""),
                                technique_ids=technique_ids_in(annotations), tactic_refs=tactic_ids_in(annotations)))
    return ParsedFile(name, "Splunk savedsearches.conf", rules)


# ---- Google SecOps YARA-L ---------------------------------------------------------------------------

YARAL_RULE = re.compile(r"\brule\s+([A-Za-z0-9_]+)\s*\{", re.MULTILINE)


def parse_yaral(name: str, text: str) -> ParsedFile:
    rules = []
    starts = list(YARAL_RULE.finditer(text))
    for i, m in enumerate(starts):
        body = text[m.end(): starts[i + 1].start() if i + 1 < len(starts) else len(text)]
        meta_match = re.search(r"\bmeta\s*:(.*?)(?=\n\s*(events|match|outcome|condition|options)\s*:)", body, re.DOTALL)
        meta = dict(re.findall(r'^\s*([A-Za-z0-9_]+)\s*=\s*"([^"]*)"', meta_match.group(1), re.MULTILINE)) if meta_match else {}
        mitre = " ".join(v for k, v in meta.items() if any(w in k.lower() for w in ("mitre", "technique", "tactic", "attack")))
        tactic_refs = tactic_ids_in(mitre) + [v for k, v in meta.items() if "tactic" in k.lower() and not tactic_ids_in(v)]
        logic = body[meta_match.end():] if meta_match else body
        rules.append(ParsedRule(rule_id=meta.get("rule_id", meta.get("id", "")), name=meta.get("rule_name") or m.group(1),
                                description=_clip(meta.get("description")), logic=_clip(logic.strip().rstrip("}").strip()),
                                severity=meta.get("severity", ""), technique_ids=technique_ids_in(mitre), tactic_refs=tactic_refs))
    return ParsedFile(name, "Google SecOps YARA-L", rules)


# ---- spreadsheets (CSV, Excel) -----------------------------------------------------------------------

COLUMNS = {
    "rule_id": ["ruleid", "id", "ruleno", "rulenumber", "uid", "guid", "alarmid"],
    "name": ["rulename", "name", "title", "rule", "ruletitle", "displayname", "detectionname", "alarmname", "usecasename"],
    "description": ["ruledescription", "description", "details", "summary"],
    "use_case": ["usecase", "scenario"],
    "logic": ["detectionlogic", "logic", "query", "search", "condition", "correlation", "spl", "kql", "detection"],
    "false_positives": ["falsepositiveprobability", "falsepositives", "falsepositive", "fpprobability", "fp"],
    "severity": ["severity", "level", "priority", "risk", "risklevel"],
    "tactic_id": ["tacticid", "tacticids"],
    "tactic": ["tactic", "tactics", "mitretactic", "mitretactics", "attacktactic"],
    "technique_id": ["techniqueid", "techniqueids", "mitreid", "mitreids", "attackid", "mitretechniqueid", "attacktechniqueid"],
    "technique": ["technique", "techniques", "mitretechnique", "mitretechniques", "techniquename", "attacktechnique"],
    "sub_id": ["subtechniqueid", "subtechniqueids"],
    "sub": ["subtechnique", "subtechniques", "subtechniquename"],
}


def _header_map(row: List[str]) -> Dict[str, int]:
    found: Dict[str, int] = {}
    keys = [norm(c) for c in row]
    for field_name, names in COLUMNS.items():
        for wanted in names:  # the most specific name wins
            if wanted in keys and keys.index(wanted) not in found.values():
                found[field_name] = keys.index(wanted)
                break
    return found


def parse_table(name: str, rows: List[List[Any]], fmt: str) -> Optional[ParsedFile]:
    """Rules from a table. None when no header row is recognised in the first 15 rows."""
    rows = [[_text(c) for c in row] for row in rows]
    header_at, columns = None, {}
    for i, row in enumerate(rows[:15]):
        cols = _header_map(row)
        if len(cols) >= 2 and ("name" in cols or "rule_id" in cols):
            header_at, columns = i, cols
            break
    if header_at is None:
        return None

    def cell(row, key):
        i = columns.get(key)
        return row[i].strip() if i is not None and i < len(row) and row[i] else ""

    mapping_cols = {"tactic", "tactic_id", "technique", "technique_id", "sub", "sub_id"} & set(columns)
    header = rows[header_at]
    attack_cols = [i for i, h in enumerate(header) if h.strip() and _attack_key(h) and i not in columns.values()]
    fields = {key: f"the “{header[i].strip()}” column" for key, i in columns.items() if key not in mapping_cols}
    attack_headers = [f"“{header[i].strip()}”" for i in sorted(columns[key] for key in mapping_cols)] or \
        [f"“{header[i].strip()}”" for i in attack_cols]
    if attack_headers:
        fields["attack"] = (f"the {attack_headers[0]} column" if len(attack_headers) == 1 else
                            f"the {', '.join(attack_headers[:-1])} and {attack_headers[-1]} columns")
    rules: List[ParsedRule] = []
    for row in rows[header_at + 1:]:
        if not any(c.strip() for c in row):
            continue
        rule_id, rule_name = cell(row, "rule_id"), cell(row, "name")
        continuation = rules and (not rule_id and not rule_name or (rule_id and rule_id == rules[-1].rule_id))
        if not continuation:
            if not rule_id and not rule_name:
                continue
            rules.append(ParsedRule(rule_id=rule_id, name=rule_name or rule_id, description=_clip(cell(row, "description")),
                                    use_case=_clip(cell(row, "use_case")), logic=_clip(cell(row, "logic")),
                                    false_positives=cell(row, "false_positives"), severity=cell(row, "severity")))
        rule = rules[-1]
        if not mapping_cols:
            # No recognised ATT&CK column: IDs count only in columns named like one ("MITRE mapping")
            tags = " ".join(row[i] for i in attack_cols if i < len(row))
            rule.technique_ids += [t for t in technique_ids_in(tags) if t not in rule.technique_ids]
            continue
        tactic_ref = cell(row, "tactic_id") or cell(row, "tactic") or None
        codes = technique_ids_in(cell(row, "sub_id") + " " + cell(row, "sub")) or \
            technique_ids_in(cell(row, "technique_id") + " " + cell(row, "technique"))
        if codes:
            rule.pairs += [(tactic_ref, c) for c in codes]
        elif cell(row, "sub") or cell(row, "technique"):
            rule.technique_names.append((tactic_ref, cell(row, "sub") or cell(row, "technique")))
        elif tactic_ref:
            for ref in re.split(r"[,;\n]", tactic_ref):
                if ref.strip():
                    rule.pairs.append((ref.strip(), None))
    return ParsedFile(name, fmt, rules, fields=fields)


def parse_csv(name: str, text: str) -> ParsedFile:
    sample = text[:20000]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    parsed = parse_table(name, rows, "CSV")
    if parsed is None:
        raise ParseError("No header row with a rule name or ID column was found")
    return parsed


def parse_xlsx(name: str, data: bytes) -> ParsedFile:
    try:
        from openpyxl import load_workbook
        book = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except ImportError:  # pragma: no cover
        raise ParseError("Excel files are not supported on this server")
    except Exception:
        raise ParseError("This Excel file could not be read")
    result = ParsedFile(name, "Excel")
    try:
        for sheet in book.worksheets:
            rows = [list(r) for r in sheet.iter_rows(values_only=True)]
            parsed = parse_table(name, rows, "Excel")
            if parsed and parsed.rules:
                result.rules += parsed.rules
                # Sheets with other headers: the first sheet that names a field says where it came from
                result.fields = {**parsed.fields, **result.fields}
                result.warnings.append(f"Read sheet \"{sheet.title}\" ({len(parsed.rules)} rules)")
    finally:
        book.close()
    if not result.rules:
        raise ParseError("No sheet with a rule name or ID column was found")
    return result


# ---- dispatch ------------------------------------------------------------------------------------

def _looks_like_yaral(text: str) -> bool:
    return bool(YARAL_RULE.search(text)) and re.search(r"\b(events|condition)\s*:", text) is not None


def parse_text_file(name: str, text: str) -> ParsedFile:
    lower = name.lower()
    stripped = text.lstrip()

    def as_json():
        try:
            return parse_json_value(name, json.loads(text))
        except json.JSONDecodeError:
            return parse_ndjson(name, text)

    # The extension decides first; the content decides for anything else
    by_extension = [
        ((".xml",), lambda: parse_xml(name, text)),
        ((".ndjson", ".jsonl"), lambda: parse_ndjson(name, text)),
        ((".json",), as_json),
        ((".toml",), lambda: parse_toml(name, text)),
        ((".csv", ".tsv"), lambda: parse_csv(name, text)),
        ((".conf",), lambda: parse_splunk_conf(name, text)),
        ((".yaral", ".yaral2"), lambda: parse_yaral(name, text)),
        ((".yml", ".yaml"), lambda: parse_yaml(name, text)),
    ]
    for extensions, reader in by_extension:
        if lower.endswith(extensions):
            return reader()
    if stripped.startswith("<"):
        return parse_xml(name, text)
    if re.search(r"^\[[^\]]+\]\s*$", text, re.MULTILINE) and re.search(r"^\s*search\s*=", text, re.MULTILINE):
        return parse_splunk_conf(name, text)
    if stripped[:1] in ("{", "["):
        return as_json()
    if _looks_like_yaral(text):
        return parse_yaral(name, text)
    if re.search(r"^(title|name|detection|tags)\s*:", text, re.MULTILINE):
        try:
            parsed = parse_yaml(name, text)
            if parsed.rules:
                return parsed
        except ParseError:
            pass
    ids = technique_ids_in(text)
    if not ids:
        return ParsedFile(name, "Text", [], ["No rules or ATT&CK IDs were found in this file."])
    return ParsedFile(name, "Text", [ParsedRule(name=name, technique_ids=ids, tactic_refs=tactic_ids_in(text))],
                      ["The format was not recognised: the ATT&CK IDs found in the text were kept as one rule."])


def parse_upload(name: str, data: bytes, depth: int = 0) -> List[ParsedFile]:
    """Every rule file in one upload (a zip yields one entry per file inside)."""
    lower = name.lower()
    if lower.endswith(".zip") or data[:4] == b"PK\x03\x04" and not lower.endswith((".xlsx", ".xlsm")):
        if depth > 0:
            return [ParsedFile(name, "Zip", [], ["Zip archives inside a zip are skipped."])]
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            raise ParseError("This zip file could not be opened")
        entries = [i for i in archive.infolist() if not i.is_dir() and "__MACOSX" not in i.filename
                   and not i.filename.split("/")[-1].startswith(".")]
        if len(entries) > MAX_ZIP_ENTRIES:
            raise ParseError(f"The archive holds more than {MAX_ZIP_ENTRIES} files")
        if sum(i.file_size for i in entries) > MAX_ZIP_BYTES:
            raise ParseError("The archive is too large once unpacked")
        files = []
        for info in entries:
            try:
                files += parse_upload(info.filename, archive.read(info), depth + 1)
            except ParseError as e:
                files.append(ParsedFile(info.filename, "Unreadable", [], [str(e)]))
        return files
    if lower.endswith((".xlsx", ".xlsm")):
        return [parse_xlsx(name, data)]
    if lower.endswith(".xls"):
        raise ParseError("Old .xls workbooks are not supported: save the file as .xlsx or CSV")
    return [parse_text_file(name, _decode(data))]
