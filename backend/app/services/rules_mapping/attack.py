"""
ATT&CK lookups for rule mapping: which tactic and technique IDs exist in the ATT&CK version in use,
their names and tactics, and how loose tags from a SIEM export become mappings.

A mapping is one row of the export's rules sheet: a tactic, optionally a technique, optionally one of
its sub-techniques.
"""
import re
import uuid
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

TECHNIQUE_RE = re.compile(r"(?<![A-Za-z0-9])T(\d{4})(?:\.(\d{3}))?(?![0-9])", re.IGNORECASE)
TACTIC_ID_RE = re.compile(r"(?<![A-Za-z0-9])TA(\d{4})(?![0-9])", re.IGNORECASE)


def norm(text: Any) -> str:
    """Lowercase letters and digits only: 'Defense-Evasion', 'defense_evasion' and 'DefenseEvasion' match."""
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def technique_ids_in(text: Any) -> List[str]:
    """ATT&CK technique and sub-technique IDs found in free text, normalised (T1059.001), in order."""
    seen: Dict[str, None] = {}
    for m in TECHNIQUE_RE.finditer(str(text or "")):
        seen[f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")] = None
    return list(seen)


def tactic_ids_in(text: Any) -> List[str]:
    seen: Dict[str, None] = {}
    for m in TACTIC_ID_RE.finditer(str(text or "")):
        seen[f"TA{m.group(1)}"] = None
    return list(seen)


# Tactic names from older ATT&CK releases, and the abbreviations SIEM content uses (LogRhythm puts
# "[InAcc\Pers\PrivEsc]" in rule names, Sentinel writes "CredentialAccess"), mapped to tactic IDs.
# ATT&CK v20 renamed Defense Evasion (TA0005) to Stealth and split off Defense Impairment (TA0112).
TACTIC_ALIASES = {
    "TA0043": ["recon", "rec", "reconnaissance"],
    "TA0042": ["resdev", "resourcedev", "resourcedevelopment"],
    "TA0001": ["inacc", "initacc", "initialacc", "ia", "initialaccess"],
    "TA0002": ["exe", "exec", "execution"],
    "TA0003": ["pers", "persist", "persistence"],
    "TA0004": ["privesc", "pe", "privilegeescalation"],
    "TA0005": ["defevas", "defevasion", "defenseevasion", "defenceevasion", "evasion", "stealth"],
    "TA0006": ["credacc", "credaccess", "credentialaccess"],
    "TA0007": ["disc", "discovery"],
    "TA0008": ["latermov", "latmov", "latmove", "lateralmov", "lateralmovement"],
    "TA0009": ["coll", "col", "collection"],
    "TA0011": ["c2", "cnc", "candc", "commandcontrol", "commandandcontrol"],
    "TA0010": ["exfil", "exfiltration"],
    "TA0040": ["imp", "impact"],
    "TA0112": ["defimp", "defimpair", "defenseimpairment", "defenceimpairment"],
}

# Defense Evasion (TA0005) was split in ATT&CK v20: a rule tagged with it whose technique now sits in
# Defense Impairment has its tactic tag satisfied, with no extra tactic-only row
SPLIT_TACTICS = {"TA0005": {"TA0112"}}

# One ATT&CK tag in a rule name: "[CredAcc]", "[InAcc\Pers\PrivEsc]", "[Rec/Disc/InAcc]"
BRACKET_RE = re.compile(r"\[([A-Za-z0-9][A-Za-z0-9 \\/,|&+-]{0,60})\]")


class AttackIndex:
    """Lookups over one ATT&CK matrix (the shape mitre_service.build_matrix returns)."""

    def __init__(self, matrix: Sequence[Dict[str, Any]], version: Optional[str] = None,
                 revoked: Optional[Dict[str, str]] = None):
        self.version = version
        self.tactics: List[Dict[str, str]] = []
        self.tactic_by_id: Dict[str, Dict[str, str]] = {}
        self.items: Dict[str, Dict[str, Any]] = {}
        self.tactic_order: Dict[str, int] = {}
        self._tactic_keys: Dict[str, str] = {}
        self._technique_names: Dict[str, str] = {}
        short_to_id = {t["shortname"]: t["id"] for t in matrix}

        for pos, tactic in enumerate(matrix):
            entry = {"id": tactic["id"], "name": tactic["name"], "shortname": tactic["shortname"],
                     "techniques": [t["t_code"] for t in tactic["techniques"]]}
            self.tactics.append(entry)
            self.tactic_by_id[tactic["id"]] = entry
            self.tactic_order[tactic["id"]] = pos
            for key in (tactic["id"], tactic["name"], tactic["shortname"]):
                self._tactic_keys[norm(key)] = tactic["id"]
            for technique in tactic["techniques"]:
                for item, parent in [(technique, None)] + [(s, technique["t_code"]) for s in technique["subtechniques"]]:
                    code = item["t_code"]
                    known = self.items.get(code)
                    if known is None:
                        known = self.items[code] = {
                            "id": code, "name": item["name"], "parent": parent,
                            "tactics": [short_to_id[s] for s in item.get("tactics", []) if s in short_to_id],
                            "subtechniques": [s["t_code"] for s in technique["subtechniques"]] if parent is None else [],
                        }
                    if tactic["id"] not in known["tactics"]:
                        known["tactics"].append(tactic["id"])
                    self._technique_names.setdefault(norm(item["name"]), code)

        for tactic_id, aliases in TACTIC_ALIASES.items():
            if tactic_id in self.tactic_by_id:
                for alias in aliases:
                    self._tactic_keys.setdefault(alias, tactic_id)
        for code, item in self.items.items():
            item["tactics"].sort(key=lambda t: self.tactic_order.get(t, 99))

        # Retired IDs whose replacement exists in this version (following chains of replacements)
        self.revoked: Dict[str, str] = {}
        revoked = {k.upper(): v.upper() for k, v in (revoked or {}).items()}
        for old, new in revoked.items():
            seen = {old}
            while new not in self.items and new in revoked and new not in seen:
                seen.add(new)
                new = revoked[new]
            if new in self.items and old not in self.items:
                self.revoked[old] = new

    # ---- lookups ----------------------------------------------------------------------

    def tactic_id(self, ref: Any) -> Optional[str]:
        """The tactic a reference names: an ID (TA0006), a name, a shortname, an old name or an abbreviation."""
        text = str(ref or "").strip()
        if not text:
            return None
        ids = tactic_ids_in(text)
        if ids:
            return ids[0] if ids[0] in self.tactic_by_id else None
        return self._tactic_keys.get(norm(text.replace("attack.", "")))

    def tactic_name(self, tactic_id: Optional[str]) -> str:
        return self.tactic_by_id.get(tactic_id or "", {}).get("name", tactic_id or "")

    def item(self, code: Optional[str]) -> Optional[Dict[str, Any]]:
        return self.items.get((code or "").upper())

    def current(self, code: Optional[str]) -> Optional[str]:
        """The ID to use for a tag: itself when it exists in this version, its replacement when it was retired."""
        code = (code or "").strip().upper()
        if code in self.items:
            return code
        return self.revoked.get(code)

    def name(self, code: Optional[str]) -> str:
        item = self.item(code)
        return item["name"] if item else (code or "")

    def technique_by_name(self, name: Any) -> Optional[str]:
        return self._technique_names.get(norm(name))

    def tactics_in_name(self, text: Any) -> List[str]:
        """Tactics tagged in a rule name the LogRhythm way: '[InAcc\\Pers\\PrivEsc]'. Every part must resolve."""
        found: List[str] = []
        for group in BRACKET_RE.findall(str(text or "")):
            parts = [p for p in re.split(r"[\\/,|&+]", group) if p.strip()]
            ids = [self._tactic_keys.get(norm(p)) for p in parts]
            if parts and all(ids):
                found += [i for i in ids if i not in found]
        return found

    def sort_key(self, mapping: Dict[str, Any]) -> Tuple[int, str, str]:
        return (self.tactic_order.get(mapping.get("tactic") or "", 99),
                self.name(mapping.get("technique")), self.name(mapping.get("sub")))


def new_mapping(tactic: Optional[str], technique: Optional[str], sub: Optional[str], origin: str,
                status: str = "accepted", confidence: Optional[int] = None, reason: Optional[str] = None) -> Dict[str, Any]:
    return {"id": uuid.uuid4().hex[:10], "tactic": tactic, "technique": technique, "sub": sub,
            "origin": origin, "status": status, "confidence": confidence, "reason": reason}


def resolve(index: AttackIndex, tactic: Optional[str], code: Optional[str]) -> List[Tuple[Optional[str], Optional[str], Optional[str]]]:
    """
    (tactic, technique, sub-technique) rows for one tag. A technique always sits under one of its own
    tactics in the version in use: a tactic that does not carry it (an export written for an older
    release, or a wrong pairing) gives way to the technique's own tactics.
    """
    if not code:
        return [(tactic, None, None)] if tactic in index.tactic_by_id else []
    item = index.item(index.current(code))
    if not item:
        return []
    technique, sub = (item["parent"], item["id"]) if item["parent"] else (item["id"], None)
    tactics = [tactic] if tactic in item["tactics"] else item["tactics"]
    return [(t, technique, sub) for t in tactics]


def mappings_from_tags(index: AttackIndex, pairs: Iterable[Tuple[Optional[str], Optional[str]]],
                       tactic_refs: Iterable[Any], technique_ids: Iterable[str],
                       origin: str = "tag") -> Tuple[List[Dict[str, Any]], List[str], Dict[str, str]]:
    """
    Mappings from a rule's tags, the IDs the ATT&CK version in use does not know, and the retired IDs
    that were moved to their replacement ({old: new}).

    pairs: (tactic reference, technique ID) the source paired itself (Elastic, a spreadsheet row).
    tactic_refs / technique_ids: loose tags (Sigma, Wazuh, Sentinel). Each technique goes under the
    tagged tactics that carry it, or under all of its own tactics when none of them does; a tagged
    tactic no technique landed on stays as a tactic-only row.
    """
    rows: Dict[Tuple[Optional[str], Optional[str], Optional[str]], None] = {}
    unknown: Dict[str, None] = {}
    replaced: Dict[str, str] = {}

    def current(code: str) -> Optional[str]:
        now = index.current(code)
        if now is None:
            unknown[code.strip().upper()] = None
        elif now != code.strip().upper():
            replaced[code.strip().upper()] = now
        return now

    for tactic_ref, code in pairs:
        tactic = index.tactic_id(tactic_ref) if tactic_ref else None
        if code:
            code = current(code)
            if code is None:
                continue
            item = index.item(code)
            tactic = tactic if tactic in item["tactics"] else None
        for row in resolve(index, tactic, code):
            rows[row] = None

    tactics = [t for t in (index.tactic_id(r) for r in tactic_refs) if t]
    used = {r[0] for r in rows}
    for code in technique_ids:
        code = current(code)
        if code is None:
            continue
        item = index.item(code)
        wanted = [t for t in tactics if t in item["tactics"]]
        for tactic in (wanted or item["tactics"]):
            for row in resolve(index, tactic, code):
                rows[row] = None
                used.add(row[0])
    for tactic in tactics:
        if tactic not in used and not (SPLIT_TACTICS.get(tactic, set()) & used):
            rows[(tactic, None, None)] = None
            used.add(tactic)

    # A tactic-only row is dropped once a technique row covers that tactic
    covered = {t for t, tech, _ in rows if tech}
    result = [new_mapping(t, tech, sub, origin) for (t, tech, sub) in rows if tech or t not in covered]
    result.sort(key=index.sort_key)
    return result, list(unknown), replaced
