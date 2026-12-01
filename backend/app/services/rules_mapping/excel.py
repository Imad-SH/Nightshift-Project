"""
A rule set's ATT&CK mapping as an Excel workbook, in the layout SOC teams hand to their clients:

- "Detection rules": a title row, a navy DETECTION RULE group and a red MITRE ATT&CK MAPPING group,
  filtered column headers, then one row per mapping, the rule's own cells merged over its rows.
- "Enterprise ATT&CK (vNN) Mapping": the ATT&CK matrix, one pair of columns per tactic (techniques,
  then their sub-techniques), covered cells filled light blue with a note naming the rules.

Only accepted mappings are exported: tags from the export, manual edits, and AI suggestions an
analyst accepted.
"""
import io
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from openpyxl import Workbook
from openpyxl.comments import Comment
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from .attack import AttackIndex
from .mapping import accepted, export_rows

TITLE_FILL = "1F3864"
NAVY = "1F4E79"
RED = "C00000"
BAND = "EDF2F9"
COVERED = "9BC2E6"
WHITE = "FFFFFF"
# Cell grid: Office's blue-grey, dark enough to read as a drawn border next to Excel's own gridlines
LINE = "8497B0"
FONT = "Calibri"

ORIGIN_LABEL = {"tag": "Tag", "ai": "AI, validated", "manual": "Manual"}
LINE_PT = 15


def _fill(color: str) -> PatternFill:
    return PatternFill("solid", start_color=color, end_color=color)


def _side(color: str = LINE, style: str = "thin") -> Side:
    return Side(style=style, color=color)


def _lines(text: str, width: float) -> int:
    """Lines a wrapped cell needs at a column width (Calibri 11: about 1.15 characters per width unit)."""
    if not text:
        return 1
    per_line = max(1, int(width * 1.15))
    return sum(max(1, math.ceil(len(part) / per_line)) for part in str(text).split("\n"))


# ---- rules sheet ---------------------------------------------------------------------------------

# key, header, width, part of the detection-rule group, optional (dropped when every rule leaves it empty)
# Widths leave room for the filter button next to each header
RULE_COLUMNS = [
    ("rule_id", "Rule ID", 15, True),
    ("name", "Rule Name", 36, False),
    ("description", "Rule Description", 46, True),
    ("use_case", "Use Case", 42, True),
    ("logic", "Detection Logic", 52, True),
    ("severity", "Severity", 14, True),
    ("false_positives", "False Positive Probability", 20, True),
]
MAPPING_COLUMNS = [
    ("tactic", "Tactic", 22),
    ("tactic_id", "Tactic ID", 13),
    ("technique", "Technique", 30),
    ("technique_id", "Technique ID", 16),
    ("sub", "Sub-technique", 28),
    ("sub_id", "Sub-technique ID", 19),
    ("origin", "Mapped by", 15),
]
CENTERED = {"rule_id", "severity", "false_positives", "tactic_id", "technique_id", "sub_id", "origin"}
BOLD = {"name", "tactic"}


def _mapping_values(index: AttackIndex, m: Dict[str, Any]) -> Dict[str, str]:
    return {
        "tactic": index.tactic_name(m.get("tactic")), "tactic_id": m.get("tactic") or "",
        "technique": index.name(m.get("technique")) if m.get("technique") else "",
        "technique_id": m.get("technique") or "",
        "sub": index.name(m.get("sub")) if m.get("sub") else "", "sub_id": m.get("sub") or "",
        "origin": ORIGIN_LABEL.get(m.get("origin"), ""),
    }


def _rules_sheet(ws, index: AttackIndex, title: str, rules: List[Dict[str, Any]]) -> None:
    rule_cols = [c for c in RULE_COLUMNS if not c[3] or any(str(r.get(c[0]) or "").strip() for r in rules)]
    columns = [(k, h, w, "rule") for k, h, w, _ in rule_cols] + [(k, h, w, "map") for k, h, w in MAPPING_COLUMNS]
    last = get_column_letter(len(columns))
    n_rule = len(rule_cols)
    white_bold = Font(name=FONT, bold=True, color=WHITE)

    ws.merge_cells(f"A1:{last}1")
    ws["A1"] = f"{title} – Detection Rules & MITRE ATT&CK Mapping"
    ws["A1"].font = Font(name=FONT, bold=True, size=16, color=WHITE)
    ws["A1"].fill = _fill(TITLE_FILL)
    ws["A1"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 36

    ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=n_rule)
    ws.merge_cells(start_row=2, start_column=n_rule + 1, end_row=2, end_column=len(columns))
    for col, text, color in ((1, "DETECTION RULE", NAVY), (n_rule + 1, "MITRE ATT&CK MAPPING", RED)):
        cell = ws.cell(row=2, column=col, value=text)
        cell.font, cell.fill = white_bold, _fill(color)
        cell.alignment = Alignment(horizontal="center", vertical="center")
    for col in range(1, len(columns) + 1):
        ws.cell(row=2, column=col).fill = _fill(NAVY if col <= n_rule else RED)
    ws.row_dimensions[2].height = 22

    for col, (key, header, width, group) in enumerate(columns, start=1):
        cell = ws.cell(row=3, column=col, value=header)
        cell.font = white_bold
        cell.fill = _fill(NAVY if group == "rule" else RED)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = Border(left=_side(WHITE), right=_side(WHITE))
        ws.column_dimensions[get_column_letter(col)].width = width
    ws.row_dimensions[3].height = 32

    row = 4
    for i, rule in enumerate(rules):
        maps = sorted(export_rows(rule), key=index.sort_key) or [None]
        band = _fill(BAND if i % 2 else WHITE)
        first, last_row = row, row + len(maps) - 1
        for j, m in enumerate(maps):
            values = _mapping_values(index, m) if m else {}
            for col, (key, _, width, group) in enumerate(columns, start=1):
                cell = ws.cell(row=row + j, column=col)
                if group == "rule":
                    if j == 0:
                        cell.value = str(rule.get(key) or "") or None
                else:
                    cell.value = values.get(key) or None
                cell.fill = band
                cell.font = Font(name=FONT, bold=key in BOLD)
                cell.alignment = Alignment(vertical="top", wrap_text=True,
                                           horizontal="center" if key in CENTERED else "left")
        if len(maps) > 1:
            for col in range(1, n_rule + 1):
                ws.merge_cells(start_row=first, start_column=col, end_row=last_row, end_column=col)
        # Borders after merging: a merged range takes its edges from its own cells, so each one gets
        # the grid line, and every rule closes with a navy line across all the columns
        for r in range(first, last_row + 1):
            for col, (_, _, _, group) in enumerate(columns, start=1):
                inner = group == "rule" and len(maps) > 1
                ws.cell(row=r, column=col).border = Border(
                    left=_side(), right=_side(),
                    top=Side() if inner and r > first else _side(),
                    bottom=_side(NAVY, "medium") if r == last_row else (Side() if inner else _side()))

        # Merged cells do not grow their rows when Excel opens the file: size the rows here
        rule_lines = max(_lines(str(rule.get(k) or ""), w) for k, _, w, g in columns if g == "rule")
        map_lines = [max(_lines(v, w) for k, _, w, g in columns if g == "map" for v in [(_mapping_values(index, m) if m else {}).get(k, "")])
                     for m in maps]
        share = rule_lines / len(maps)
        for j, lines in enumerate(map_lines):
            ws.row_dimensions[first + j].height = min(409, max(LINE_PT, lines * LINE_PT, math.ceil(share) * LINE_PT))
        row = last_row + 1

    ws.auto_filter.ref = f"A3:{last}{max(3, row - 1)}"
    ws.freeze_panes = "C4"
    ws.sheet_view.zoomScale = 90


# ---- matrix sheet ----------------------------------------------------------------------------------

def _coverage(index: AttackIndex, rules: List[Dict[str, Any]]) -> Dict[Tuple[str, str], List[str]]:
    """(tactic, technique or sub-technique ID) -> the rules covering that exact cell."""
    covered: Dict[Tuple[str, str], List[str]] = {}
    for rule in rules:
        label = " – ".join(p for p in (str(rule.get("rule_id") or ""), str(rule.get("name") or "")) if p)
        for m in accepted(rule):
            code = m.get("sub") or m.get("technique")
            if code and m.get("tactic"):
                names = covered.setdefault((m["tactic"], code), [])
                if label not in names:
                    names.append(label)
    return covered


def _note(rules: Sequence[str]) -> Comment:
    shown = list(rules[:25])
    text = f"Covered by {len(rules)} rule{'s' if len(rules) != 1 else ''}:\n" + "\n".join(f"• {r}" for r in shown)
    if len(rules) > len(shown):
        text += f"\n… and {len(rules) - len(shown)} more"
    note = Comment(text, "Nightshift")
    note.width = 340
    note.height = min(420, 40 + 16 * (len(shown) + 1))
    return note


def _matrix_sheet(ws, index: AttackIndex, matrix: Sequence[Dict[str, Any]], rules: List[Dict[str, Any]]) -> None:
    covered = _coverage(index, rules)
    edge = _side("000000")
    border = Border(left=edge, right=edge, top=edge, bottom=edge)
    header_font = Font(name=FONT, bold=True, size=12, color=WHITE)
    plain = Font(name=FONT)

    def put(r: int, c: int, tactic: str, code: str, name: str) -> None:
        cell = ws.cell(row=r, column=c, value=f"{code}: {name}")
        cell.font, cell.border = plain, border
        cell.alignment = Alignment(vertical="top")
        rules_here = covered.get((tactic, code))
        if rules_here:
            cell.fill = _fill(COVERED)
            cell.comment = _note(rules_here)

    for i, tactic in enumerate(matrix):
        col = 1 + 2 * i
        ws.merge_cells(start_row=1, start_column=col, end_row=1, end_column=col + 1)
        head = ws.cell(row=1, column=col, value=f"{tactic['id']}: {tactic['name']}")
        head.font, head.fill = header_font, _fill(NAVY)
        head.alignment = Alignment(horizontal="center", vertical="center")
        ws.cell(row=1, column=col + 1).fill = _fill(NAVY)
        ws.column_dimensions[get_column_letter(col)].width = 38
        ws.column_dimensions[get_column_letter(col + 1)].width = 40

        r = 2
        for technique in tactic["techniques"]:
            subs = technique.get("subtechniques") or []
            span = max(1, len(subs))
            put(r, col, tactic["id"], technique["t_code"], technique["name"])
            if span > 1:
                for k in range(1, span):
                    ws.cell(row=r + k, column=col).border = border
                ws.merge_cells(start_row=r, start_column=col, end_row=r + span - 1, end_column=col)
            for k, sub in enumerate(subs):
                put(r + k, col + 1, tactic["id"], sub["t_code"], sub["name"])
            if not subs:   # keep the grid closed beside a technique without sub-techniques
                ws.cell(row=r, column=col + 1).border = border
            r += span

    ws.row_dimensions[1].height = 30
    ws.freeze_panes = "A2"
    ws.sheet_view.zoomScale = 90


def build_workbook(title: str, index: AttackIndex, matrix: Sequence[Dict[str, Any]], rules: List[Dict[str, Any]]) -> bytes:
    book = Workbook()
    book.properties.creator = "Nightshift"
    book.properties.title = f"{title} – ATT&CK mapping"
    rules_ws = book.active
    rules_ws.title = "Detection rules"
    _rules_sheet(rules_ws, index, title, rules)
    major = (index.version or "").split(".")[0]
    matrix_ws = book.create_sheet((f"Enterprise ATT&CK (v{major}) Mapping" if major else "Enterprise ATT&CK Mapping")[:31])
    _matrix_sheet(matrix_ws, index, matrix, rules)
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()
