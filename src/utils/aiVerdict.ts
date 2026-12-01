/**
 * The AI's verdict on an alert, as the alert cards show it: "AI : Malicious",
 * "AI : Threat Already Blocked by Microsoft Defender for Office 365"...
 */
import type { ComponentType } from 'react';
import { MaliciousGlyph, SuspiciousGlyph, BlockedGlyph, ClearedGlyph, OtherVerdictGlyph } from '../components/VerdictGlyphs';

export type AiVerdictKind = 'malicious' | 'suspicious' | 'blocked' | 'false_positive' | 'other';

/** An icon as the verdict displays use it: a Nightshift emblem or a lucide icon */
export type VerdictIcon = ComponentType<{ size?: number; strokeWidth?: number; className?: string }>;

/** How a verdict looks wherever it is shown (alert cards, Alert Details): its emblem and colour, and in
 *  the Alert Details verdict box the hairline along its top and the fill of the confidence meter */
export const VERDICT_LOOK: Record<AiVerdictKind, { icon: VerdictIcon; text: string; hairline: string; bar: string }> = {
    malicious:      { icon: MaliciousGlyph,    text: 'text-rose-300',    hairline: 'from-rose-400/70',    bar: 'bg-rose-400' },
    suspicious:     { icon: SuspiciousGlyph,   text: 'text-amber-300',   hairline: 'from-amber-400/70',   bar: 'bg-amber-400' },
    blocked:        { icon: BlockedGlyph,      text: 'text-sky-300',     hairline: 'from-sky-400/70',     bar: 'bg-sky-400' },
    false_positive: { icon: ClearedGlyph,      text: 'text-emerald-300', hairline: 'from-emerald-400/70', bar: 'bg-emerald-400' },
    other:          { icon: OtherVerdictGlyph, text: 'text-slate-200',   hairline: 'from-slate-400/60',   bar: 'bg-slate-400' },
};

export interface AiVerdict {
    kind: AiVerdictKind;
    label: string;
    /** For Already Blocked: the product or control that stopped the threat, when the AI named it */
    blockedBy: string | null;
}

// "blocked by Microsoft Defender for Office 365 using ..." -> "Microsoft Defender for Office 365":
// a capitalised name after "blocked / quarantined / ... by", for analyses made before the judge
// returned blocked_by (the AI's own words, so only a name it wrote itself is shown)
const BLOCKED_BY = /\b(?:blocked|quarantined|stopped|prevented|denied|dropped|rejected)\b[^.,;:]{0,30}?\bby (?:the )?([A-Z0-9][\w&.-]*(?:\s+(?:(?:for|of)\s+)?[A-Z0-9][\w&.-]*)*)/;

function blockedByFromText(...texts: unknown[]): string | null {
    for (const text of texts) {
        if (typeof text !== 'string') continue;
        const name = text.match(BLOCKED_BY)?.[1]?.replace(/[.\s]+$/, '');
        if (name && name.length <= 50) return name;
    }
    return null;
}

const titleCase = (s: string) => s.replace(/\b\w/g, c => c.toUpperCase());

/** null when there is no usable verdict (not analysed, running, or failed) */
export function aiVerdict(verdictRaw: string | null | undefined, judge?: any, screener?: any): AiVerdict | null {
    const v = (verdictRaw || '').toLowerCase().replace(/_/g, ' ').trim();
    if (!v || v === 'unknown' || v === 'failed' || v.includes('error')) return null;
    if (v === 'malicious') return { kind: 'malicious', label: 'Malicious', blockedBy: null };
    if (v === 'suspicious') return { kind: 'suspicious', label: 'Suspicious', blockedBy: null };
    if (v === 'false positive') return { kind: 'false_positive', label: 'False Positive', blockedBy: null };
    // "Blocked" was the first name of Already Blocked
    if (v === 'already blocked' || v === 'blocked') {
        const named = typeof judge?.blocked_by === 'string' ? judge.blocked_by.trim() : '';
        return {
            kind: 'blocked',
            label: 'Already Blocked',
            blockedBy: named || blockedByFromText(judge?.analysis_reasoning, screener?.summary),
        };
    }
    return { kind: 'other', label: titleCase(v), blockedBy: null };
}
