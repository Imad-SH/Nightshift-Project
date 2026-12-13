/**
 * Agent 2's SIEM investigation, as the backend stores it in the alert's AI results
 * (backend/app/services/siem_investigation/investigator.py), and helpers to read it.
 */

export type SignalDirection = 'raises' | 'lowers';
export type SignalStrength = 'strong' | 'moderate' | 'weak';

export interface SiemSignal {
    id: string;
    direction: SignalDirection;
    strength: SignalStrength;
    text: string;
    search: string;          // "S3": the search it comes from
}

export interface SiemEvent {
    id: string;
    time: string | null;
    rule: string;
    rule_id: string;
    level: number;
    host: string;
    users: string[];
    src_ip: string;
    dst_ip: string;
    process: string;
    command: string;
    summary: string;
    techniques: string[];
    search: string;
    is_alert: boolean;
}

export interface SiemSearch {
    id: string;              // "S1"
    qid: string;
    origin?: 'standard' | 'ai';   // a standard check of the catalog, or a question the AI wrote for this alert
    question: string;
    round: number;           // 1 = asked for every alert; 2+ = follow-up
    reason: string;          // why a follow-up was chosen (by the AI, or the fixed order)
    entity: { kind: string; value: string } | null;
    query: string;           // the search in plain words
    answer: string;
    error: string | null;
    total: number | null;
    exact?: boolean;
    host_count?: number | null;
    first_seen?: string | null;
    last_seen?: string | null;
    facets?: Record<string, { value: string; count: number }[]>;
    events?: SiemEvent[];
    link?: string | null;
    took_ms?: number;
    signals?: string[];
}

export type SiemStatus = 'complete' | 'partial' | 'error' | 'unavailable' | 'disabled' | 'on_demand';

export interface SiemInvestigation {
    status: SiemStatus;
    message: string;
    siem?: string;
    summary?: string;
    key_findings?: string[];
    open_questions?: string[];
    summary_by?: 'model' | 'fallback';
    signals?: SiemSignal[];
    searches?: SiemSearch[];
    timeline?: SiemEvent[];
    scope?: { hosts: string[]; users: string[]; ips: string[] };
    collector_host?: string | null;
    fleet_size?: number | null;
    lookback_days?: number;
    notes?: string[];
    stats?: { searches: number; failed: number; rounds: number; duration_ms: number; model: string; models_tried?: string[] };
}

/** A nested value of a loosely typed object ("a.b.c"), or undefined */
const dig = (obj: unknown, path: string): unknown =>
    path.split('.').reduce<unknown>((cur, key) => (cur && typeof cur === 'object' ? (cur as Record<string, unknown>)[key] : undefined), obj);

/** The investigation for an alert: from the live scan, otherwise from the stored results. */
export const siemOf = (alert: unknown, rawData: unknown): SiemInvestigation | null => {
    const candidates = [
        dig(alert, 'node_results.agent_investigator.siem'),
        dig(rawData, 'ai_analysis_results.agent_investigator.siem'),
        dig(dig(alert, 'rawData') || alert, 'ai_analysis_results.agent_investigator.siem'),
    ];
    for (const c of candidates) {
        if (c && typeof c === 'object' && typeof (c as { status?: unknown }).status === 'string') return c as SiemInvestigation;
    }
    return null;
};

export const hasReport = (s: SiemInvestigation | null): s is SiemInvestigation =>
    !!s && (s.status === 'complete' || s.status === 'partial');

/** "[S3]" references in the AI's text, split so they can be shown as links to the searches. */
export const splitCitations = (text: string): (string | { cite: string })[] => {
    const out: (string | { cite: string })[] = [];
    const re = /\[([SR]\d+)\]/g;
    let last = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
        if (m.index > last) out.push(text.slice(last, m.index));
        out.push({ cite: m[1] });
        last = m.index + m[0].length;
    }
    if (last < text.length) out.push(text.slice(last));
    return out;
};

/** A finding's text without its "[S3]" references, and the references (shown after the text) */
export const stripCitations = (text: string): { text: string; cites: string[] } => {
    const cites: string[] = [];
    const clean = text.replace(/\s*\[([SR]\d+)\]/g, (_m, id: string) => { if (!cites.includes(id)) cites.push(id); return ''; })
        .replace(/\s+([.,;:?!])/g, '$1').trim();
    return { text: clean, cites };
};

export const raising =(s: SiemInvestigation) => (s.signals || []).filter(x => x.direction === 'raises');
export const lowering = (s: SiemInvestigation) => (s.signals || []).filter(x => x.direction === 'lowers');

const STRENGTH_ORDER: Record<SignalStrength, number> = { strong: 0, moderate: 1, weak: 2 };
export const byStrength = (a: SiemSignal, b: SiemSignal) => STRENGTH_ORDER[a.strength] - STRENGTH_ORDER[b.strength];

/** "54 s", "1 min 10 s" */
export const durationText = (ms?: number) => {
    if (!ms && ms !== 0) return '';
    const s = Math.round(ms / 1000);
    if (s < 60) return `${s} s`;
    return `${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ''}`;
};

/** Short model name: "DeepSeek-V4-Pro-0813" from "deepseek-ai/DeepSeek-V4-Pro-0813" */
export const modelName = (m?: string) => (m || '').split('/').pop() || '';

// ---- shared by the SIEM investigation tab and Ask Nightshift ----

export const FOCUS = 'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400/70';
export const PILL = 'inline-flex items-center h-[19px] px-1.5 rounded-full border border-slate-400/20 bg-slate-500/[0.10] text-[10.5px] font-medium text-slate-300 whitespace-nowrap';

export const levelColor = (level: number) =>
    level >= 13 ? 'bg-purple-400' : level >= 10 ? 'bg-rose-400' : level >= 7 ? 'bg-orange-400' : level >= 4 ? 'bg-yellow-400' : 'bg-cyan-400';

export const STRENGTH_LABEL = { strong: 'Strong', moderate: 'Moderate', weak: 'Weak' } as const;

export const FACET_LABEL: Record<string, string> = {
    rule: 'Rules', host: 'Hosts', user: 'Accounts', src_ip: 'Source addresses', dst_ip: 'Destination addresses',
    process: 'Programs', technique: 'ATT&CK techniques', level: 'Levels',
};

export const time = (iso: string | null) => {
    const d = new Date(iso || '');
    return isNaN(d.getTime()) ? '' : d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
};
export const day = (iso: string | null) => {
    const d = new Date(iso || '');
    return isNaN(d.getTime()) ? '' : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
};

/** Facets whose values are identifiers (shown in the code font); rule names and the like are prose */
export const MONO_FACETS = new Set(['host', 'user', 'src_ip', 'dst_ip', 'process']);
