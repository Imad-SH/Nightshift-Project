// Rules mapping (Detection Coverage (rules mapping)): the API client and the coverage arithmetic the views share.
// The backend reads SIEM rule exports, maps them to ATT&CK and keeps them as rule sets
// (backend/app/api/endpoints/rules_mapping.py).
import { apiBase } from '../config';

export type MappingOrigin = 'tag' | 'ai' | 'manual';
export type MappingStatus = 'accepted' | 'pending' | 'rejected';

export interface RuleMapping {
    id: string;
    tactic: string | null;
    technique: string | null;
    sub: string | null;
    origin: MappingOrigin;
    status: MappingStatus;
    confidence?: number | null;
    reason?: string | null;
    reviewed_by?: string;
}

export interface MappedRule {
    key: string;
    rule_id: string;
    name: string;
    description: string;
    use_case: string;
    logic: string;
    false_positives: string;
    severity: string;
    source: string;
    format: string;
    mappings: RuleMapping[];
    unknown_ids: string[];
    /** Retired ATT&CK IDs in the export -> the ID that replaced them in the version in use */
    replaced_ids?: Record<string, string>;
    /** The file's description was the rule's name (Wazuh), so it is kept once, as the name */
    description_is_name?: boolean;
    ai_done?: boolean;
    /** The AI's own reason, in one sentence, when its last answer for this rule brought nothing new */
    ai_no_match?: string;
}

/** The fields of a rule the detail shows, and "attack" for its ATT&CK tags. */
export type RuleField = 'name' | 'rule_id' | 'description' | 'use_case' | 'logic' | 'false_positives' | 'severity' | 'attack';

export interface TacticCoverage { id: string; name: string; covered: number; total: number }

export interface RuleSetSummary {
    rules: number;
    mapped: number;       // at least one accepted technique
    review: number;       // AI suggestions waiting
    tactic_only: number;  // a tactic but no technique in the file
    unmapped: number;
    pending_mappings: number;
    techniques: number;
    subtechniques: number;
    origins: Record<MappingOrigin, number>;
    unknown_ids: string[];
    coverage: TacticCoverage[];   // per tactic, in MITRE's order
    attack_version?: string;
}

export interface AiJob {
    status: 'running' | 'done' | 'failed' | 'cancelled' | 'interrupted';
    total: number;
    done: number;
    failed: number;
    suggested: number;
    /** Proposals left out because the rule already had them, or an analyst had rejected them */
    repeated?: number;
    /** What the run covered: rules not mapped yet, all rules, or rules picked one by one */
    scope?: 'unmapped' | 'all' | 'rules';
    rule_keys?: string[];
    /** The rules this run brought nothing new for */
    no_match_keys?: string[];
    model: string;
    local: boolean;
    error?: string;
    started_at: string;
    updated_at: string;
}

/** What someone may do with a rule set they were given access to. */
export type ShareRole = 'view' | 'edit';

/** A person on the platform, as the share dialog lists them. */
export interface Person { username: string; name: string }

/** A person a rule set is shared with, and what they may do. */
export interface SharePerson extends Person { role: ShareRole }

/** Who has access: everyone on the platform (and what they may do), and each person. */
export interface RuleSetAccess { everyone: ShareRole | null; people: SharePerson[] }

export interface RuleSetInfo {
    id: string;
    name: string;
    owner: string;
    owner_name: string;
    visibility: 'private' | 'shared';
    mine: boolean;
    /** What the signed-in user may do: own it, edit it, or only view it */
    role?: 'owner' | ShareRole | null;
    can_edit?: boolean;
    access?: RuleSetAccess;
    /** fields: where the reader took each field from, in words ("the “Rule Description” column") */
    sources: { file: string; format: string; rules: number; warnings: string[]; fields?: Partial<Record<RuleField, string>> }[];
    summary: RuleSetSummary;
    ai_job: AiJob | null;
    attack_version: string | null;
    created_at: string | null;
    updated_at: string | null;
}

export interface RuleSet extends RuleSetInfo { rules: MappedRule[] }

export interface AiModel { model: string; local: boolean; host: string; configured: boolean }

/** Which rules an AI run asks about: those not mapped yet (default), all of them, or the ones listed. */
export interface SuggestOptions { scope?: 'unmapped' | 'all'; rules?: string[] }


/**
 * Where a rule's mapping comes from, the way the summary and the table explain it:
 * - file: the export itself carried ATT&CK techniques for it
 * - here: mapped in Nightshift: an accepted AI suggestion, or a technique an analyst added
 * - review: AI suggestions wait for a decision
 * - unmapped: no technique yet (some name a tactic only)
 */
export type RuleSource = 'file' | 'here' | 'review' | 'unmapped';

export const ruleSource = (rule: MappedRule): RuleSource => {
    if (rule.mappings.some(m => m.status === 'pending')) return 'review';
    const techniques = rule.mappings.filter(m => m.status === 'accepted' && m.technique);
    if (techniques.some(m => m.origin === 'tag')) return 'file';
    if (techniques.length) return 'here';
    return 'unmapped';
};

/** For a rule mapped in Nightshift: whether the AI or an analyst did it. */
export const mappedHereBy = (rule: MappedRule): 'ai' | 'manual' =>
    rule.mappings.some(m => m.status === 'accepted' && m.technique && m.origin === 'ai') ? 'ai' : 'manual';

/** The mapping sources' names, the same in the summary's filters and above the table. */
export const SOURCE_LABEL: Record<RuleSource, string> = {
    file: 'Mapped in the file', here: 'Mapped by AI or by you', review: 'AI suggestions to review', unmapped: 'Not mapped yet',
};

/** Colours of the mapping sources (validated as a set on the dark panel: CVD and contrast). */
export const SOURCE_COLOR: Record<Exclude<RuleSource, 'unmapped'>, string> = {
    file: '#00aba5', here: '#5b8def', review: '#d97706',
};

export type RuleState = 'mapped' | 'review' | 'tactics' | 'unmapped';

export const accepted = (rule: MappedRule) => rule.mappings.filter(m => m.status === 'accepted');
export const pending = (rule: MappedRule) => rule.mappings.filter(m => m.status === 'pending');

export const ruleState = (rule: MappedRule): RuleState => {
    if (pending(rule).length) return 'review';
    if (accepted(rule).some(m => m.technique)) return 'mapped';
    if (accepted(rule).length) return 'tactics';
    return 'unmapped';
};

/** (tactic|technique-or-sub ID) -> the rules covering that exact cell, accepted and pending. */
export interface CellCoverage { accepted: MappedRule[]; pending: MappedRule[] }
export const coverageIndex = (rules: MappedRule[]): Map<string, CellCoverage> => {
    const cells = new Map<string, CellCoverage>();
    for (const rule of rules) {
        for (const m of rule.mappings) {
            const code = m.sub || m.technique;
            if (!code || !m.tactic || m.status === 'rejected') continue;
            const key = `${m.tactic}|${code}`;
            const cell = cells.get(key) ?? { accepted: [], pending: [] };
            const list = m.status === 'accepted' ? cell.accepted : cell.pending;
            if (!list.includes(rule)) list.push(rule);
            cells.set(key, cell);
        }
    }
    return cells;
};

// ---- ATT&CK lookups over /api/mitre/matrix -------------------------------------------------------

export interface MatrixTechnique { t_code: string; name: string; description?: string; tactics?: string[]; subtechniques?: MatrixTechnique[] }
export interface MatrixTactic { id: string; name: string; shortname: string; description?: string; techniques: MatrixTechnique[] }

/** about: the first sentence of MITRE's description, in plain text */
export interface AttackItem { id: string; name: string; parent: string | null; tactics: string[]; about: string }
export interface AttackLookup {
    tactics: { id: string; name: string }[];
    tacticName: (id: string | null | undefined) => string;
    /** The first sentence of MITRE's description of a tactic ("The adversary is trying to …") */
    tacticAbout: (id: string | null | undefined) => string;
    item: (code: string | null | undefined) => AttackItem | undefined;
    items: AttackItem[];
}

const ABBREVIATIONS = /\b(e\.g|i\.e|etc|vs|cf|al)$/i;

/**
 * The first sentence of an ATT&CK description, as plain text: MITRE writes them in Markdown with
 * "(Citation: …)" markers, links and the odd HTML tag.
 */
export const firstSentence = (text: string | undefined): string => {
    if (!text) return '';
    const plain = text
        .replace(/\(Citation:[^)]*\)/g, '')
        .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
        .replace(/<\/?[a-z][^>]*>/gi, '')
        .replace(/\s+/g, ' ')
        .trim();
    for (const match of plain.matchAll(/\.\s+(?=[A-Z(])/g)) {
        const end = match.index ?? 0;
        if (!ABBREVIATIONS.test(plain.slice(0, end))) return plain.slice(0, end + 1);
    }
    return plain;
};

/** The page of a tactic, technique or sub-technique on MITRE's ATT&CK site. */
export const attackUrl = (code: string): string => code.startsWith('TA')
    ? `https://attack.mitre.org/tactics/${code}/`
    : `https://attack.mitre.org/techniques/${code.replace('.', '/')}/`;

export const buildLookup = (matrix: MatrixTactic[]): AttackLookup => {
    const tactics = matrix.map(t => ({ id: t.id, name: t.name }));
    const names = new Map(tactics.map(t => [t.id, t.name]));
    const tacticAbout = new Map(matrix.map(t => [t.id, firstSentence(t.description)]));
    const items = new Map<string, AttackItem>();
    for (const tactic of matrix) {
        for (const tech of tactic.techniques) {
            const entries: [MatrixTechnique, string | null][] = [[tech, null], ...(tech.subtechniques ?? []).map(s => [s, tech.t_code] as [MatrixTechnique, string])];
            for (const [entry, parent] of entries) {
                const known = items.get(entry.t_code) ?? { id: entry.t_code, name: entry.name, parent, tactics: [], about: firstSentence(entry.description) };
                if (!known.tactics.includes(tactic.id)) known.tactics.push(tactic.id);
                items.set(entry.t_code, known);
            }
        }
    }
    return {
        tactics,
        tacticName: id => (id ? names.get(id) ?? id : ''),
        tacticAbout: id => (id ? tacticAbout.get(id) ?? '' : ''),
        item: code => (code ? items.get(code) : undefined),
        items: [...items.values()].sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true })),
    };
};

// ---- API ---------------------------------------------------------------------------------------

export class RulesMappingError extends Error {}

const call = async <T,>(token: string, path: string, init: RequestInit = {}): Promise<T> => {
    const resp = await fetch(`${apiBase()}/api/rule-sets${path}`, {
        ...init,
        headers: { Authorization: `Bearer ${token}`, ...(init.body && !(init.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}), ...(init.headers || {}) },
    });
    if (!resp.ok) {
        let detail = resp.status >= 500
            ? `The server could not complete this (error ${resp.status}). Try again; if it keeps failing, the backend logs show the cause.`
            : resp.status === 401 ? "Your session has expired: reload the page to sign in again."
            : `The request was refused (error ${resp.status}).`;
        try { const body = await resp.json(); if (typeof body?.detail === 'string') detail = body.detail; } catch { /* not JSON */ }
        throw new RulesMappingError(detail);
    }
    return resp.json() as Promise<T>;
};

export const rulesApi = {
    list: (token: string) => call<RuleSetInfo[]>(token, ''),
    get: (token: string, id: string) => call<RuleSet>(token, `/${id}`),
    aiModel: (token: string) => call<AiModel>(token, '/ai-model'),
    importFiles: (token: string, files: File[], name?: string) => {
        const form = new FormData();
        files.forEach(f => form.append('files', f));
        if (name?.trim()) form.append('name', name.trim());
        return call<RuleSet>(token, '', { method: 'POST', body: form });
    },
    addFiles: (token: string, id: string, files: File[]) => {
        const form = new FormData();
        files.forEach(f => form.append('files', f));
        return call<RuleSet>(token, `/${id}/files`, { method: 'POST', body: form });
    },
    update: (token: string, id: string, patch: { name?: string; visibility?: 'private' | 'shared' }) =>
        call<RuleSetInfo>(token, `/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
    remove: (token: string, id: string) => call<{ deleted: string }>(token, `/${id}`, { method: 'DELETE' }),
    /** People on the platform to share with, matching a name or username (the signed-in user left out). */
    people: (token: string, q: string) => call<Person[]>(token, `/people?q=${encodeURIComponent(q)}`),
    /** Who has access (the owner only); people left out lose their access. */
    setAccess: (token: string, id: string, access: { everyone: ShareRole | null; people: { username: string; role: ShareRole }[] }) =>
        call<RuleSetInfo>(token, `/${id}/access`, { method: 'PUT', body: JSON.stringify(access) }),
    review: (token: string, id: string, decisions: { rule: string; mapping: string; action: 'accept' | 'reject' }[],
        bulk?: { action: 'accept' | 'reject'; min_confidence?: number; rules?: string[] }) =>
        call<RuleSet & { changed: number }>(token, `/${id}/review`, { method: 'POST', body: JSON.stringify({ decisions, bulk }) }),
    addMapping: (token: string, id: string, ruleKey: string, body: { tactic?: string; technique?: string; replaces?: string }) =>
        call<RuleSet>(token, `/${id}/rules/${ruleKey}/mappings`, { method: 'POST', body: JSON.stringify(body) }),
    removeMapping: (token: string, id: string, ruleKey: string, mappingId: string) =>
        call<RuleSet>(token, `/${id}/rules/${ruleKey}/mappings/${mappingId}`, { method: 'DELETE' }),
    startSuggestions: (token: string, id: string, retry = false, opts?: SuggestOptions) =>
        call<RuleSetInfo>(token, `/${id}/suggestions${retry ? '?retry=true' : ''}`,
            { method: 'POST', ...(opts ? { body: JSON.stringify(opts) } : {}) }),
    cancelSuggestions: (token: string, id: string) => call<RuleSetInfo>(token, `/${id}/suggestions`, { method: 'DELETE' }),
    /** Downloads the Excel workbook under the name the server gives it. */
    exportExcel: async (token: string, id: string, fallbackName: string) => {
        const resp = await fetch(`${apiBase()}/api/rule-sets/${id}/export`, { headers: { Authorization: `Bearer ${token}` } });
        if (!resp.ok) throw new RulesMappingError(`The export failed (${resp.status})`);
        const disposition = resp.headers.get('Content-Disposition') || '';
        const encoded = /filename\*=UTF-8''([^;]+)/i.exec(disposition)?.[1];
        const filename = encoded ? decodeURIComponent(encoded) : `${fallbackName} - ATT&CK mapping.xlsx`;
        const url = URL.createObjectURL(await resp.blob());
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
};
