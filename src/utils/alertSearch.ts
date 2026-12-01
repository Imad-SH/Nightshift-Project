/**
 * The Live Alerts search bar: what an alert can be found by, and how a query matches.
 *
 * A query is words (all must match, in any order and any field) and "quoted phrases" (matched as
 * written); case does not matter. An alert is found by its title, agent and agent IP, alert id, rule
 * (id, description, groups, MITRE), manager, log source, AI verdict and summary, case id, who imported
 * it, and the values in its data and raw log (IPs, users, hosts, hashes, URLs...).
 */
import type { Alert } from '../types';
import { alertBody } from './alertFacts';

// Long values (raw logs, big data blocks) are searched up to this many characters
const MAX_PART = 4000;

// The text an alert is searched in, lower-cased; built once per alert object, and again when its AI
// result changes (the live store updates the verdict and results of an alert in place)
const cache = new WeakMap<object, { text: string; verdict: unknown; ai: unknown }>();

function scalars(value: any, out: string[], depth = 0) {
    if (value == null || depth > 6) return;
    if (Array.isArray(value)) { value.forEach(v => scalars(v, out, depth + 1)); return; }
    if (typeof value === 'object') { Object.values(value).forEach(v => scalars(v, out, depth + 1)); return; }
    out.push(String(value));
}

export function searchText(alert: Alert): string {
    const a = alert as any;
    const hit = cache.get(alert);
    if (hit && hit.verdict === alert.verdict && hit.ai === a.rawData?.ai_analysis_results) return hit.text;
    const body = alertBody(a.rawData);
    const rule = body.rule || {};
    const data: string[] = [];
    scalars(body.data, data);
    const parts = [
        alert.title, alert.agent, alert.id, alert.verdict, a.case_id,
        rule.id, rule.description, (rule.groups || []).join(' '),
        [rule.mitre?.id, rule.mitre?.tactic, rule.mitre?.technique].flat().filter(Boolean).join(' '),
        body.agent?.name, body.agent?.ip, body.agent?.id, body.manager?.name, body.location, body.decoder?.name,
        body.ai_analysis_results?.agent_judge?.verdict, body.ai_analysis_results?.agent_screener?.summary,
        a.rawData?._injected_by,
        data.join(' ').slice(0, MAX_PART),
        typeof body.full_log === 'string' ? body.full_log.slice(0, MAX_PART) : '',
    ];
    const text = parts.filter(p => p != null && p !== '').join(' │ ').toLowerCase();
    cache.set(alert, { text, verdict: alert.verdict, ai: a.rawData?.ai_analysis_results });
    return text;
}

/** The query's terms: "quoted phrases" whole, other words one by one, lower-cased */
export function searchTerms(query: string): string[] {
    const terms: string[] = [];
    const re = /"([^"]+)"|(\S+)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(query)) !== null) {
        const term = (m[1] ?? m[2] ?? '').trim().toLowerCase();
        if (term) terms.push(term);
    }
    return terms;
}

/** True when every term is found in the alert */
export function matchesSearch(alert: Alert, terms: string[]): boolean {
    if (!terms.length) return true;
    const text = searchText(alert);
    return terms.every(t => text.includes(t));
}

/** The text cut into plain and matching pieces, to highlight the terms in it */
export function highlightParts(text: string, terms: string[]): { text: string; match: boolean }[] {
    if (!terms.length || !text) return [{ text, match: false }];
    const pattern = new RegExp(`(${terms.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi');
    return text.split(pattern).filter(Boolean).map(piece => ({ text: piece, match: terms.includes(piece.toLowerCase()) }));
}
