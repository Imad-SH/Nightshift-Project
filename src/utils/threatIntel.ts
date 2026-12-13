/**
 * Threat intel summary: one weighed line per indicator, from Agent 2 (backend/app/services/threat_intel.py).
 */

import { apiBase } from '../config';

export type IntelLevel = 'strong' | 'moderate' | 'weak' | 'clean' | 'known_benign' | 'unknown';

export interface IntelSummary {
    ioc: string;
    type: string;
    level: IntelLevel;
    flagged: number;
    answered: number;
    failed: string[];
    known_benign: boolean;
    last_bad_report: string | null;
    stale: boolean;
    text: string;
}

export const INTEL_LOOK: Record<IntelLevel, { label: string; dot: string; hint: string }> = {
    strong: { label: 'Strong', dot: 'bg-rose-400', hint: 'A curated malware database lists it, or several services agree' },
    moderate: { label: 'Moderate', dot: 'bg-orange-400', hint: 'One service flags it clearly, or several weakly' },
    weak: { label: 'Weak', dot: 'bg-slate-300', hint: 'A faint signal (for example 1 engine of 90): not evidence by itself' },
    clean: { label: 'Clean', dot: 'bg-emerald-400', hint: 'The services that answered do not flag it' },
    known_benign: { label: 'Known benign', dot: 'bg-sky-400', hint: 'A known business service or benign scanner' },
    unknown: { label: 'Unknown', dot: 'bg-slate-500', hint: 'No service had an answer' },
};

const dig = (obj: unknown, path: string): unknown =>
    path.split('.').reduce<unknown>((cur, key) => (cur && typeof cur === 'object' ? (cur as Record<string, unknown>)[key] : undefined), obj);

/** The summaries for an alert: from the live scan, otherwise from the stored results */
export const threatIntelOf = (alert: unknown, rawData: unknown): IntelSummary[] | null => {
    for (const c of [
        dig(alert, 'node_results.agent_investigator.threat_intel'),
        dig(rawData, 'ai_analysis_results.agent_investigator.threat_intel'),
        dig(dig(alert, 'rawData') || alert, 'ai_analysis_results.agent_investigator.threat_intel'),
    ]) {
        if (Array.isArray(c)) return c as IntelSummary[];
    }
    return null;
};

// ---- what was looked up, and lookups on request -------------------------------------------------

export interface IntelLink { tool: string; url: string }

/** One service's answer about an indicator (older alerts don't have them: their sentence is shown instead) */
export interface IntelSource {
    tool: string;
    result: 'flagged' | 'known_benign' | 'clean' | 'info' | 'no_verdict' | 'not_listed' | 'not_seen' | 'no_answer';
    strength: 'strong' | 'moderate' | 'weak' | null;
    detail: string;
    url: string | null;
    /** Why the service did not answer */
    error?: string;
}

/** How each answer reads in the table: the word, and its colour */
export const sourceResult = (s: IntelSource): { label: string; tone: string } => {
    if (s.result === 'flagged') {
        return s.strength === 'strong' ? { label: 'Flagged: strong', tone: 'text-rose-300' }
            : s.strength === 'moderate' ? { label: 'Flagged: moderate', tone: 'text-orange-300' }
            : { label: 'Flagged: weak', tone: 'text-slate-200' };
    }
    return {
        known_benign: { label: 'Known benign', tone: 'text-sky-300' },
        clean: { label: 'Clean', tone: 'text-emerald-300' },
        info: { label: 'Information', tone: 'text-slate-300' },
        no_verdict: { label: 'No verdict', tone: 'text-slate-400' },
        not_listed: { label: 'Not listed', tone: 'text-slate-400' },
        not_seen: { label: 'Not seen', tone: 'text-slate-400' },
        no_answer: { label: 'No answer', tone: 'text-amber-300' },
    }[s.result] || { label: 'Not seen', tone: 'text-slate-400' };
};

/** The service's logo, as drawn for a dark background (AbuseIPDB and MxToolbox have light copies of their black parts) */
export const serviceLogo = (tool: string): string | null => {
    const t = tool.toLowerCase();
    if (t.includes('virustotal')) return '/assets/VT Icon.PNG';
    if (t.includes('abuseipdb')) return '/assets/abuseipdb-logo-dark.png';
    if (t.includes('urlscan')) return '/assets/Urlscan logo.png';
    if (t.includes('greynoise')) return '/assets/GreyNoise Logo.png';
    if (t.includes('shodan')) return '/assets/Shodan Logo.png';
    if (t.includes('otx') || t.includes('alienvault')) return '/assets/OTX Logo.png';
    if (t.includes('hybrid')) return '/assets/Hybrid Analysis logo.png';
    if (t.includes('mxtoolbox')) return '/assets/mxtoolbox-logo-dark.png';
    if (t.includes('threatfox')) return '/assets/threatfox_logo.png';
    if (t.includes('urlhaus') || t.includes('malwarebazaar') || t.includes('abuse.ch')) return '/assets/abuse_ch-icon.avif';
    if (t.includes('emailrep')) return '/assets/email_rep_logo.png';
    if (t.includes('nvd') || t.includes('nist')) return '/assets/nist-logo.png';
    return null;
};

/**
 * The service's own page for an indicator, for the services that sent no link (not seen, no answer): the
 * analyst can still look there. Null when the service has no page for this kind of indicator.
 */
export const serviceUrl = (tool: string, ioc: string, type: string): string | null => {
    const t = tool.toLowerCase();
    const kind = (type || '').toLowerCase();
    const isIp = kind === 'ip';
    const isHash = ['md5', 'sha1', 'sha256', 'sha512', 'hash'].includes(kind);
    let host = ioc;
    if (/^https?:\/\//i.test(ioc)) { try { host = new URL(ioc).hostname; } catch { /* not a URL: as it is */ } }
    const e = encodeURIComponent;
    if (t.includes('virustotal')) return `https://www.virustotal.com/gui/search/${e(ioc)}`;
    if (t.includes('abuseipdb')) return `https://www.abuseipdb.com/check/${e(host)}`;
    if (t.includes('greynoise')) return isIp ? `https://viz.greynoise.io/ip/${e(ioc)}` : null;
    if (t.includes('shodan')) return isIp ? `https://www.shodan.io/host/${e(ioc)}` : isHash ? null : `https://www.shodan.io/domain/${e(host)}`;
    if (t.includes('otx') || t.includes('alienvault')) {
        const section = isIp ? 'ip' : isHash ? 'file' : kind === 'url' ? 'url' : kind === 'cve' ? 'cve' : 'domain';
        return `https://otx.alienvault.com/indicator/${section}/${e(section === 'url' ? ioc : section === 'domain' ? host : ioc)}`;
    }
    if (t.includes('urlscan')) return `https://urlscan.io/search/#${e(host)}`;
    if (t.includes('urlhaus')) return kind === 'url' ? `https://urlhaus.abuse.ch/browse.php?search=${e(ioc)}` : `https://urlhaus.abuse.ch/host/${e(host)}/`;
    if (t.includes('malwarebazaar')) return isHash ? `https://bazaar.abuse.ch/sample/${e(ioc)}/` : null;
    if (t.includes('threatfox')) return `https://threatfox.abuse.ch/browse.php?search=ioc%3A${e(ioc)}`;
    if (t.includes('hybrid')) return `https://www.hybrid-analysis.com/search?query=${e(ioc)}`;
    if (t.includes('mxtoolbox')) return `https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3a${e(host)}&run=toolpage`;
    if (t.includes('emailrep')) return `https://emailrep.io/${e(ioc)}`;
    if (t.includes('nvd') || t.includes('nist')) return kind === 'cve' ? `https://nvd.nist.gov/vuln/detail/${e(ioc)}` : null;
    return null;
};

/** "IP address", "File hash (SHA-256)"... */
export const iocKind = (type: string): string => ({
    ip: 'IP address', domain: 'Domain', url: 'URL', email: 'Email address', cve: 'Vulnerability',
    md5: 'File hash (MD5)', sha1: 'File hash (SHA-1)', sha256: 'File hash (SHA-256)', sha512: 'File hash (SHA-512)',
    file_path: 'File path', hash: 'File hash',
}[(type || '').toLowerCase()] || '');

export interface IntelExtra {
    links?: IntelLink[];
    sources?: IntelSource[];
    /** The answers came from an earlier scan (the indicator was flagged then): when the services were asked */
    from_store?: { checked_at: string | null; first_flagged_at: string | null };
    /** Looked up on an analyst's request */
    checked?: { at: string; by: string };
}

export interface TriageDecision {
    ioc: string;
    type: string;
    decision: 'check' | 'skip' | 'stored';
    why: string;
    by: 'rule' | 'ai' | 'analyst';
}

/** Agent 2's decisions on which indicators to look up */
export const triageOf = (alert: unknown, rawData: unknown): TriageDecision[] => {
    for (const c of [
        dig(alert, 'node_results.agent_investigator.ioc_triage'),
        dig(rawData, 'ai_analysis_results.agent_investigator.ioc_triage'),
        dig(dig(alert, 'rawData') || alert, 'ai_analysis_results.agent_investigator.ioc_triage'),
    ]) {
        if (Array.isArray(c)) return c as TriageDecision[];
    }
    return [];
};

/** Look an indicator up now ("Check again", "Check anyway"); the answer replaces the stored one */
export const checkIndicator = async (token: string, ioc: string, type: string, alertId?: string | null): Promise<IntelSummary & IntelExtra> => {

    const resp = await fetch(`${apiBase()}/api/threat-intel/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ ioc, type, ...(alertId ? { alert_id: alertId } : {}) }),
    });
    if (!resp.ok) {
        let detail = `Nightshift answered HTTP ${resp.status}.`;
        try { const b = await resp.json(); if (typeof b?.detail === 'string') detail = b.detail; } catch { /* not JSON */ }
        throw new Error(detail);
    }
    return (await resp.json()).summary;
};
