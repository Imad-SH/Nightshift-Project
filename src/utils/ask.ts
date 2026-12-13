/**
 * Ask Nightshift: questions answered from read-only searches (backend/app/services/ask).
 */
import { apiBase } from '../config';
import type { SiemEvent } from './siemInvestigation';

export interface AskAlert {
    id: string;
    time: string | null;
    title: string;
    host: string;
    level: number;
    verdict: string;
    case: string | null;
}

export interface AskResult {
    id: string;                       // "R1"
    source: 'siem' | 'nightshift';
    purpose: string;
    query: string;                    // the search in plain words
    error: string | null;
    total?: number;
    exact?: boolean;
    host_count?: number | null;
    first_seen?: string | null;
    last_seen?: string | null;
    facets?: Record<string, { value: string; count: number }[]>;
    events?: SiemEvent[];             // SIEM results
    alerts?: AskAlert[];              // Nightshift results
    link?: string | null;
    took_ms?: number;
}

export interface AskAnswer {
    id: string;
    conversation_id?: string;
    conversation_title?: string;
    question: string;
    alert_id: string | null;
    answer: string;
    follow_ups: string[];
    results: AskResult[];
    siem: string | null;
    model: string;
    notes: string[];
    asked_at: string;
    duration_ms: number;
}

const headers = (token: string) => ({ 'Content-Type': 'application/json', Authorization: `Bearer ${token}` });

const errorText = async (resp: Response) => {
    try {
        const body = await resp.json();
        if (typeof body?.detail === 'string') return body.detail;
    } catch { /* not JSON */ }
    return `Nightshift answered HTTP ${resp.status}.`;
};

/** A conversation in the analyst's list (private to them) */
export interface AskConversation {
    id: string;
    title: string;
    alert_id: string | null;
    questions: number;
    created_at: string | null;
    updated_at: string | null;
}

/** A conversation with its questions and answers, oldest first */
export interface AskConversationFull extends AskConversation {
    turns: AskAnswer[];
}

export const askApi = {
    async ask(token: string, question: string, alertId?: string | null, conversationId?: string | null): Promise<AskAnswer> {
        const resp = await fetch(`${apiBase()}/api/ask`, {
            method: 'POST', headers: headers(token),
            body: JSON.stringify({ question, ...(alertId ? { alert_id: alertId } : {}), ...(conversationId ? { conversation_id: conversationId } : {}) }),
        });
        if (!resp.ok) throw new Error(await errorText(resp));
        return resp.json();
    },
    async conversations(token: string): Promise<AskConversation[]> {
        const resp = await fetch(`${apiBase()}/api/ask/conversations`, { headers: headers(token) });
        if (!resp.ok) throw new Error(await errorText(resp));
        return (await resp.json()).conversations || [];
    },
    async conversation(token: string, id: string): Promise<AskConversationFull> {
        const resp = await fetch(`${apiBase()}/api/ask/conversations/${encodeURIComponent(id)}`, { headers: headers(token) });
        if (!resp.ok) throw new Error(await errorText(resp));
        return resp.json();
    },
    async rename(token: string, id: string, title: string): Promise<AskConversation> {
        const resp = await fetch(`${apiBase()}/api/ask/conversations/${encodeURIComponent(id)}`, {
            method: 'PATCH', headers: headers(token), body: JSON.stringify({ title }),
        });
        if (!resp.ok) throw new Error(await errorText(resp));
        return resp.json();
    },
    async remove(token: string, id: string): Promise<void> {
        const resp = await fetch(`${apiBase()}/api/ask/conversations/${encodeURIComponent(id)}`, { method: 'DELETE', headers: headers(token) });
        if (!resp.ok) throw new Error(await errorText(resp));
    },
    async history(token: string): Promise<AskAnswer[]> {
        const resp = await fetch(`${apiBase()}/api/ask/history`, { headers: headers(token) });
        if (!resp.ok) throw new Error(await errorText(resp));
        return (await resp.json()).questions || [];
    },
    async clearHistory(token: string): Promise<number> {
        const resp = await fetch(`${apiBase()}/api/ask/history`, { method: 'DELETE', headers: headers(token) });
        if (!resp.ok) throw new Error(await errorText(resp));
        return (await resp.json()).cleared || 0;
    },
};

/** Questions to start from, when nothing has been asked yet */
export const EXAMPLES = [
    'Which accounts failed to sign in more than 5 times in the last 24 hours?',
    'Which hosts raised level 10 or higher alerts this week?',
    'Which alerts did the AI mark as Malicious in the last 7 days?',
];

/** Questions about the alert that is open in the stream */
export const ALERT_EXAMPLES = [
    'What else did this alert\'s account do that day?',
    'What happened on this alert\'s host in the hour before it?',
    'Has this rule fired before, and for whom?',
    'Where else has this alert\'s source address been seen?',
];

/** "Today", "Yesterday", "Previous 7 days", "Older": the conversation list's groups */
export const dayGroup = (iso: string | null, now = new Date()): string => {
    const d = new Date(iso || '');
    if (isNaN(d.getTime())) return 'Older';
    const start = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const days = Math.round((start(now) - start(d)) / 86_400_000);
    return days <= 0 ? 'Today' : days === 1 ? 'Yesterday' : days < 7 ? 'Previous 7 days' : 'Older';
};
export const DAY_GROUPS = ['Today', 'Yesterday', 'Previous 7 days', 'Older'];
