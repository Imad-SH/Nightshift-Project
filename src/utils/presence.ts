/**
 * Shared Sessions helpers: analyst colours and initials, who has an alert open, and the wording
 * for who started an analysis. The components that show them are in components/Presence.tsx.
 */
import { useMemo } from 'react';
import { usePresence } from '../hooks/useSocket';
import { useSocAuth } from '../contexts/AuthContext';
import type { PresenceStatus, PresenceUser, ScanRun } from '../types';

// One colour per analyst, the same everywhere (picked from the username). No red, orange or
// amber: on this screen those mean severity.
const COLORS = [
    'bg-violet-600 text-violet-50',
    'bg-emerald-600 text-emerald-50',
    'bg-sky-600 text-sky-50',
    'bg-fuchsia-600 text-fuchsia-50',
    'bg-indigo-500 text-indigo-50',
    'bg-teal-600 text-teal-50',
    'bg-pink-600 text-pink-50',
    'bg-blue-600 text-blue-50',
];

export const userColor = (username: string) => {
    let hash = 0;
    for (let i = 0; i < username.length; i++) hash = (hash * 31 + username.charCodeAt(i)) | 0;
    return COLORS[Math.abs(hash) % COLORS.length];
};

export const initials = (name: string) => {
    const parts = name.trim().split(/[\s._-]+/).filter(Boolean);
    if (parts.length === 0) return '?';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[1][0]).toUpperCase();
};

/** The signed-in analyst's username, as the server knows it */
export const useMyUsername = (): string | undefined => {
    const { user } = useSocAuth();
    return (user as any)?.preferred_username;
};

/**
 * Statuses an analyst can choose, then "away", shown when an available analyst is inactive.
 * Names and badge colours as in Microsoft Teams (the badges are StatusIcon in components/Presence.tsx).
 */
export type ShownStatus = PresenceStatus | 'away';
export const STATUS_INFO: Record<ShownStatus, { label: string; hint: string; color: string; text: string }> = {
    available: { label: 'Available', hint: 'Ready to take alerts', color: '#3DB838', text: 'text-emerald-300' },
    incident: { label: 'Busy', hint: "Don't assign new alerts", color: '#D13438', text: 'text-rose-300' },
    break: { label: 'Be right back', hint: 'Away for a few minutes', color: '#EAA300', text: 'text-amber-300' },
    off_shift: { label: 'Offline', hint: 'Off duty: colleagues see you as offline', color: '#999999', text: 'text-slate-400' },
    away: { label: 'Away', hint: 'Inactive for a while', color: '#EAA300', text: 'text-amber-300' },
};

/** A status as shown on a profile: one of the above, or "offline" when the person is not signed in */
export type PresenceLook = ShownStatus | 'offline';
export const lookLabel = (s: PresenceLook) => (s === 'offline' ? 'Offline' : STATUS_INFO[s].label);
export const CHOOSABLE: PresenceStatus[] = ['available', 'incident', 'break', 'off_shift'];

export const shownStatus = (u: { status?: PresenceStatus; idle?: boolean }): ShownStatus => {
    const status = u.status && STATUS_INFO[u.status] ? u.status : 'available';
    return status === 'available' && u.idle ? 'away' : status;
};

/** This analyst as colleagues see them (undefined while disconnected) */
export const useMyPresence = (): PresenceUser | undefined => {
    const users = usePresence();
    const me = useMyUsername();
    return useMemo(() => users.find(u => u.username === me), [users, me]);
};

/** Colleagues (not you) who have this alert open */
export const useAlertViewers = (alertId: string | undefined): PresenceUser[] => {
    const users = usePresence();
    const me = useMyUsername();
    return useMemo(
        () => (alertId ? users.filter(u => u.username !== me && u.viewing.includes(alertId)) : []),
        [users, me, alertId]
    );
};

/** "Sara", "Sara and Imad", "Sara and 2 others" */
export const namesText = (users: { name: string }[]) => {
    if (users.length === 0) return '';
    if (users.length === 1) return users[0].name;
    if (users.length === 2) return `${users[0].name} and ${users[1].name}`;
    return `${users[0].name} and ${users.length - 1} others`;
};

export const agoText = (iso: string | undefined, now = Date.now()) => {
    if (!iso) return '';
    const seconds = Math.max(0, Math.floor((now - new Date(iso).getTime()) / 1000));
    if (isNaN(seconds)) return '';
    if (seconds < 10) return 'just now';
    if (seconds < 60) return `${seconds}s ago`;
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes} min ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours}h ago`;
    return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
};

export const runTime = (iso: string | undefined) => {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    return d.toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
};

/** Who started an analysis: "you", the analyst's name, or null when it was automatic */
export const runStarter = (run: ScanRun | undefined | null, me: string | undefined) => {
    if (!run || run.auto || !run.by) return null;
    return run.by === me ? 'you' : (run.name || run.by);
};

/** "Started by Sara", "Started by you", "Started automatically" */
export const runLabel = (run: ScanRun | undefined | null, me: string | undefined) => {
    if (!run) return null;
    const who = runStarter(run, me);
    return who ? `Started by ${who}` : 'Started automatically';
};
