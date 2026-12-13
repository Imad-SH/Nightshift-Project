/**
 * Shared Sessions: avatars of the analysts online, who has an alert open, who started an analysis.
 * The helpers behind them are in utils/presence.ts.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Check, LogOut, Pencil, X } from 'lucide-react';
import { cn } from './DashboardLayout';
import { usePresence, useSocket, savedStatus, setMyStatus } from '../hooks/useSocket';
import { useSocAuth } from '../contexts/AuthContext';
import { CHOOSABLE, STATUS_INFO, initials, lookLabel, shownStatus, useMyPresence, useMyUsername, userColor, type PresenceLook, type ShownStatus } from '../utils/presence';
import type { PresenceStatus, PresenceUser } from '../types';

// Longest status message (the server cuts longer ones)
const MAX_MESSAGE = 120;

export const Avatar = ({ username, name, size = 18, idle, ring = 'ring-slate-950', title, className }: {
    username: string; name: string; size?: number; idle?: boolean; ring?: string; title?: string; className?: string;
}) => (
    <span
        title={title ?? (idle ? `${name} (away)` : name)}
        style={{ width: size, height: size, fontSize: Math.max(7.5, size * 0.42) }}
        className={cn(
            "relative inline-flex shrink-0 items-center justify-center rounded-full font-bold leading-none ring-2 select-none",
            userColor(username), ring, idle && "opacity-45 grayscale-[0.4]", className
        )}
    >
        {initials(name)}
    </span>
);

/** Overlapping avatars, then "+N" past `max` */
export const AvatarStack = ({ users, size = 18, max = 3, ring, title }: {
    users: PresenceUser[]; size?: number; max?: number; ring?: string; title?: string;
}) => {
    if (users.length === 0) return null;
    const shown = users.slice(0, max);
    const extra = users.length - shown.length;
    return (
        <span className="inline-flex items-center" title={title}>
            {shown.map((u, i) => (
                <Avatar key={u.username} username={u.username} name={u.name} idle={u.idle} size={size} ring={ring}
                    title={title ? '' : undefined} className={i > 0 ? '-ml-1.5' : undefined} />
            ))}
            {extra > 0 && (
                <span
                    style={{ width: size, height: size, fontSize: Math.max(7.5, size * 0.4) }}
                    className={cn("-ml-1.5 inline-flex items-center justify-center rounded-full bg-slate-700 text-slate-100 font-bold ring-2", ring || 'ring-slate-950')}
                >
                    +{extra}
                </span>
            )}
        </span>
    );
};

/** Top bar: which colleagues are online. Hover for the list, with the alert each one has open. */
export const TeamPresence = () => {
    const users = usePresence();
    const me = useMyUsername();
    const [open, setOpen] = useState(false);
    // Colleagues only (your own status is in your menu), and not those showing as offline
    const colleagues = useMemo(() => users.filter(u => u.username !== me && shownStatus(u) !== 'off_shift'), [users, me]);
    // Nothing to show when no colleague is online (or not connected yet). Close the list too, so it
    // does not reappear already open when someone comes online.
    if (colleagues.length === 0) {
        if (open) setOpen(false);
        return null;
    }

    return (
        <div className="relative" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
            <button
                onClick={() => setOpen(v => !v)}
                className={cn(
                    "flex items-center gap-2.5 pl-2 pr-3 py-1.5 rounded-md border transition-all duration-300",
                    open ? "bg-cyan-500/20 border-cyan-400" : "bg-cyan-950/40 border-cyan-500/30 hover:border-cyan-400/60"
                )}
            >
                <AvatarStack users={colleagues} size={22} max={4} ring="ring-[#0a2a33]" />
                <span className="text-[11.5px] font-semibold leading-none whitespace-nowrap text-cyan-100">
                    {colleagues.length} online
                </span>
            </button>

            <AnimatePresence>
                {open && (
                    <motion.div
                        initial={{ opacity: 0, y: 10, scale: 0.95 }}
                        animate={{ opacity: 1, y: 0, scale: 1 }}
                        exit={{ opacity: 0, y: 10, scale: 0.95 }}
                        className="absolute top-full right-0 pt-3 z-[1001] w-[320px]"
                    >
                        <TeamPanel users={colleagues} onPick={() => setOpen(false)} />
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    );
};

const TeamPanel = ({ users, onPick }: { users: PresenceUser[]; onPick: () => void }) => {
    // Rendered only while open, so the header does not follow every alert update
    const { alerts } = useSocket();
    const titleOf = (id: string) => alerts.find(a => a.id === id)?.title || `Alert ${id.slice(0, 10)}…`;
    const openAlert = (id: string) => {
        window.dispatchEvent(new CustomEvent('open-alert', { detail: { alert_id: id } }));
        onPick();
    };
    // "2 available · 1 busy"
    const counts = (['available', 'incident', 'break', 'away', 'off_shift'] as ShownStatus[])
        .map(s => [s, users.filter(u => shownStatus(u) === s).length] as const)
        .filter(([, n]) => n > 0)
        .map(([s, n]) => `${n} ${STATUS_INFO[s].label.toLowerCase()}`)
        .join(' · ');

    return (
        // Solid, in the colour the top bar renders as: inside the header's own blur, a translucent
        // panel would show the page text behind it
        <div className="bg-[#092a35] border-2 border-cyan-500/30 rounded-xl shadow-[0_20px_50px_rgba(0,0,0,0.6)] p-2 relative">
            <div className="absolute top-0 inset-x-0 h-[1px] bg-gradient-to-r from-transparent via-cyan-400/40 to-transparent" />
            <div className="flex items-center justify-between px-2.5 pt-1.5 pb-2 mb-1 border-b border-cyan-500/15">
                <span className="text-[9.5px] font-mono font-bold text-cyan-400/80 uppercase tracking-[0.2em]">Online now</span>
                <span className="text-[10.5px] text-cyan-200/60 truncate ml-3">{counts}</span>
            </div>
            <div className="max-h-[340px] overflow-y-auto cyber-scrollbar">
                {users.map(u => {
                    const status = STATUS_INFO[shownStatus(u)];
                    return (
                        <div key={u.username} className="flex items-start gap-2.5 px-2.5 py-2 rounded-lg">
                            <span className="relative mt-0.5">
                                <Avatar username={u.username} name={u.name} size={26} ring="ring-transparent" title={u.name} />
                                <StatusDot status={shownStatus(u)} size={14} />
                            </span>
                            <div className="min-w-0 flex-1">
                                <div className="text-[12.5px] font-semibold text-cyan-50 truncate">{u.name}</div>
                                <div className="flex items-baseline gap-1.5 text-[11px] min-w-0" title={u.message ? `${status.label}: ${u.message}` : status.hint}>
                                    <span className={cn("shrink-0 font-semibold", status.text)}>{status.label}</span>
                                    {u.message && <span className="truncate text-slate-300 italic">“{u.message}”</span>}
                                </div>
                                {u.viewing.length === 0 ? (
                                    <div className="text-[11px] text-slate-500">No alert open</div>
                                ) : (
                                    u.viewing.map(id => (
                                        <button
                                            key={id}
                                            onClick={() => openAlert(id)}
                                            title={`${titleOf(id)}\nClick to open this alert`}
                                            className="group/view flex items-baseline gap-1.5 max-w-full text-left text-[11px] transition-colors"
                                        >
                                            <span className="shrink-0 font-semibold text-cyan-400/80">Viewing:</span>
                                            <span className="truncate text-slate-200 group-hover/view:text-cyan-200 group-hover/view:underline underline-offset-2">{titleOf(id)}</span>
                                        </button>
                                    ))
                                )}
                            </div>
                        </div>
                    );
                })}
            </div>
        </div>
    );
};

/**
 * A status badge drawn like Microsoft Teams': green with a tick (available), red (busy), amber with a
 * clock (be right back, away), a grey ring with a cross (offline). With `surface`, the colour behind it,
 * the badge gets a cut-out ring of that colour, as on an avatar's corner.
 */
export const StatusIcon = ({ status, size = 12, surface, label, className }: {
    status: PresenceLook; size?: number; surface?: string; label?: string; className?: string;
}) => {
    const offline = status === 'off_shift' || status === 'offline';
    const color = offline ? STATUS_INFO.off_shift.color : STATUS_INFO[status].color;
    const k = surface ? 0.75 : 1;
    return (
        <svg width={size} height={size} viewBox="0 0 16 16" className={cn("shrink-0", className)}
            role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : true}>
            {label && <title>{label}</title>}
            {surface && <circle cx="8" cy="8" r="8" fill={surface} />}
            <g transform={`translate(8 8) scale(${k}) translate(-8 -8)`}>
                {offline ? (
                    <>
                        <circle cx="8" cy="8" r="7.1" fill="none" stroke={color} strokeWidth="1.8" />
                        <path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4" stroke={color} strokeWidth="1.7" strokeLinecap="round" />
                    </>
                ) : (
                    <>
                        <circle cx="8" cy="8" r="8" fill={color} />
                        {status === 'available' && (
                            <path d="M4.7 8.3l2.3 2.3 4.4-4.6" fill="none" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
                        )}
                        {(status === 'break' || status === 'away') && (
                            <path d="M8 4.5v3.9l2.5 1.6" fill="none" stroke="#fff" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
                        )}
                    </>
                )}
            </g>
        </svg>
    );
};

/** The status badge on an avatar's corner; `surface` is the panel colour behind the avatar */
export const StatusDot = ({ status, size = 12, surface = '#092a35', className }: {
    status: PresenceLook; size?: number; surface?: string; className?: string;
}) => (
    <StatusIcon status={status} size={size} surface={surface} label={lookLabel(status)}
        className={cn("absolute -bottom-1 -right-1", className)} />
);

/** Top bar: your avatar. Click for your card: name, email, role, status, status message, sign out. */
export const UserMenu = () => {
    const { user, userTitle, isSocAdmin, logout } = useSocAuth();
    const me = useMyPresence();
    const username: string = (user as any)?.preferred_username || 'me';
    const name: string = (user as any)?.name || username;
    const email: string = (user as any)?.email || '';
    const role = userTitle || (isSocAdmin ? 'Administrator' : '');
    // What colleagues see; before the server answers, what this browser saved
    const saved = savedStatus();
    const status: PresenceStatus = me?.status || saved?.status || 'available';
    const message = me ? (me.message || '') : (saved?.message || '');
    const shown: ShownStatus = me ? shownStatus(me) : status;

    const [open, setOpen] = useState(false);
    const [editing, setEditing] = useState(false);
    const [draft, setDraft] = useState('');
    const ref = useRef<HTMLDivElement>(null);
    const close = () => { setOpen(false); setEditing(false); };

    // Close on a click outside, or Escape
    useEffect(() => {
        if (!open) return;
        const onDown = (e: MouseEvent) => {
            if (ref.current && !ref.current.contains(e.target as Node)) { setOpen(false); setEditing(false); }
        };
        // preventDefault marks the key as used, so the same Escape doesn't also restore a maximized panel
        const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.preventDefault(); setOpen(false); setEditing(false); } };
        document.addEventListener('mousedown', onDown);
        document.addEventListener('keydown', onKey);
        return () => {
            document.removeEventListener('mousedown', onDown);
            document.removeEventListener('keydown', onKey);
        };
    }, [open]);

    const startEditing = () => { setDraft(message); setEditing(true); };
    const saveMessage = () => { setMyStatus(status, draft.trim()); setEditing(false); };

    return (
        <div ref={ref} className="relative">
            <button
                onClick={() => (open ? close() : setOpen(true))}
                title={`${name} · ${STATUS_INFO[shown].label}`}
                className={cn(
                    "relative block rounded-full ring-2 transition-all duration-300",
                    open ? "ring-cyan-400 shadow-[0_0_15px_rgba(34,211,238,0.3)]" : "ring-cyan-500/30 hover:ring-cyan-400/70"
                )}
            >
                <Avatar username={username} name={name} size={34} ring="ring-transparent" title="" />
                <StatusDot status={shown} size={16} />
            </button>

            <AnimatePresence>
                {open && (
                    <motion.div
                        initial={{ opacity: 0, y: 10, scale: 0.95 }}
                        animate={{ opacity: 1, y: 0, scale: 1 }}
                        exit={{ opacity: 0, y: 10, scale: 0.95 }}
                        className="absolute top-full right-0 pt-3 z-[1001] w-[310px]"
                    >
                        <div className="bg-[#092a35] border-2 border-cyan-500/30 rounded-xl shadow-[0_20px_50px_rgba(0,0,0,0.6)] overflow-hidden relative">
                            <div className="absolute top-0 inset-x-0 h-[1px] bg-gradient-to-r from-transparent via-cyan-400/40 to-transparent" />

                            {/* Who you are */}
                            <div className="flex items-center gap-3 px-4 pt-4 pb-3.5">
                                <span className="relative shrink-0">
                                    <Avatar username={username} name={name} size={46} ring="ring-transparent" title="" />
                                    <StatusDot status={shown} size={18} className="-bottom-0.5 -right-0.5" />
                                </span>
                                <div className="min-w-0">
                                    <div className="text-[14px] font-semibold text-cyan-50 truncate" title={name}>{name}</div>
                                    {email && <div className="text-[11.5px] text-slate-400 truncate" title={email}>{email}</div>}
                                    {role && (
                                        <span className="mt-1.5 inline-block text-[9.5px] font-mono font-bold uppercase tracking-widest text-cyan-300 border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-[2px] rounded">
                                            {role}
                                        </span>
                                    )}
                                </div>
                            </div>

                            {/* Status */}
                            <div className="border-t border-cyan-500/15 p-1.5">
                                {CHOOSABLE.map(s => (
                                    <button
                                        key={s}
                                        onClick={() => setMyStatus(s, message)}
                                        className="w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-left hover:bg-cyan-500/10 transition-colors"
                                    >
                                        <StatusIcon status={s} size={16} />
                                        <span className="min-w-0 flex-1">
                                            <span className="block text-[12.5px] text-cyan-50 leading-tight">{STATUS_INFO[s].label}</span>
                                            <span className="block text-[10.5px] text-slate-400 leading-tight truncate">{STATUS_INFO[s].hint}</span>
                                        </span>
                                        {status === s && <Check size={14} className="shrink-0 text-cyan-300" />}
                                    </button>
                                ))}
                                {shown === 'away' && (
                                    <p className="px-2.5 pt-1 pb-0.5 text-[10.5px] text-amber-300/80">Colleagues see you as Away: you have been inactive.</p>
                                )}
                            </div>

                            {/* Status message */}
                            <div className="border-t border-cyan-500/15 p-1.5">
                                {editing ? (
                                    <div className="px-1.5 py-1">
                                        <input
                                            autoFocus
                                            value={draft}
                                            maxLength={MAX_MESSAGE}
                                            onChange={e => setDraft(e.target.value)}
                                            onKeyDown={e => {
                                                if (e.key === 'Enter') saveMessage();
                                                if (e.key === 'Escape') { e.stopPropagation(); e.nativeEvent.stopImmediatePropagation(); setEditing(false); }
                                            }}
                                            placeholder="e.g. Handling the phishing campaign, ping me"
                                            className="w-full bg-slate-950/50 border border-cyan-500/30 rounded-lg px-2.5 py-1.5 text-[12px] text-cyan-50 outline-none focus:border-cyan-400/70 placeholder:text-slate-500"
                                        />
                                        <div className="flex items-center justify-between mt-1.5">
                                            <span className="text-[10px] text-slate-500">{draft.length}/{MAX_MESSAGE}</span>
                                            <div className="flex gap-1.5">
                                                <button onClick={() => setEditing(false)} className="px-2.5 py-1 rounded-md text-[11px] text-slate-300 hover:bg-slate-700/50 transition-colors">Cancel</button>
                                                <button onClick={saveMessage} className="px-2.5 py-1 rounded-md text-[11px] font-semibold text-cyan-200 bg-cyan-500/15 border border-cyan-500/40 hover:bg-cyan-500/25 transition-colors">Save</button>
                                            </div>
                                        </div>
                                    </div>
                                ) : message ? (
                                    <div className="flex items-start gap-2 px-2.5 py-1.5">
                                        <span className="min-w-0 flex-1 text-[12px] text-slate-200 italic break-words">“{message}”</span>
                                        <button onClick={startEditing} title="Edit the message" className="shrink-0 p-0.5 rounded text-slate-400 hover:text-cyan-300 transition-colors"><Pencil size={12} /></button>
                                        <button onClick={() => setMyStatus(status, '')} title="Clear the message" className="shrink-0 p-0.5 rounded text-slate-400 hover:text-rose-300 transition-colors"><X size={13} /></button>
                                    </div>
                                ) : (
                                    <button onClick={startEditing} className="w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-left text-[12px] text-slate-300 hover:bg-cyan-500/10 hover:text-cyan-100 transition-colors">
                                        <Pencil size={13} className="shrink-0 text-slate-400" />
                                        Set a status message
                                    </button>
                                )}
                            </div>

                            {/* Sign out */}
                            <div className="border-t border-cyan-500/15 p-1.5">
                                <button onClick={() => logout()} className="w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-left text-[12px] text-slate-300 hover:bg-rose-500/10 hover:text-rose-200 transition-colors">
                                    <LogOut size={13} className="shrink-0" />
                                    Sign out
                                </button>
                            </div>
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    );
};
