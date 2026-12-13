/**
 * Ask Nightshift: a question in plain words, answered from read-only searches in the SIEM and in
 * Nightshift's alerts. Opened from the top bar (or Ctrl+K); stays open beside the page so the analyst
 * keeps the alert in view. Questions are kept in conversations, private to each account (a list on the
 * left, like chat sessions): a follow-up is answered with the earlier questions in mind, and the panel
 * reopens on the conversation the analyst was in. The backend is backend/app/services/ask.
 */
import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import {
    ArrowUp, Check, ChevronDown, ChevronRight, Copy, ExternalLink, Loader2, Lock, MessageSquareText,
    PanelLeftClose, PanelLeftOpen, Pencil, RotateCcw, Search, SquarePen, Trash2, X,
} from 'lucide-react';
import { cn } from './DashboardLayout';
import { useSocAuth } from '../contexts/AuthContext';
import { useSocket } from '../hooks/useSocket';
import {
    ALERT_EXAMPLES, askApi, DAY_GROUPS, dayGroup, EXAMPLES,
    type AskAnswer, type AskConversation, type AskResult,
} from '../utils/ask';
import { day, durationText, FACET_LABEL, FOCUS, modelName, MONO_FACETS, PILL, splitCitations, time } from '../utils/siemInvestigation';
import { useNarrow } from '../utils/useNarrow';
import { EventLine, LevelBadge } from './SiemInvestigation';

type Turn =
    | { key: string; status: 'pending'; question: string; aboutAlert: string | null }
    | { key: string; status: 'error'; question: string; aboutAlert: string | null; error: string }
    | { key: string; status: 'done'; question: string; aboutAlert: string | null; answer: AskAnswer };

const PANEL_BG = 'bg-[#081d27]';
const SIDEBAR_BG = 'bg-[#061821]';
const SIDEBAR_KEY = 'ns-ask-sidebar';
const activeKey = (user: string) => `ns-ask-active:${user}`;

/** A stored answer as a turn (the alert's title is looked up when shown) */
const toTurn = (a: AskAnswer): Turn => ({ key: `s-${a.id}`, status: 'done', question: a.question, aboutAlert: null, answer: a });

const readLocal = (key: string): string | null => { try { return localStorage.getItem(key); } catch { return null; } };
const writeLocal = (key: string, value: string | null) => {
    try { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value); } catch { /* private mode */ }
};

const verdictDot = (v: string) => {
    const s = v.toLowerCase();
    return s.startsWith('malicious') ? 'bg-rose-400' : s.startsWith('suspicious') ? 'bg-orange-400'
        : s.startsWith('false') || s.startsWith('benign') ? 'bg-emerald-400' : s.startsWith('already') ? 'bg-sky-400' : 'bg-slate-500';
};

const AnswerText = ({ text, onCite }: { text: string; onCite: (id: string) => void }) => (
    <>{splitCitations(text).map((part, i) => typeof part === 'string'
        ? <Fragment key={i}>{part}</Fragment>
        : (
            <button key={i} onClick={() => onCite(part.cite)} aria-label={`Show search ${part.cite}`} title={`Show search ${part.cite}`}
                className={cn("inline-flex items-center h-[17px] px-1 mx-0.5 rounded border border-cyan-500/30 bg-cyan-500/[0.08] font-mono text-[10px] text-cyan-200 align-[1px] hover:border-cyan-400/60 hover:bg-cyan-500/15 transition-colors", FOCUS)}>
                {part.cite}
            </button>
        ))}</>
);

// ---- one search and its results ---------------------------------------------------------------------

const ResultRow = ({ r, open, onToggle, rowRef }: { r: AskResult; open: boolean; onToggle: () => void; rowRef: (el: HTMLLIElement | null) => void }) => {
    const facets = Object.entries(r.facets || {}).filter(([, v]) => v && v.length > 0);
    const where = r.source === 'siem' ? 'Wazuh' : "Nightshift's alerts";
    return (
        <li ref={rowRef} className="border-t border-white/[0.06] first:border-t-0 scroll-mt-4">
            <button onClick={onToggle} aria-expanded={open}
                className={cn("w-full grid grid-cols-[26px_minmax(0,1fr)_auto_14px] gap-2 items-start py-2 px-1 text-left rounded-lg hover:bg-white/[0.025] transition-colors", FOCUS)}>
                <span className="font-mono text-[11px] leading-[19px] text-cyan-300/80">{r.id}</span>
                <span className="min-w-0">
                    <span className="block text-[12.5px] leading-[19px] text-slate-100">{r.purpose}</span>
                    <span className="block text-[11.5px] leading-[17px] text-slate-400">In {where}</span>
                </span>
                <span className="tabular-nums text-[12px] leading-[19px] text-slate-300 whitespace-nowrap">
                    {r.error ? 'Failed' : `${(r.total || 0).toLocaleString()}${r.exact === false ? '+' : ''} ${r.total === 1 ? 'result' : 'results'}`}
                </span>
                <ChevronDown size={14} aria-hidden="true" className={cn("mt-[3px] text-slate-400 transition-transform", open && "rotate-180")} />
            </button>
            {open && (
                <div className="pl-[35px] pr-1 pb-3 flex flex-col gap-2.5">
                    {r.error ? (
                        <p className="text-[12px] text-slate-400">{r.error}</p>
                    ) : (
                        <>
                            <p className="text-[12px] leading-relaxed text-slate-300"><span className="text-slate-400">Searched: </span>{r.query}</p>
                            {facets.length > 0 && (
                                <dl className="grid grid-cols-[110px_minmax(0,1fr)] gap-x-3 gap-y-1 text-[12px]">
                                    {facets.map(([name, values]) => (
                                        <Fragment key={name}>
                                            <dt className="text-slate-400">{name === 'verdict' ? 'AI verdicts' : FACET_LABEL[name] || name}</dt>
                                            <dd className="text-slate-300 [overflow-wrap:anywhere]">
                                                {values.slice(0, 6).map((v, i) => (
                                                    <Fragment key={v.value + i}>{i > 0 && ', '}<span className={cn('text-slate-200', MONO_FACETS.has(name) && 'font-mono text-[11.5px]')} translate={MONO_FACETS.has(name) ? 'no' : undefined}>{v.value}</span> <span className="tabular-nums text-slate-400">({v.count.toLocaleString()})</span></Fragment>
                                                ))}
                                            </dd>
                                        </Fragment>
                                    ))}
                                </dl>
                            )}
                            {(r.events || []).length > 0 && (
                                <ol className="flex flex-col rounded-lg border border-white/[0.06] bg-slate-900/40 px-2.5 py-1">
                                    {(r.events || []).map((e, i) => (
                                        <li key={e.id + i} className="grid grid-cols-[104px_44px_minmax(0,1fr)] gap-2 items-start py-1.5 border-t border-white/[0.04] first:border-t-0">
                                            <time dateTime={e.time || undefined} className="font-mono tabular-nums text-[11px] leading-[19px] text-slate-400">{day(e.time).replace(/, \d{4}$/, '')} {time(e.time)}</time>
                                            <LevelBadge level={e.level} />
                                            <EventLine e={e} />
                                        </li>
                                    ))}
                                </ol>
                            )}
                            {(r.alerts || []).length > 0 && (
                                <ol className="flex flex-col rounded-lg border border-white/[0.06] bg-slate-900/40 px-1.5 py-1">
                                    {(r.alerts || []).map(a => (
                                        <li key={a.id} className="border-t border-white/[0.04] first:border-t-0">
                                            <button onClick={() => window.dispatchEvent(new CustomEvent('open-alert', { detail: { alert_id: a.id } }))}
                                                title="Open this alert"
                                                className={cn("w-full grid grid-cols-[104px_44px_minmax(0,1fr)] gap-2 items-start py-1.5 px-1 text-left rounded-md hover:bg-white/[0.03] transition-colors", FOCUS)}>
                                                <time dateTime={a.time || undefined} className="font-mono tabular-nums text-[11px] leading-[19px] text-slate-400">{day(a.time).replace(/, \d{4}$/, '')} {time(a.time)}</time>
                                                <LevelBadge level={a.level} />
                                                <span className="min-w-0">
                                                    <span className="block text-[12.5px] leading-[19px] text-slate-200 [overflow-wrap:anywhere]">{a.title}</span>
                                                    <span className="flex flex-wrap items-center gap-x-2 gap-y-1 mt-0.5 text-[11.5px] text-slate-400">
                                                        {a.host && <span translate="no">{a.host}</span>}
                                                        <span className={PILL}><span aria-hidden="true" className={cn("w-1.5 h-1.5 rounded-full mr-1", verdictDot(a.verdict))} />{a.verdict || 'Not analysed'}</span>
                                                        {a.case && <span>Case {a.case}</span>}
                                                    </span>
                                                </span>
                                            </button>
                                        </li>
                                    ))}
                                </ol>
                            )}
                            {r.link && (
                                <a href={r.link} target="_blank" rel="noopener noreferrer"
                                    className={cn("self-start inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 text-[11.5px] font-semibold transition-colors hover:border-cyan-400/70 hover:bg-cyan-500/15", FOCUS)}>
                                    Open this search in Wazuh
                                    <ExternalLink size={11} aria-hidden="true" />
                                </a>
                            )}
                        </>
                    )}
                </div>
            )}
        </li>
    );
};

/** Seconds since the question was sent (counted, not estimated) */
const Elapsed = () => {
    const [s, setS] = useState(0);
    useEffect(() => {
        const id = window.setInterval(() => setS(x => x + 1), 1000);
        return () => window.clearInterval(id);
    }, []);
    return <span className="tabular-nums text-slate-400">{s > 0 ? `${s} s` : ''}</span>;
};

const NightshiftMark = () => (
    <img src="/assets/nightshift-favicon-white.png" alt="" aria-hidden="true" width={20} height={20} className="flex-none w-5 h-5 object-contain" />
);

// ---- one question and its answer --------------------------------------------------------------------

const TurnView = ({ turn, about, onAsk, onRetry }: { turn: Turn; about: string | null; onAsk: (q: string) => void; onRetry: (t: Turn) => void }) => {
    const [open, setOpen] = useState<Record<string, boolean>>({});
    const [evidence, setEvidence] = useState(false);
    const [copied, setCopied] = useState(false);
    const rows = useRef<Record<string, HTMLLIElement | null>>({});
    const target = useRef<string | null>(null);
    useEffect(() => {
        const id = target.current;
        if (!id) return;
        target.current = null;
        rows.current[id]?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }, [open, evidence]);
    // A citation opens the evidence and that search
    const cite = (id: string) => { target.current = id; setEvidence(true); setOpen(o => ({ ...o, [id]: true })); };
    const copy = async (text: string) => {
        try { await navigator.clipboard.writeText(text); setCopied(true); window.setTimeout(() => setCopied(false), 1500); } catch { /* not allowed */ }
    };

    return (
        <article className="flex flex-col gap-3">
            {/* The analyst's question */}
            <div className="flex flex-col items-end gap-1">
                <p className="max-w-[85%] rounded-2xl rounded-br-md border border-cyan-500/20 bg-cyan-500/[0.10] px-3.5 py-2 text-[13px] leading-[20px] text-slate-100 whitespace-pre-wrap [overflow-wrap:anywhere]">
                    {turn.question}
                </p>
                {about && <p className="max-w-[85%] text-[11.5px] text-slate-400 truncate" title={about}>About the alert: {about}</p>}
            </div>

            {/* Nightshift's answer */}
            <div className="grid grid-cols-[20px_minmax(0,1fr)] gap-2.5">
                <NightshiftMark />
                <div className="min-w-0 flex flex-col gap-2.5">
                    {turn.status === 'pending' && (
                        <div className="flex items-center gap-2 pt-0.5 text-[12.5px] text-slate-300" aria-live="polite">
                            <Loader2 size={14} className="animate-spin text-cyan-300" aria-hidden="true" />
                            Searching and writing the answer… <Elapsed />
                        </div>
                    )}
                    {turn.status === 'error' && (
                        <div className="pt-0.5">
                            <p className="text-[12.5px] leading-relaxed text-slate-300">{turn.error}</p>
                            <button onClick={() => onRetry(turn)}
                                className={cn("mt-1.5 inline-flex items-center gap-1.5 text-[12px] font-semibold text-cyan-300 hover:text-cyan-200 rounded", FOCUS)}>
                                <RotateCcw size={12} aria-hidden="true" /> Ask again
                            </button>
                        </div>
                    )}
                    {turn.status === 'done' && (() => {
                        const a = turn.answer;
                        const searched = a.results.length > 0;
                        const total = a.results.reduce((n, r) => n + (r.error ? 0 : r.total || 0), 0);
                        const failed = a.results.filter(r => r.error).length;
                        return (
                            <>
                                <div className="text-[11.5px] text-slate-400" title={a.model ? `Model: ${modelName(a.model)}` : undefined}>
                                    <span className="font-semibold text-slate-200">Nightshift</span>
                                    <span className="ml-2">{searched ? 'Written by AI from the searches below' : 'Written by AI'}{a.duration_ms ? `, in ${durationText(a.duration_ms)}` : ''}</span>
                                </div>
                                <p className="-mt-1 text-[13.5px] leading-[22px] text-slate-100 [text-wrap:pretty] [overflow-wrap:anywhere]">
                                    <AnswerText text={a.answer} onCite={cite} />
                                </p>
                                {a.notes.length > 0 && <p className="text-[11.5px] leading-relaxed text-slate-400">{a.notes.join(' ')}</p>}

                                {searched && (
                                    <div className="rounded-xl border border-white/[0.07] bg-slate-900/30">
                                        <button onClick={() => setEvidence(v => !v)} aria-expanded={evidence}
                                            className={cn("w-full flex items-center gap-2 px-3 py-2 text-left text-[12px] text-slate-300 hover:text-slate-100 rounded-xl", FOCUS)}>
                                            <ChevronRight size={13} aria-hidden="true" className={cn("text-slate-400 transition-transform", evidence && "rotate-90")} />
                                            <span className="font-medium">The evidence</span>
                                            <span className="text-slate-400">
                                                {a.results.length} {a.results.length === 1 ? 'search' : 'searches'}, {total.toLocaleString()} {total === 1 ? 'result' : 'results'}
                                                {failed > 0 ? `, ${failed} failed` : ''}
                                            </span>
                                        </button>
                                        {evidence && (
                                            <ul className="flex flex-col px-2 pb-1 border-t border-white/[0.06]">
                                                {a.results.map(r => (
                                                    <ResultRow key={r.id} r={r} open={!!open[r.id]}
                                                        onToggle={() => setOpen(o => ({ ...o, [r.id]: !o[r.id] }))}
                                                        rowRef={el => { rows.current[r.id] = el; }} />
                                                ))}
                                            </ul>
                                        )}
                                    </div>
                                )}

                                <div className="flex flex-wrap items-center gap-1.5">
                                    {a.follow_ups.map(f => (
                                        <button key={f} onClick={() => onAsk(f)}
                                            className={cn("max-w-full text-left px-2.5 py-1.5 rounded-lg border border-cyan-500/25 bg-cyan-500/[0.05] text-[12px] leading-snug text-cyan-100/90 hover:border-cyan-400/60 hover:bg-cyan-500/10 transition-colors", FOCUS)}>
                                            {f}
                                        </button>
                                    ))}
                                    <button onClick={() => copy(a.answer)} aria-label="Copy the answer" title="Copy the answer"
                                        className={cn("ml-auto inline-flex items-center gap-1 px-2 py-1.5 rounded-lg text-[11.5px] text-slate-400 hover:text-cyan-200 hover:bg-white/[0.04] transition-colors", FOCUS)}>
                                        {copied ? <Check size={13} className="text-emerald-400" aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
                                        {copied ? 'Copied' : 'Copy'}
                                    </button>
                                </div>
                            </>
                        );
                    })()}
                </div>
            </div>
        </article>
    );
};

// ---- the conversation list ----------------------------------------------------------------------------

const ConversationItem = ({ c, active, onOpen, onRename, onDelete }: {
    c: AskConversation; active: boolean; onOpen: () => void; onRename: (title: string) => void; onDelete: () => void;
}) => {
    const [mode, setMode] = useState<'view' | 'rename' | 'delete'>('view');
    const [name, setName] = useState(c.title);
    if (mode === 'rename') {
        return (
            <li>
                <form onSubmit={e => { e.preventDefault(); if (name.trim()) onRename(name.trim()); setMode('view'); }} className="px-1 py-0.5">
                    <label htmlFor={`rename-${c.id}`} className="sr-only">Name of this chat</label>
                    <input id={`rename-${c.id}`} autoFocus value={name} maxLength={80} autoComplete="off"
                        onChange={e => setName(e.target.value)}
                        onKeyDown={e => { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); setName(c.title); setMode('view'); } }}
                        onBlur={() => { if (name.trim() && name.trim() !== c.title) onRename(name.trim()); setMode('view'); }}
                        className="w-full h-8 rounded-md border border-cyan-400/60 bg-slate-950/60 px-2 text-[12.5px] text-slate-100 outline-none caret-cyan-300" />
                </form>
            </li>
        );
    }
    if (mode === 'delete') {
        return (
            <li className="mx-1 my-0.5 rounded-md border border-white/[0.08] bg-white/[0.03] px-2 py-1.5">
                <p className="text-[12px] text-slate-200 truncate" title={c.title}>Delete “{c.title}”?</p>
                <div className="mt-1 flex items-center gap-3 text-[12px]">
                    <button onClick={onDelete} className={cn("font-semibold text-rose-300 hover:text-rose-200 rounded", FOCUS)}>Delete</button>
                    <button onClick={() => setMode('view')} className={cn("text-slate-400 hover:text-slate-200 rounded", FOCUS)}>Cancel</button>
                </div>
            </li>
        );
    }
    return (
        <li className="group/item relative">
            <button onClick={onOpen} aria-current={active ? 'true' : undefined} title={c.title}
                className={cn("w-full h-8 flex items-center pl-2.5 pr-14 rounded-md text-left text-[12.5px] transition-colors",
                    active ? "bg-cyan-500/[0.13] text-white" : "text-slate-300 hover:bg-white/[0.04] hover:text-slate-100", FOCUS)}>
                <span className="truncate">{c.title}</span>
            </button>
            <span className="absolute right-1 top-1/2 -translate-y-1/2 flex items-center gap-0.5 opacity-0 group-hover/item:opacity-100 group-focus-within/item:opacity-100 transition-opacity">
                <button onClick={() => { setName(c.title); setMode('rename'); }} aria-label={`Rename “${c.title}”`} title="Rename"
                    className={cn("p-1.5 rounded text-slate-400 hover:text-cyan-200 hover:bg-white/[0.06]", FOCUS)}><Pencil size={12} aria-hidden="true" /></button>
                <button onClick={() => setMode('delete')} aria-label={`Delete “${c.title}”`} title="Delete"
                    className={cn("p-1.5 rounded text-slate-400 hover:text-rose-300 hover:bg-white/[0.06]", FOCUS)}><Trash2 size={12} aria-hidden="true" /></button>
            </span>
        </li>
    );
};

const Sidebar = ({ conversations, error, activeId, onOpen, onNew, onRename, onDelete, onCollapse, overlay }: {
    conversations: AskConversation[] | null; error: string | null; activeId: string | null;
    onOpen: (id: string) => void; onNew: () => void; onRename: (id: string, title: string) => void; onDelete: (id: string) => void;
    onCollapse: () => void; overlay: boolean;
}) => {
    const [filter, setFilter] = useState('');
    const shown = (conversations || []).filter(c => !filter.trim() || c.title.toLowerCase().includes(filter.trim().toLowerCase()));
    const groups = DAY_GROUPS.map(g => ({ g, items: shown.filter(c => dayGroup(c.updated_at) === g) })).filter(x => x.items.length > 0);
    return (
        <aside aria-label="Your conversations"
            className={cn("flex-none w-[252px] flex flex-col border-r border-cyan-500/15", SIDEBAR_BG,
                overlay && "absolute inset-y-0 left-0 z-20 shadow-[16px_0_40px_rgba(0,0,0,0.45)]")}>
            <div className="flex items-center gap-1.5 px-3 pt-3.5 pb-2">
                <button onClick={onNew}
                    className={cn("flex-1 h-8 inline-flex items-center gap-2 px-2.5 rounded-lg border border-cyan-500/40 bg-cyan-500/[0.08] text-[12.5px] font-semibold text-cyan-100 hover:bg-cyan-500/15 hover:border-cyan-400/70 transition-colors", FOCUS)}>
                    <SquarePen size={14} aria-hidden="true" className="text-cyan-300" /> New chat
                </button>
                <button onClick={onCollapse} aria-label="Hide your conversations" title="Hide the list"
                    className={cn("h-8 w-8 inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-cyan-200 hover:bg-white/[0.05] transition-colors", FOCUS)}>
                    <PanelLeftClose size={16} aria-hidden="true" />
                </button>
            </div>
            {(conversations || []).length > 6 && (
                <div className="px-3 pb-2">
                    <div className="flex items-center gap-2 h-8 px-2.5 rounded-lg border border-white/[0.08] bg-slate-950/40 focus-within:border-cyan-400/60">
                        <Search size={13} aria-hidden="true" className="text-slate-400" />
                        <label htmlFor="ask-filter" className="sr-only">Search your chats</label>
                        <input id="ask-filter" value={filter} onChange={e => setFilter(e.target.value)} placeholder="Search your chats…" autoComplete="off"
                            className="flex-1 min-w-0 bg-transparent text-[12.5px] text-slate-100 placeholder:text-slate-400 outline-none caret-cyan-300" />
                    </div>
                </div>
            )}
            <nav aria-label="Conversations" className="flex-1 overflow-y-auto cyber-scrollbar px-2 pb-3">
                {conversations === null && !error && (
                    <p className="flex items-center gap-2 px-2 py-2 text-[12px] text-slate-400"><Loader2 size={13} className="animate-spin" aria-hidden="true" />Loading your chats…</p>
                )}
                {error && <p className="px-2 py-2 text-[12px] leading-relaxed text-slate-400">{error}</p>}
                {conversations && conversations.length === 0 && (
                    <p className="px-2 py-2 text-[12px] leading-relaxed text-slate-400">Your conversations will appear here.</p>
                )}
                {conversations && conversations.length > 0 && shown.length === 0 && (
                    <p className="px-2 py-2 text-[12px] text-slate-400">No chat matches “{filter}”.</p>
                )}
                {groups.map(({ g, items }) => (
                    <div key={g} className="pt-2">
                        <h3 className="px-2.5 pb-1 text-[11.5px] font-medium text-slate-400">{g}</h3>
                        <ul className="flex flex-col gap-px">
                            {items.map(c => (
                                <ConversationItem key={c.id} c={c} active={c.id === activeId}
                                    onOpen={() => onOpen(c.id)} onRename={t => onRename(c.id, t)} onDelete={() => onDelete(c.id)} />
                            ))}
                        </ul>
                    </div>
                ))}
            </nav>
            <p className="flex items-start gap-2 px-4 py-3 border-t border-cyan-500/10 text-[11.5px] leading-snug text-slate-400"
                title="Every question is also kept for a year as a record of who searched what.">
                <Lock size={12} aria-hidden="true" className="flex-none mt-[2px] text-slate-400" />
                Only you can see your conversations.
            </p>
        </aside>
    );
};

// ---- the panel ----------------------------------------------------------------------------------------

const Panel = ({ onClose, returnFocus }: { onClose: () => void; returnFocus: () => void }) => {
    const { token, user } = useSocAuth();
    const me: string = (user as { preferred_username?: string } | null)?.preferred_username || 'me';
    const { alerts } = useSocket();
    const reduce = useReducedMotion();
    const [panelRef, compact] = useNarrow(760);

    const [conversations, setConversations] = useState<AskConversation[] | null>(null);
    const [listError, setListError] = useState<string | null>(null);
    const [activeId, setActiveId] = useState<string | null>(null);
    const [turns, setTurns] = useState<Turn[]>([]);
    const [loadingConv, setLoadingConv] = useState(false);
    const [convError, setConvError] = useState<string | null>(null);
    const [sidebar, setSidebar] = useState(() => readLocal(SIDEBAR_KEY) !== 'closed');
    const [draft, setDraft] = useState('');
    const input = useRef<HTMLTextAreaElement>(null);
    const scroller = useRef<HTMLDivElement>(null);
    const turnCount = useRef(0);
    // Changes whenever the analyst moves to another conversation: a late answer stays out of the wrong one
    const session = useRef(0);

    // The alert open in the stream, if any: questions can be about it ("this user", "this host")
    const [alertId, setAlertId] = useState<string | null>(() => readLocal('selectedAlertId'));
    const [useAlert, setUseAlert] = useState(true);
    useEffect(() => {
        const onOpen = (e: Event) => setAlertId((e as CustomEvent).detail?.alert_id || null);
        window.addEventListener('open-alert', onOpen);
        return () => window.removeEventListener('open-alert', onOpen);
    }, []);
    const titleOf = useMemo(() => {
        const byId = new Map(alerts.map(a => [a.id, a.title || a.id]));
        return (id: string | null | undefined) => (id ? byId.get(id) || null : null);
    }, [alerts]);
    const alertTitle = titleOf(alertId);
    const about = useAlert && alertTitle ? alertTitle : null;

    // Open: the analyst's conversations, and the one they were in
    useEffect(() => {
        if (!token) return;
        let alive = true;
        (async () => {
            try {
                const list = await askApi.conversations(token);
                if (!alive) return;
                setConversations(list);
                const last = readLocal(activeKey(me));
                if (last && list.some(c => c.id === last)) {
                    session.current += 1;
                    const s = session.current;
                    setActiveId(last);
                    setLoadingConv(true);
                    const full = await askApi.conversation(token, last);
                    if (!alive || session.current !== s) return;
                    setTurns(full.turns.map(toTurn));
                    setLoadingConv(false);
                }
            } catch (err) {
                if (alive) { setListError(err instanceof Error ? err.message : 'Your conversations could not be loaded.'); setLoadingConv(false); }
            }
        })();
        return () => { alive = false; };
    }, [token, me]);

    useEffect(() => { input.current?.focus(); }, []);
    useEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            if (e.key === 'Escape' && !e.defaultPrevented) { e.preventDefault(); onClose(); returnFocus(); }
        };
        document.addEventListener('keydown', onKey);
        return () => document.removeEventListener('keydown', onKey);
    }, [onClose, returnFocus]);
    // New content: scroll to the newest question
    useEffect(() => {
        const el = scroller.current;
        if (el) el.scrollTo({ top: el.scrollHeight, behavior: reduce ? 'auto' : 'smooth' });
    }, [turns.length, loadingConv, reduce]);

    // Wide panel: the list stays beside the chat (remembered). Narrow window: it opens over the chat on request.
    const [overlay, setOverlay] = useState(false);
    const setSidebarOpen = (open: boolean) => {
        if (compact) { setOverlay(open); return; }
        setSidebar(open);
        writeLocal(SIDEBAR_KEY, open ? 'open' : 'closed');
    };
    const showList = compact ? overlay : sidebar;

    const openConversation = async (id: string) => {
        if (compact) setSidebarOpen(false);
        if (id === activeId || !token) return;
        session.current += 1;
        const s = session.current;
        setActiveId(id);
        writeLocal(activeKey(me), id);
        setTurns([]);
        setConvError(null);
        setLoadingConv(true);
        try {
            const full = await askApi.conversation(token, id);
            if (session.current !== s) return;
            setTurns(full.turns.map(toTurn));
        } catch (err) {
            if (session.current !== s) return;
            setConvError(err instanceof Error ? err.message : 'This conversation could not be opened.');
        } finally {
            if (session.current === s) setLoadingConv(false);
        }
    };

    const newChat = () => {
        session.current += 1;
        setActiveId(null);
        writeLocal(activeKey(me), null);
        setTurns([]);
        setConvError(null);
        setLoadingConv(false);
        if (compact) setSidebarOpen(false);
        input.current?.focus();
    };

    const rename = async (id: string, title: string) => {
        if (!token) return;
        const before = conversations;
        setConversations(list => (list || []).map(c => (c.id === id ? { ...c, title } : c)));
        try { await askApi.rename(token, id, title); } catch (err) {
            setConversations(before);
            setListError(err instanceof Error ? err.message : 'The chat could not be renamed.');
        }
    };

    const remove = async (id: string) => {
        if (!token) return;
        try {
            await askApi.remove(token, id);
            setConversations(list => (list || []).filter(c => c.id !== id));
            if (id === activeId) newChat();
        } catch (err) {
            setListError(err instanceof Error ? err.message : 'The chat could not be deleted.');
        }
    };

    const send = async (question: string, aboutTitle: string | null = about, aboutId: string | null = useAlert ? alertId : null) => {
        const q = question.trim();
        if (!q || !token) return;
        setDraft('');
        if (input.current) input.current.style.height = 'auto';
        turnCount.current += 1;
        const key = `q${turnCount.current}`;
        const s = session.current;
        const inConversation = activeId;
        setTurns(t => [...t, { key, status: 'pending', question: q, aboutAlert: aboutTitle }]);
        try {
            const answer = await askApi.ask(token, q, aboutTitle ? aboutId : null, inConversation);
            const id = answer.conversation_id;
            // The list: a new conversation on top, or this one moved to the top
            if (id) {
                setConversations(list => {
                    const rest = (list || []).filter(c => c.id !== id);
                    const old = (list || []).find(c => c.id === id);
                    return [{
                        id, title: old?.title || answer.conversation_title || q, alert_id: old?.alert_id ?? answer.alert_id,
                        questions: (old?.questions || 0) + 1, created_at: old?.created_at || answer.asked_at, updated_at: answer.asked_at,
                    }, ...rest];
                });
            }
            if (session.current !== s) return;           // the analyst moved to another conversation meanwhile
            if (!inConversation && id) { setActiveId(id); writeLocal(activeKey(me), id); }
            setTurns(t => t.map(x => (x.key === key ? { key, status: 'done', question: q, aboutAlert: aboutTitle, answer } : x)));
        } catch (err) {
            if (session.current !== s) return;
            const error = err instanceof Error ? err.message : 'The question could not be answered.';
            setTurns(t => t.map(x => (x.key === key ? { key, status: 'error', question: q, aboutAlert: aboutTitle, error } : x)));
        }
    };

    const pending = turns.some(t => t.status === 'pending');
    const current = conversations?.find(c => c.id === activeId);
    const heading = activeId ? current?.title || 'Conversation' : 'New chat';
    const wide = showList && !compact;

    return (
        <motion.section
            ref={panelRef}
            role="dialog" aria-modal="false" aria-labelledby="ask-title"
            initial={reduce ? { opacity: 0 } : { opacity: 0, x: 24 }}
            animate={{ opacity: 1, x: 0 }}
            exit={reduce ? { opacity: 0 } : { opacity: 0, x: 24 }}
            transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            className={cn("fixed top-3 right-3 bottom-3 z-[1200] flex rounded-2xl border border-cyan-500/30 shadow-[-24px_24px_60px_rgba(0,0,0,0.55)] overflow-hidden transition-[width] duration-200 motion-reduce:transition-none",
                wide ? "w-[min(960px,calc(100vw-24px))]" : "w-[min(660px,calc(100vw-24px))]", PANEL_BG)}
        >
            <div aria-hidden="true" className="absolute top-0 inset-x-0 h-px bg-gradient-to-r from-transparent via-cyan-400/40 to-transparent z-30" />
            {showList && (
                <>
                    {compact && <button aria-label="Hide your conversations" onClick={() => setSidebarOpen(false)} className="absolute inset-0 z-10 bg-black/40" />}
                    <Sidebar conversations={conversations} error={listError} activeId={activeId} onOpen={openConversation} onNew={newChat}
                        onRename={rename} onDelete={remove} onCollapse={() => setSidebarOpen(false)} overlay={compact} />
                </>
            )}

            <div className="flex-1 min-w-0 flex flex-col">
                {/* Header */}
                <header className="flex items-center gap-2 px-4 pt-3.5 pb-3 border-b border-cyan-500/15">
                    {!showList && (
                        <button onClick={() => setSidebarOpen(true)} aria-label="Show your conversations" title="Your conversations"
                            className={cn("h-8 w-8 flex-none inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-cyan-200 hover:bg-white/[0.05] transition-colors", FOCUS)}>
                            <PanelLeftOpen size={16} aria-hidden="true" />
                        </button>
                    )}
                    <div className="min-w-0 flex-1 pl-1">
                        <h2 id="ask-title" className="text-[14.5px] font-semibold text-white truncate" title={heading}>
                            {activeId ? heading : 'Ask Nightshift'}
                        </h2>
                        <p className="text-[11.5px] text-slate-400 truncate">
                            {activeId ? 'Follow-up questions use this conversation' : 'Read-only searches in Wazuh and in Nightshift\'s alerts'}
                        </p>
                    </div>
                    {!showList && (
                        <button onClick={newChat} aria-label="New chat" title="New chat"
                            className={cn("h-8 w-8 flex-none inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-cyan-200 hover:bg-white/[0.05] transition-colors", FOCUS)}>
                            <SquarePen size={16} aria-hidden="true" />
                        </button>
                    )}
                    <button onClick={() => { onClose(); returnFocus(); }} aria-label="Close Ask Nightshift" title="Close (Esc)"
                        className={cn("h-8 w-8 flex-none inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.05] transition-colors", FOCUS)}>
                        <X size={16} aria-hidden="true" />
                    </button>
                </header>

                {/* The conversation */}
                <div ref={scroller} className="flex-1 overflow-y-auto cyber-scrollbar px-5 py-5">
                    {loadingConv ? (
                        <p className="flex items-center gap-2 text-[12.5px] text-slate-400"><Loader2 size={14} className="animate-spin" aria-hidden="true" />Opening the conversation…</p>
                    ) : convError ? (
                        <div className="max-w-[60ch]">
                            <p className="text-[12.5px] leading-relaxed text-slate-300">{convError}</p>
                            <button onClick={newChat} className={cn("mt-2 inline-flex items-center gap-1.5 text-[12px] font-semibold text-cyan-300 hover:text-cyan-200 rounded", FOCUS)}>
                                <SquarePen size={12} aria-hidden="true" /> Start a new chat
                            </button>
                        </div>
                    ) : turns.length === 0 ? (
                        <div className="max-w-[560px] mx-auto pt-4 flex flex-col gap-5">
                            <div className="flex flex-col items-start gap-3">
                                <img src="/assets/nightshift-favicon-white.png" alt="" aria-hidden="true" width={36} height={36} className="w-9 h-9 object-contain" />
                                <div>
                                    <h3 className="text-[17px] font-semibold text-white">What do you want to know?</h3>
                                    <p className="mt-1.5 text-[12.5px] leading-relaxed text-slate-300">
                                        Ask in plain words about accounts, hosts, addresses, rules or alerts. Nightshift searches Wazuh and its
                                        own alerts, read-only, and answers with the evidence.
                                    </p>
                                </div>
                                <ol className="flex flex-col gap-1 text-[12px] leading-relaxed text-slate-400">
                                    <li><span className="text-slate-200">1.</span> The AI turns your question into up to 3 searches.</li>
                                    <li><span className="text-slate-200">2.</span> Nightshift runs them, read-only, up to 90 days back.</li>
                                    <li><span className="text-slate-200">3.</span> The AI answers from the results only, citing each search; you can open every one.</li>
                                </ol>
                            </div>
                            {alertTitle && useAlert && (
                                <div>
                                    <h4 className="mb-1 text-[12px] font-medium text-slate-400">About the open alert</h4>
                                    <ul className="flex flex-col">
                                        {ALERT_EXAMPLES.map(q => (
                                            <li key={q} className="border-t border-white/[0.06] first:border-t-0">
                                                <button onClick={() => send(q)}
                                                    className={cn("w-full grid grid-cols-[minmax(0,1fr)_14px] gap-3 items-center py-2.5 px-1 text-left rounded-lg text-[12.5px] text-slate-200 hover:text-cyan-100 hover:bg-white/[0.025] transition-colors", FOCUS)}>
                                                    {q}
                                                    <ChevronRight size={14} aria-hidden="true" className="text-slate-400" />
                                                </button>
                                            </li>
                                        ))}
                                    </ul>
                                </div>
                            )}
                            <div>
                                <h4 className="mb-1 text-[12px] font-medium text-slate-400">Try</h4>
                                <ul className="flex flex-col">
                                    {EXAMPLES.map(q => (
                                        <li key={q} className="border-t border-white/[0.06] first:border-t-0">
                                            <button onClick={() => send(q)}
                                                className={cn("w-full grid grid-cols-[minmax(0,1fr)_14px] gap-3 items-center py-2.5 px-1 text-left rounded-lg text-[12.5px] text-slate-200 hover:text-cyan-100 hover:bg-white/[0.025] transition-colors", FOCUS)}>
                                                {q}
                                                <ChevronRight size={14} aria-hidden="true" className="text-slate-400" />
                                            </button>
                                        </li>
                                    ))}
                                </ul>
                            </div>
                        </div>
                    ) : (
                        <div className="max-w-[760px] mx-auto flex flex-col gap-7">
                            {turns.map((t, i) => {
                                // Which alert a question was about: shown when it changes, not under every question
                                const aboutOf = (x: Turn) => x.aboutAlert ?? (x.status === 'done' ? titleOf(x.answer.alert_id) : null);
                                const about = aboutOf(t);
                                return (
                                    <TurnView key={t.key} turn={t} onAsk={q => send(q)} onRetry={x => send(x.question)}
                                        about={about && (i === 0 || aboutOf(turns[i - 1]) !== about) ? about : null} />
                                );
                            })}
                        </div>
                    )}
                </div>

                {/* Composer */}
                <form onSubmit={e => { e.preventDefault(); if (!pending) send(draft); }} className="px-4 pt-2.5 pb-3.5 border-t border-cyan-500/15">
                    <div className="max-w-[760px] mx-auto">
                        {alertTitle && (
                            <div className="mb-2 flex items-center gap-2 min-w-0">
                                {useAlert ? (
                                    <span className="inline-flex items-center gap-1.5 min-w-0 max-w-full h-[26px] pl-2 pr-1 rounded-md border border-cyan-500/25 bg-cyan-500/[0.06] text-[11.5px] text-cyan-100/90">
                                        <span className="text-slate-400 flex-none">About</span>
                                        <span className="truncate" title={alertTitle}>{alertTitle}</span>
                                        <button type="button" onClick={() => setUseAlert(false)} aria-label="Don't use the open alert" title="Don't use the open alert"
                                            className={cn("flex-none p-0.5 rounded text-slate-400 hover:text-white", FOCUS)}><X size={12} aria-hidden="true" /></button>
                                    </span>
                                ) : (
                                    <button type="button" onClick={() => setUseAlert(true)}
                                        className={cn("text-[11.5px] text-slate-400 hover:text-cyan-200 rounded", FOCUS)}>
                                        Ask about the open alert
                                    </button>
                                )}
                            </div>
                        )}
                        <div className="flex items-end gap-2 rounded-xl border border-cyan-500/30 bg-slate-950/50 pl-3 pr-1.5 py-1.5 focus-within:border-cyan-400/70 transition-colors">
                            <label htmlFor="ask-input" className="sr-only">Your question</label>
                            <textarea
                                id="ask-input" ref={input} value={draft} rows={1} maxLength={1000} autoComplete="off"
                                onChange={e => {
                                    setDraft(e.target.value);
                                    e.target.style.height = 'auto';
                                    e.target.style.height = `${Math.min(140, e.target.scrollHeight)}px`;
                                }}
                                onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); if (!pending) send(draft); } }}
                                placeholder={turns.length > 0 ? 'Ask a follow-up…' : 'Ask about an account, a host, an address, a rule…'}
                                className="flex-1 min-h-[30px] max-h-[140px] resize-none bg-transparent py-1 text-[13px] leading-[20px] text-slate-100 placeholder:text-slate-400 outline-none caret-cyan-300"
                            />
                            <button type="submit" disabled={!draft.trim() || pending} aria-label="Ask"
                                className={cn("flex-none h-8 w-8 inline-flex items-center justify-center rounded-lg transition-colors",
                                    draft.trim() && !pending ? "bg-cyan-400 text-slate-950 hover:bg-cyan-300" : "bg-white/[0.05] text-slate-400", FOCUS)}>
                                {pending ? <Loader2 size={15} className="animate-spin" aria-hidden="true" /> : <ArrowUp size={16} strokeWidth={2.4} aria-hidden="true" />}
                            </button>
                        </div>
                        <p className="mt-1.5 px-1 text-[11px] text-slate-400">Enter to ask, Shift+Enter for a new line. Answers come from read-only searches and can be checked in each search.</p>
                    </div>
                </form>
            </div>
        </motion.section>
    );
};

/** Top bar button, the panel it opens, and the Ctrl+K shortcut */
export const AskNightshift = () => {
    const [open, setOpen] = useState(false);
    const button = useRef<HTMLButtonElement>(null);
    useEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setOpen(v => !v); }
        };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
    }, []);
    const isMac = typeof navigator !== 'undefined' && /mac/i.test(navigator.platform);
    return (
        <>
            <button ref={button} onClick={() => setOpen(v => !v)} aria-expanded={open} aria-haspopup="dialog"
                className={cn("flex items-center gap-2 pl-2.5 pr-2 py-1.5 rounded-md border transition-colors",
                    open ? "bg-cyan-500/20 border-cyan-400" : "bg-cyan-950/40 border-cyan-500/30 hover:border-cyan-400/60", FOCUS)}>
                <MessageSquareText size={15} className="text-cyan-300" aria-hidden="true" />
                <span className="text-[11.5px] font-semibold text-cyan-100 leading-none whitespace-nowrap">Ask Nightshift</span>
                <kbd className="hidden lg:inline-flex items-center h-[18px] px-1.5 rounded border border-cyan-500/25 font-mono text-[10px] text-cyan-300/70">{isMac ? '⌘K' : 'Ctrl K'}</kbd>
            </button>
            {createPortal(
                <AnimatePresence>
                    {open && <Panel onClose={() => setOpen(false)} returnFocus={() => button.current?.focus()} />}
                </AnimatePresence>,
                document.body
            )}
        </>
    );
};
