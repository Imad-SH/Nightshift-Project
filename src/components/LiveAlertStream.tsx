import React from 'react';
import { useSocket, usePresence, applyVisibility, requestCaseStatusRefresh } from '../hooks/useSocket';
import { motion, AnimatePresence } from 'framer-motion';
import { cn } from './DashboardLayout';
import { createPortal } from 'react-dom';
import { Loader2, Filter, X, Plus, Upload, FileJson, User as UserIcon, TriangleAlert, CircleCheck, Webhook, Trash2, Lock, Users, Layers, FolderOpen, FileUp, Search } from 'lucide-react';
import { useSocAuth } from '../contexts/AuthContext';
import type { Alert, SocketEvent, PresenceUser, ScanRun, AlertVisibility } from '../types';
import { apiBase } from '../config';
import { AvatarStack } from './Presence';
import { namesText, runStarter } from '../utils/presence';
import { aiVerdict, VERDICT_LOOK, type AiVerdictKind, type VerdictIcon } from '../utils/aiVerdict';
import { FailedGlyph, RunningGlyph } from './VerdictGlyphs';
import { AlertFilterPanel } from './AlertFilterPanel';
import { activeFilterCount, defaultFilter, type FilterState } from '../utils/alertFilter';
import { highlightParts, matchesSearch, searchTerms } from '../utils/alertSearch';

// Cards with nothing to highlight share this, so the memoised card does not re-render
const NO_TERMS: string[] = [];
// The search row under the header, when open (px)
const SEARCH_ROW_HEIGHT = 46;
// The header's search and filter buttons: pressed in (inner shadow, cyan edge and glow) while their bar
// or panel is open
const HEADER_TOOL = "relative w-7 h-7 rounded-md border flex items-center justify-center transition-all duration-200";
const HEADER_TOOL_ON = "bg-cyan-500/15 border-cyan-400/60 text-cyan-100 shadow-[inset_0_1px_4px_rgba(0,0,0,0.6),0_0_12px_-2px_rgba(34,211,238,0.65)]";
const HEADER_TOOL_OFF = "border-transparent text-cyan-500 hover:text-cyan-200 hover:bg-cyan-500/10 hover:border-cyan-500/30";

// Target-lock brackets: where each sits, its two edges, and where it waits (away) and aims on hover
const BRACKETS = [
    { pos: '-top-1.5 -left-1.5',     edge: 'border-l-2 border-t-2 rounded-tl-xl', away: '-translate-x-3 -translate-y-3', aim: 'group-hover:-translate-x-1 group-hover:-translate-y-1' },
    { pos: '-top-1.5 -right-1.5',    edge: 'border-r-2 border-t-2 rounded-tr-xl', away: 'translate-x-3 -translate-y-3',  aim: 'group-hover:translate-x-1 group-hover:-translate-y-1' },
    { pos: '-bottom-1.5 -right-1.5', edge: 'border-r-2 border-b-2 rounded-br-xl', away: 'translate-x-3 translate-y-3',   aim: 'group-hover:translate-x-1 group-hover:translate-y-1' },
    { pos: '-bottom-1.5 -left-1.5',  edge: 'border-l-2 border-b-2 rounded-bl-xl', away: '-translate-x-3 translate-y-3',  aim: 'group-hover:-translate-x-1 group-hover:translate-y-1' },
];

// The selected card, the same for every severity (the dot and the badge carry severity): an accent
// border and a faint accent tint; the brackets and a light glow come from .alert-lock* in index.css
const SELECTED_CARD = "border-cyan-400/60 bg-cyan-500/[0.06] hover:border-cyan-400/70 hover:bg-cyan-500/[0.08]";

// The AI verdict under each card: a small badge tinted in the verdict's colour (icon and colour as in
// Alert Details), so it stands out from the grey "Detected by" next to it
type AiChipStyle = { icon: VerdictIcon; text: string; chip: string };
const tinted = (kind: AiVerdictKind, chip: string): AiChipStyle => ({ icon: VERDICT_LOOK[kind].icon, text: VERDICT_LOOK[kind].text, chip });
const AI_CHIP: Record<AiVerdictKind | 'failed' | 'running', AiChipStyle> = {
    malicious:      tinted('malicious',      'border-rose-400/40 bg-rose-500/[0.13] text-rose-100'),
    suspicious:     tinted('suspicious',     'border-amber-400/40 bg-amber-500/[0.12] text-amber-100'),
    blocked:        tinted('blocked',        'border-sky-400/40 bg-sky-500/[0.12] text-sky-100'),
    false_positive: tinted('false_positive', 'border-emerald-400/40 bg-emerald-500/[0.12] text-emerald-100'),
    other:          tinted('other',          'border-slate-400/35 bg-slate-500/[0.15] text-slate-100'),
    failed:         { icon: FailedGlyph,  text: 'text-orange-300', chip: 'border-orange-400/40 bg-orange-500/[0.12] text-orange-100' },
    running:        { icon: RunningGlyph, text: 'text-cyan-300',   chip: 'border-cyan-400/40 bg-cyan-500/[0.12] text-cyan-100' },
};

// One item of a card footer (origin, AI verdict): 12px, a 1px divider on its left with 12px each side.
// The footer row is shifted left by those 25px under overflow-hidden, so a line's first divider is
// clipped; the max width leaves room for the 12px margin
const FOOTER_ITEM = "flex items-center gap-1.5 min-w-0 max-w-[calc(100%-12px)] ml-3 pl-3 border-l border-white/10 text-[11.5px]";

// Cards nobody else has open share this, so the memoised card does not re-render
const NO_VIEWERS: PresenceUser[] = [];

// A title with a resource path ("MICROSOFT.DOCUMENTDB/DATABASEACCOUNTS/LISTKEYS/ACTION") may wrap after
// each "/"; a word is only cut (overflow-wrap) when it still does not fit
const breakAfterSlashes = (text: string): React.ReactNode =>
    text.includes('/')
        ? text.split(/(?<=\/)/).map((piece, i) => <React.Fragment key={i}>{i > 0 && <wbr />}{piece}</React.Fragment>)
        : text;

// What the stream lists (the bar at the bottom): every alert this analyst can see, the escalated ones
// whose case is still open in the SOAR, and the alerts this analyst imported
type StreamView = 'all' | 'cases' | 'mine';
const STREAM_VIEWS: { id: StreamView; label: string; icon: typeof Layers; hint: string }[] = [
    { id: 'all', label: 'All', icon: Layers, hint: 'Every alert: from the SIEM, and imports your colleagues shared' },
    { id: 'cases', label: 'Open cases', icon: FolderOpen, hint: 'Escalated alerts whose case is still open in TheHive or Flowintel' },
    { id: 'mine', label: 'My imports', icon: FileUp, hint: 'The alerts you imported, private or shared' },
];
const VIEW_KEY = 'nightshift.alertStreamView';
const savedView = (): StreamView => {
    try {
        const saved = localStorage.getItem(VIEW_KEY);
        return saved === 'cases' || saved === 'mine' ? saved : 'all';
    } catch {
        return 'all';
    }
};

/** Escalated, and its case not closed in the SOAR (a status not known yet counts as open) */
const hasOpenCase = (alert: Alert) => {
    const a = alert as any;
    return !!(a.case_id || a.thehive_id || a.flowintel_id) && alert.case_status !== 'closed';
};


interface LiveAlertStreamProps {
    onSelectAlert: (alertId: string) => void;
    selectedAlertId?: string;
}

// --- OPTIMIZED SUB-COMPONENT ---
const AlertItem = React.memo(({
    alert,
    isSelected,
    onSelect,
    onNeededHeight,
    getSeverityDetails,
    event,
    viewers,
    myUsername,
    onRequestDelete,
    onToggleVisibility,
    highlight,
    _tick
}: {
    alert: Alert,
    isSelected: boolean,
    /** The search terms, highlighted in the title */
    highlight: string[],
    onSelect: (id: string) => void,
    /** Only on alerts this analyst added by hand (the server checks it again) */
    onRequestDelete?: (alert: Alert) => void,
    /** Only on this analyst's own imports: share it with everyone, or keep it private */
    onToggleVisibility?: (alert: Alert) => void,
    onNeededHeight: (id: string, height: number) => void,
    getSeverityDetails: (level: number) => { 
        bg: string; 
        border: string; 
        hover: string; 
        selected: string; 
        time: string; 
        dot: string; 
        badge: string; 
        bracket: string;
        label: string;
    },
    event: SocketEvent | null,
    viewers: PresenceUser[],
    myUsername?: string,
    _tick: number
}) => {
    const sev = getSeverityDetails(alert.level);

    // Alerts imported by hand name the user in a tab under the card
    const injectedBy: string | undefined = (alert as any).rawData?._injected_by;

    // The list sizes cards from an estimate of the title's lines; report the height this card really
    // needs (title and footer as the browser wraps them) so a long title never overflows its slot
    const outerRef = React.useRef<HTMLDivElement>(null);
    const bodyRef = React.useRef<HTMLDivElement>(null);
    const rowRef = React.useRef<HTMLDivElement>(null);
    React.useLayoutEffect(() => {
        const outer = outerRef.current, body = bodyRef.current, row = rowRef.current;
        if (!outer || !body || !row) return;
        const measure = () => onNeededHeight(alert.id, outer.clientHeight - body.clientHeight + row.offsetHeight);
        measure();
        const observer = new ResizeObserver(measure);
        observer.observe(row);
        observer.observe(outer);
        // The body shrinks when the footer grows (an AI chip wrapping to its own line)
        observer.observe(body);
        return () => observer.disconnect();
    }, [alert.id, onNeededHeight]);

    return (
        <div ref={outerRef} className="h-full flex flex-col">
        <motion.div
            initial={{ x: -10, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: -10, opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={() => onSelect(alert.id)}
            data-alert-id={alert.id}
            className={cn(
                // Flat card: one neutral surface and a thin border (no tint, shadow, blur or hover lift);
                // severity shows in the dot and the badge
                "group relative flex-1 min-h-0 pt-2.5 pb-3 px-4 rounded-xl cursor-pointer border flex flex-col transition-colors duration-200",
                "bg-slate-900/50 border-slate-700/50 hover:bg-slate-800/40 hover:border-slate-500/60",
                isSelected && SELECTED_CARD
            )}
        >
            {/* === TARGET LOCK: the corner brackets aim on hover and lock on (a short ease) when the
                 card is selected, then stay still with a soft glow. Styles in index.css (.alert-lock*) === */}
            {BRACKETS.map(b => (
                <span
                    key={b.pos}
                    className={cn(
                        "absolute w-6 h-6 z-20 pointer-events-none transition-all duration-300 ease-out motion-reduce:transition-none",
                        b.pos,
                        isSelected ? "opacity-100 translate-x-0 translate-y-0" : cn("opacity-0 group-hover:opacity-50", b.away, b.aim)
                    )}
                >
                    <span className={cn("absolute inset-0 border-cyan-400", b.edge, isSelected && "alert-lock-bracket--locked")} />
                </span>
            ))}
            {isSelected && <span className="alert-lock" aria-hidden="true" />}

            {/* CONTENT HEADER */}
            <div className="flex justify-between items-center mb-1 relative z-10">
                <div className="flex items-center gap-2">
                    <span className={cn("w-1.5 h-1.5 rounded-full shrink-0", sev.dot)} />
                    <div className="relative group/time">
                        {(() => {
                            const injectedAt = (alert as any).rawData?._injected_at;
                            const baseDate = injectedAt ? new Date(injectedAt) : new Date(alert.timestamp);
                            const now = new Date();
                            void _tick;
                            const diffMs = now.getTime() - baseDate.getTime();
                            const diffSec = Math.floor(diffMs / 1000);
                            const diffMin = Math.floor(diffSec / 60);
                            const diffHr = Math.floor(diffMin / 60);
                            const diffDays = Math.floor(diffHr / 24);
                            const relative = diffSec < 60 ? `${diffSec}s ago`
                                : diffMin < 60 ? `${diffMin}m ago`
                                : diffHr < 24 ? `${diffHr}h ${diffMin % 60 > 0 ? `${diffMin % 60}m` : ''} ago`.trim()
                                : diffDays === 1 ? '1 day ago'
                                : `${diffDays} days ago`;

                            if (injectedBy) {
                                // Time since it was added; the tab under the card names the user
                                return (
                                    <span className="text-[11.5px] text-slate-400 whitespace-nowrap cursor-help">
                                        {relative}
                                    </span>
                                );
                            }
                            return (
                                <span className="text-[11.5px] text-slate-400 whitespace-nowrap cursor-help">
                                    {diffSec < 60 ? `${diffSec}s ago`
                                        : diffMin < 60 ? `${diffMin} min${diffMin > 1 ? 's' : ''} ago`
                                        : diffHr < 24 ? `${diffHr}h${diffMin % 60 > 0 ? ` ${diffMin % 60}m` : ''} ago`
                                        : diffDays === 1 ? `1 day${diffHr % 24 > 0 ? ` ${diffHr % 24}h` : ''} ago`
                                        : `${diffDays} days${diffHr % 24 > 0 ? ` ${diffHr % 24}h` : ''} ago`}
                                </span>
                            );
                        })()}
                        {/* Custom Tooltip — renders downward to avoid header clipping */}
                        <div className="absolute left-0 top-full mt-2 pointer-events-none opacity-0 group-hover/time:opacity-100 transition-all duration-200 scale-95 origin-top-left z-50">
                            <div className="relative bg-slate-900/95 backdrop-blur-xl border border-cyan-500/40 rounded-xl px-3 py-2">
                                <p className="font-mono text-[11px] text-cyan-100 tracking-wider whitespace-nowrap">
                                    {new Date(alert.timestamp).toLocaleString()}
                                </p>
                            </div>
                        </div>
                    </div>
                    {/* Colleagues who have this alert open */}
                    {viewers.length > 0 && (
                        <AvatarStack
                            users={viewers}
                            size={17}
                            max={3}
                            ring="ring-slate-900"
                            title={`${namesText(viewers)} ${viewers.length === 1 ? 'has' : 'have'} this alert open`}
                        />
                    )}
                </div>
                <div className="flex items-center gap-1.5">
                    {onRequestDelete && (
                        <button
                            type="button"
                            title="Delete this alert"
                            aria-label="Delete this alert"
                            onClick={(e) => { e.stopPropagation(); onRequestDelete(alert); }}
                            className={cn(
                                "p-1 rounded-md text-slate-500 transition-all hover:text-rose-300 hover:bg-rose-500/10 focus-visible:opacity-100",
                                isSelected ? "opacity-100" : "opacity-0 group-hover:opacity-100"
                            )}
                        >
                            <Trash2 size={13} strokeWidth={2} />
                        </button>
                    )}
                    {/* Your own import: who sees it, and a click switches it */}
                    {onToggleVisibility && (() => {
                        const isPrivate = alert.visibility === 'private';
                        const hint = isPrivate ? 'Only you can see this alert. Click to share it with everyone' : 'Everyone can see this alert. Click to make it private';
                        return (
                            <button
                                type="button"
                                title={hint}
                                aria-label={hint}
                                onClick={(e) => { e.stopPropagation(); onToggleVisibility(alert); }}
                                className="inline-flex items-center gap-1 px-1.5 py-[3px] rounded-md border border-slate-600/60 text-[10px] font-semibold leading-none text-slate-300 transition-colors hover:border-slate-400/70 hover:text-white hover:bg-white/5"
                            >
                                {isPrivate ? <Lock size={10} strokeWidth={2.4} /> : <Users size={10} strokeWidth={2.4} />}
                                {isPrivate ? 'Private' : 'Public'}
                            </button>
                        );
                    })()}
                    <span title={`Severity level ${alert.level}`} className={cn("text-[9.5px] font-mono font-semibold px-2 py-0.5 rounded-md border transition-colors flex items-center gap-1.5", sev.badge, "bg-transparent")}>
                        <span className="uppercase">{sev.label}</span>
                        <span className="opacity-40">·</span>
                        <span className="opacity-80">LVL {alert.level}</span>
                    </span>
                </div>
            </div>

            {/* CENTERED BODY: TITLE & AI STATUS */}
            <div ref={bodyRef} className="flex-1 flex flex-col justify-center min-h-0">
                <div ref={rowRef} className="flex justify-between items-start gap-4">
                    {/* Long unbroken strings (resource paths, resource-group names) wrap instead of overflowing */}
                    <h3 className="min-w-0 font-medium text-[14px] text-white leading-snug [overflow-wrap:anywhere]">
                        {highlight.length
                            ? highlightParts(alert.title, highlight).map((part, i) => part.match
                                ? <mark key={i} className="bg-cyan-400/25 text-cyan-50 rounded-sm px-[1px]">{breakAfterSlashes(part.text)}</mark>
                                : <React.Fragment key={i}>{breakAfterSlashes(part.text)}</React.Fragment>)
                            : breakAfterSlashes(alert.title)}
                    </h3>
                </div>
            </div>

            {/* FOOTER DATA: where the alert came from, then the AI's verdict after a thin divider; a long
                verdict ("... Blocked by <product>") wraps to its own line. Every item has the divider on its
                left, and the row is shifted left by its width under overflow-hidden, so the divider of
                whichever item starts a line is clipped: it only shows between two items on one line */}
            <div className="mt-2.5 pt-2.5 border-t border-white/[0.07] flex-none overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-y-1.5 -ml-[25px]">
                {/* Where the alert came from: who imported it, or the system that detected it (the agent is in the tooltip and Alert Details) */}
                {(() => {
                    const system = String((alert as any).source_system || 'wazuh').toLowerCase();
                    const origin = injectedBy ? { verb: 'Added by', who: injectedBy, hint: `Imported by ${injectedBy}` }
                        : system === 'wazuh' ? { verb: 'Detected by', who: 'Wazuh', hint: `Detected by Wazuh on ${alert.agent || 'an unknown agent'}` }
                        : system === 'webhook' ? { verb: 'Received via', who: 'Webhook', hint: `Received via webhook from ${alert.agent || 'an unknown source'}` }
                        : system === 'manual' ? { verb: 'Added', who: 'manually', hint: 'Imported by hand' }
                        : { verb: 'Detected by', who: system.charAt(0).toUpperCase() + system.slice(1), hint: `Detected by ${system} on ${alert.agent || 'an unknown agent'}` };
                    return (
                        <div title={origin.hint} className={FOOTER_ITEM}>
                            {injectedBy || system === 'manual' ? (
                                <UserIcon size={14} strokeWidth={2} className="text-slate-400 shrink-0" />
                            ) : system === 'wazuh' ? (
                                <span className="w-3.5 h-3.5 shrink-0 bg-cyan-400" style={{ WebkitMaskImage: 'url("/assets/Wazuh Logo.png")', maskImage: 'url("/assets/Wazuh Logo.png")', WebkitMaskSize: 'contain', maskSize: 'contain', WebkitMaskRepeat: 'no-repeat', maskRepeat: 'no-repeat', WebkitMaskPosition: 'center', maskPosition: 'center' }} />
                            ) : (
                                <Webhook size={14} strokeWidth={2} className="text-slate-400 shrink-0" />
                            )}
                            <span className="text-slate-400 shrink-0">{origin.verb}</span>
                            <span className="font-semibold text-slate-100 truncate">{origin.who}</span>
                        </div>
                    );
                })()}

                {/* The AI's verdict, or the analysis running / failed, in the same two-part chip.
                    A verdict, when there is one, wins over the pipeline status */}
                {(() => {
                    const status = (event?.pipeline_status || alert.status || alert.pipeline_status || '').toLowerCase();
                    const vRaw = String(event?.verdict || alert.verdict || event?.node_results?.agent_judge?.verdict || '');
                    const savedAi = (alert as any).rawData?.ai_analysis_results;
                    const judge = event?.node_results?.agent_judge || savedAi?.agent_judge;
                    const verdict = aiVerdict(vRaw, judge, event?.node_results?.agent_screener || savedAi?.agent_screener);
                    const run: ScanRun | undefined = event?.run || (alert as any).rawData?.ai_run;
                    // A scan someone stopped is saved as failed, but it didn't fail: no chip (and not
                    // "Analyzing" either: older stops could leave the status at "investigating"). Older
                    // stops, before the run recorded stopped_by, left only their "Scan cancelled by ..." note
                    const stopped = !!run?.stopped_by || /^scan (cancelled|stopped)/i.test(String(judge?.analysis_reasoning || ''));
                    const failed = !stopped && (status === 'failed' || /error|failed/i.test(vRaw));
                    const running = !stopped && ['running', 'extracting', 'investigating', 'judging'].includes(status);

                    let chip: { style: AiChipStyle; label: string; extra?: string; hint: string } | null = null;
                    if (verdict) {
                        const by = verdict.blockedBy ? `by ${verdict.blockedBy}` : undefined;
                        chip = { style: AI_CHIP[verdict.kind], label: verdict.label, extra: by, hint: `AI verdict: ${verdict.label}${by ? ` ${by}` : ''}` };
                    } else if (failed) {
                        chip = { style: AI_CHIP.failed, label: 'Analysis failed', hint: 'The AI analysis failed: see AI Analysis for the reason' };
                    } else if (running) {
                        // Who started it: an analyst, or the automatic analysis
                        const who = runStarter(run, myUsername);
                        chip = {
                            style: AI_CHIP.running, label: 'Analyzing',
                            extra: run ? (who ? `· by ${who}` : '· automatic') : undefined,
                            hint: run ? (who ? `AI analysis started by ${who}` : 'AI analysis started automatically') : 'AI analysis running',
                        };
                    }
                    if (!chip) return null;
                    const Icon = chip.style.icon;
                    return (
                        <div title={chip.hint} className={FOOTER_ITEM}>
                            {/* The verdict as a two-part badge in its colour, "AI" | verdict; "by <product>" stays plain after it */}
                            <span className={cn("inline-flex items-stretch h-[22px] rounded-md border font-semibold whitespace-nowrap shrink-0 overflow-hidden", chip.style.chip)}>
                                <span className="flex items-center px-1.5 bg-black/25 border-r border-inherit text-[10.5px] font-bold tracking-wide">AI</span>
                                <span className="flex items-center gap-1 pl-1 pr-2">
                                    <Icon size={15} strokeWidth={1.75} className={cn("shrink-0", chip.style.text, chip.style === AI_CHIP.running && 'animate-spin motion-reduce:animate-none')} />
                                    {chip.label}
                                </span>
                            </span>
                            {chip.extra && <span className="text-slate-400 truncate">{chip.extra}</span>}
                        </div>
                    );
                })()}
            </div>
            </div>
        </motion.div>
        </div>
    );
});

// Dynamic virtualization constants
const MARGIN = 8;

// Manual import: alerts per request to the bulk endpoint, and per import
const IMPORT_BATCH = 100;
const MAX_IMPORT = 2000;
// Sharing or hiding several imports: alerts per request
const VISIBILITY_BATCH = 500;

/** Alerts in a pasted text or a file: one JSON object, a JSON array, an OpenSearch search export
 *  (hits.hits[]) or Wazuh's alerts.json (one JSON object per line). The server checks each one. */
function parseAlertsText(text: string): { alerts: any[]; error?: string } {
    const trimmed = text.trim();
    if (!trimmed) return { alerts: [] };
    try {
        const value = JSON.parse(trimmed);
        if (Array.isArray(value)) return { alerts: value };
        if (value && Array.isArray(value.hits?.hits)) return { alerts: value.hits.hits };
        return { alerts: [value] };
    } catch {
        // Not a single JSON document: try one alert per line
    }
    const lines = trimmed.split(/\r?\n/).filter((line) => line.trim());
    const alerts: any[] = [];
    for (let i = 0; i < lines.length; i++) {
        try {
            alerts.push(JSON.parse(lines[i]));
        } catch {
            return { alerts: [], error: lines.length > 1 ? `Line ${i + 1} is not valid JSON` : 'Not valid JSON' };
        }
    }
    return { alerts };
}
const ESTIMATED_AVG_HEIGHT = 130; 

export const LiveAlertStream: React.FC<LiveAlertStreamProps> = ({ onSelectAlert, selectedAlertId }) => {
    const { alerts, events, getEventById, loadMoreHistory, injectAlert, removeAlert } = useSocket();
    const { token, user } = useSocAuth();
    const displayName = (user as any)?.name || (user as any)?.given_name || (user as any)?.preferred_username || 'Unknown';

    // Shared Sessions: colleagues (not you) with each alert open
    const presenceUsers = usePresence();
    const myUsername = (user as any)?.preferred_username;

    // This analyst's own imports, the ones they can delete and share or keep private: the account
    // recorded at import (or, for older imports, the exact name stamped then). The same rule as the
    // server, which checks it again
    const isMyImport = React.useCallback((alert: Alert) => {
        const raw = (alert as any).rawData;
        if (!raw?._injected_by) return false;
        return raw._injected_by_user ? raw._injected_by_user === myUsername : raw._injected_by === displayName;
    }, [myUsername, displayName]);

    // Which alerts the stream lists (bottom bar), remembered in this browser
    const [view, setView] = React.useState<StreamView>(savedView);
    const chooseView = (next: StreamView) => {
        setView(next);
        try { localStorage.setItem(VIEW_KEY, next); } catch { /* storage unavailable */ }
    };
    // Open cases: ask the SOAR now, so a case closed a minute ago is not listed for two more
    React.useEffect(() => { if (view === 'cases') requestCaseStatusRefresh(); }, [view]);

    // Share imports with everyone or keep them private (one card's button, or all of My imports). Each
    // change is confirmed first, in a dialog saying what it does
    const [visibilityBusy, setVisibilityBusy] = React.useState(false);
    const [visibilityError, setVisibilityError] = React.useState<string | null>(null);
    React.useEffect(() => {
        if (!visibilityError) return;
        const timer = setTimeout(() => setVisibilityError(null), 5000);
        return () => clearTimeout(timer);
    }, [visibilityError]);
    /** Asks the server; returns why it failed (error), or, when some of several were refused, a note */
    const changeVisibility = React.useCallback(async (ids: string[], target: AlertVisibility): Promise<{ error?: string; note?: string }> => {
        if (!ids.length) return {};
        const headers = { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) };
        try {
            if (ids.length === 1) {
                const res = await fetch(`${apiBase()}/api/alerts/${encodeURIComponent(ids[0])}/visibility`, {
                    method: 'PATCH', headers, body: JSON.stringify({ visibility: target }),
                });
                const body = await res.json().catch(() => null);
                if (!res.ok) return { error: body?.detail || `Could not change who sees this alert (error ${res.status}).` };
                if (body?.changed) applyVisibility(ids, target);
                return {};
            }
            // Several: in requests of VISIBILITY_BATCH, each answering which changed and which were skipped
            const skipped: { reason: string }[] = [];
            for (let start = 0; start < ids.length; start += VISIBILITY_BATCH) {
                const res = await fetch(`${apiBase()}/api/alerts/visibility`, {
                    method: 'POST', headers,
                    body: JSON.stringify({ visibility: target, alert_ids: ids.slice(start, start + VISIBILITY_BATCH) }),
                });
                const body = await res.json().catch(() => null);
                if (!res.ok) return { error: body?.detail || `Could not change who sees these alerts (error ${res.status}).` };
                applyVisibility(body?.changed || [], target);
                skipped.push(...(body?.skipped || []));
            }
            return skipped.length ? { note: `${skipped.length} alert${skipped.length === 1 ? ' was' : 's were'} not changed: ${skipped[0].reason}` } : {};
        } catch {
            return { error: 'The server could not be reached. Try again.' };
        }
    }, [token]);

    // The change waiting for the analyst's confirmation: which alerts, to what, and for one alert its
    // title and whether it already has a case in the SOAR (that case stays visible there)
    const [pendingVisibility, setPendingVisibility] = React.useState<{ ids: string[]; target: AlertVisibility; title?: string; hasCase?: boolean } | null>(null);
    const [pendingVisibilityError, setPendingVisibilityError] = React.useState<string | null>(null);
    const requestVisibility = React.useCallback((ids: string[], target: AlertVisibility, alert?: Alert) => {
        if (!ids.length) return;
        const a = alert as any;
        setPendingVisibilityError(null);
        setPendingVisibility({ ids, target, title: alert?.title, hasCase: !!(a && (a.case_id || a.thehive_id || a.flowintel_id)) });
    }, []);
    const toggleVisibility = React.useCallback((alert: Alert) => {
        requestVisibility([alert.id], alert.visibility === 'private' ? 'public' : 'private', alert);
    }, [requestVisibility]);
    const confirmVisibility = async () => {
        if (!pendingVisibility) return;
        setVisibilityBusy(true);
        setPendingVisibilityError(null);
        const { error, note } = await changeVisibility(pendingVisibility.ids, pendingVisibility.target);
        setVisibilityBusy(false);
        if (error) { setPendingVisibilityError(error); return; }
        setPendingVisibility(null);
        if (note) setVisibilityError(note);
    };
    const closeVisibilityDialog = React.useCallback(() => { if (!visibilityBusy) setPendingVisibility(null); }, [visibilityBusy]);
    // Escape closes it (and is not passed on to the panel's own Escape handling)
    React.useEffect(() => {
        if (!pendingVisibility) return;
        const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.preventDefault(); closeVisibilityDialog(); } };
        window.addEventListener('keydown', onKey, true);
        return () => window.removeEventListener('keydown', onKey, true);
    }, [pendingVisibility, closeVisibilityDialog]);
    const [pendingDelete, setPendingDelete] = React.useState<Alert | null>(null);
    const [deleting, setDeleting] = React.useState(false);
    const [deleteError, setDeleteError] = React.useState<string | null>(null);
    const requestDelete = React.useCallback((alert: Alert) => { setDeleteError(null); setPendingDelete(alert); }, []);
    const confirmDelete = async () => {
        if (!pendingDelete) return;
        setDeleting(true);
        setDeleteError(null);
        try {
            const res = await fetch(`${apiBase()}/api/alerts/${encodeURIComponent(pendingDelete.id)}`, {
                method: 'DELETE',
                headers: token ? { Authorization: `Bearer ${token}` } : {},
            });
            if (!res.ok) {
                const body = await res.json().catch(() => null);
                setDeleteError(body?.detail || `The alert could not be deleted (error ${res.status}).`);
                return;
            }
            removeAlert(pendingDelete.id);
            setPendingDelete(null);
        } catch {
            setDeleteError('The server could not be reached. Try again.');
        } finally {
            setDeleting(false);
        }
    };
    const viewersByAlert = React.useMemo(() => {
        const map: Record<string, PresenceUser[]> = {};
        presenceUsers.forEach(u => {
            if (u.username === myUsername) return;
            u.viewing.forEach(id => { (map[id] ||= []).push(u); });
        });
        return map;
    }, [presenceUsers, myUsername]);

    // Upload modal state — declared at top to maintain stable hook order
    const [isUploadModalOpen, setIsUploadModalOpen] = React.useState(false);
    const [uploadJson, setUploadJson] = React.useState('');
    const [uploadFiles, setUploadFiles] = React.useState<{ name: string; alerts: any[]; error?: string }[]>([]);
    const [uploadError, setUploadError] = React.useState<string | null>(null);
    const [uploadResult, setUploadResult] = React.useState<{ imported: number; skipped: { label: string; reason: string }[] } | null>(null);
    const [uploadProgress, setUploadProgress] = React.useState<{ done: number; total: number } | null>(null);
    const [isUploading, setIsUploading] = React.useState(false);
    const [isFileOver, setIsFileOver] = React.useState(false);
    // After Import is pressed: who will see the alerts, Private (only this analyst) or Public; picking
    // one runs the import
    const [choosingVisibility, setChoosingVisibility] = React.useState(false);
    const [importVisibility, setImportVisibility] = React.useState<AlertVisibility>('private');
    const fileInputRef = React.useRef<HTMLInputElement>(null);
    const pasted = React.useMemo(() => parseAlertsText(uploadJson), [uploadJson]);
    const importCount = uploadFiles.reduce((n, f) => n + f.alerts.length, 0) + (pasted.error ? 0 : pasted.alerts.length);

    const [isFilterModalOpen, setIsFilterModalOpen] = React.useState(false);
    const [activeFilter, setActiveFilter] = React.useState<FilterState>(defaultFilter);
    const [draftFilter, setDraftFilter] = React.useState<FilterState>(defaultFilter);
    const [selectedPreset, setSelectedPreset] = React.useState<string | null>(null);
    const scrollRef = React.useRef<HTMLDivElement>(null);

    // Search bar (the header's search button): what is typed, and the query the list uses, a moment
    // after the last keystroke so typing stays smooth over thousands of alerts
    const [searchOpen, setSearchOpen] = React.useState(false);
    const [searchInput, setSearchInput] = React.useState('');
    const [searchQuery, setSearchQuery] = React.useState('');
    const searchRef = React.useRef<HTMLInputElement>(null);
    React.useEffect(() => {
        const timer = setTimeout(() => setSearchQuery(searchInput.trim()), 150);
        return () => clearTimeout(timer);
    }, [searchInput]);
    const terms = React.useMemo(() => (searchQuery ? searchTerms(searchQuery) : NO_TERMS), [searchQuery]);
    const openSearch = () => { setSearchOpen(true); setIsFilterModalOpen(false); setTimeout(() => searchRef.current?.focus(), 0); };
    const closeSearch = () => { setSearchInput(''); setSearchQuery(''); setSearchOpen(false); };
    // "/" opens the search (when not typing somewhere else)
    React.useEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            const el = e.target as HTMLElement | null;
            const typing = !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable);
            if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
                e.preventDefault();
                setSearchOpen(true);
                setIsFilterModalOpen(false);
                setTimeout(() => searchRef.current?.focus(), 0);
            }
        };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
    }, []);

    const getLocalISO = (date: Date) => {
        const offset = date.getTimezoneOffset() * 60000;
        return new Date(date.getTime() - offset).toISOString().slice(0, 16);
    };

    const handleRelativeTimeChange = (typeOrFull: 'd' | 'h' | 'm' | 'full', val: string | { d?: string, h?: string, m?: string }) => {
        const newDraft = { ...draftFilter };
        
        if (typeOrFull === 'full' && typeof val === 'object') {
            newDraft.relativeDays = val.d ?? '';
            newDraft.relativeHours = val.h ?? '';
            newDraft.relativeMinutes = val.m ?? '';
        } else if (typeof val === 'string') {
            if (typeOrFull === 'd') newDraft.relativeDays = val;
            if (typeOrFull === 'h') newDraft.relativeHours = val;
            if (typeOrFull === 'm') newDraft.relativeMinutes = val;
        }

        const d = parseInt(newDraft.relativeDays || '0') || 0;
        const h = parseInt(newDraft.relativeHours || '0') || 0;
        const m = parseInt(newDraft.relativeMinutes || '0') || 0;

        if (d > 0 || h > 0 || m > 0) {
            const now = new Date();
            const start = new Date(now);
            start.setDate(start.getDate() - d);
            start.setHours(start.getHours() - h);
            start.setMinutes(start.getMinutes() - m);
            
            newDraft.startDate = getLocalISO(start);
            newDraft.endDate = getLocalISO(now);
        } else {
            newDraft.startDate = '';
            newDraft.endDate = '';
        }
        setDraftFilter(newDraft);
    };

    // Filter Logic: the search bar and the filter window first, then the view chosen in the bottom bar
    const matchingAlerts = React.useMemo(() => {
        return alerts.filter(alert => {
            if (!matchesSearch(alert, terms)) return false;

            const matchesSeverity = activeFilter.severities.length === 0 ||
                (activeFilter.severities.includes(5) && alert.level >= 13) ||
                (activeFilter.severities.includes(4) && alert.level >= 10 && alert.level < 13) ||
                (activeFilter.severities.includes(3) && alert.level >= 7 && alert.level < 10) ||
                (activeFilter.severities.includes(2) && alert.level >= 4 && alert.level < 7) ||
                (activeFilter.severities.includes(1) && alert.level < 4);

            const event = getEventById(alert.id);
            const status = event?.pipeline_status || alert.status || alert.pipeline_status;
            const v = (event?.verdict || alert.verdict || event?.node_results?.agent_judge?.verdict || '').toLowerCase();
            const isActive = ['running', 'extracting', 'investigating', 'judging'].includes(status || '') && (!v || v === 'unknown');
            const isAnalyzed = ['malicious', 'suspicious', 'already blocked', 'blocked', 'false positive'].includes(v);
            
            let matchesVerdict = true;
            if (activeFilter.showOnlyAnalyzed && activeFilter.selectedVerdicts.length > 0) {
                matchesVerdict = activeFilter.selectedVerdicts.some(sv => {
                    if (sv === 'pending') return isActive;
                    if (sv === 'failed') return status === 'failed' || v === 'error' || v === 'failed';
                    if (sv === 'false positive') return v === 'false positive' || v === 'clean' || v === 'safe';
                    if (sv === 'malicious') return v === 'malicious';
                    if (sv === 'suspicious') return v === 'suspicious';
                    if (sv === 'already blocked') return v === 'already blocked' || v === 'blocked';
                    return v === sv;
                });
            } else if (activeFilter.showOnlyAnalyzed) {
                matchesVerdict = isAnalyzed || isActive || status === 'failed';
            }

            const alertTime = new Date(alert.timestamp).getTime();
            const matchesStartDate = !activeFilter.startDate || alertTime >= new Date(activeFilter.startDate).getTime();
            const matchesEndDate = !activeFilter.endDate || alertTime <= new Date(activeFilter.endDate).getTime();

            return matchesSeverity && matchesVerdict && matchesStartDate && matchesEndDate;
        });
    }, [alerts, activeFilter, getEventById, terms]);

    const { filteredAlerts, viewCounts, myImports } = React.useMemo(() => {
        const cases = matchingAlerts.filter(hasOpenCase);
        const mine = matchingAlerts.filter(isMyImport);
        return {
            filteredAlerts: view === 'cases' ? cases : view === 'mine' ? mine : matchingAlerts,
            viewCounts: { all: matchingAlerts.length, cases: cases.length, mine: mine.length } as Record<StreamView, number>,
            myImports: mine,
        };
    }, [matchingAlerts, view, isMyImport]);
    const myPrivateIds = React.useMemo(() => myImports.filter(a => a.visibility === 'private').map(a => a.id), [myImports]);
    const mySharedIds = React.useMemo(() => myImports.filter(a => a.visibility !== 'private').map(a => a.id), [myImports]);

    // Heights the rendered cards reported needing (see AlertItem), by alert id
    const [neededHeights, setNeededHeights] = React.useState<Record<string, number>>({});
    const handleNeededHeight = React.useCallback((id: string, height: number) => {
        setNeededHeights(prev => (Math.abs((prev[id] ?? 0) - height) < 1 ? prev : { ...prev, [id]: height }));
    }, []);

    // --- DYNAMIC HEIGHT CALCULATION ---
    const { cardHeights, cardOffsets, totalScrollHeight } = React.useMemo(() => {
        const heights: number[] = [];
        const offsets: number[] = [];
        let currentOffset = 0;

        filteredAlerts.forEach(alert => {
            offsets.push(currentOffset);
            // Heuristic height calculation: Adjusted for p-3.5 and tighter spacing. The title has the
            // card's full width (the AI verdict is in the footer), about 48 characters a line
            const charsPerLine = 48;
            const titleLines = Math.ceil((alert.title?.length || 10) / charsPerLine);
            const estimate = 96 + (Math.max(1, titleLines) * 21);
            // Grow, never shrink, to what the rendered card measured
            const height = Math.max(estimate, Math.ceil(neededHeights[alert.id] ?? 0));
            heights.push(height);
            currentOffset += height + MARGIN;
        });

        return { cardHeights: heights, cardOffsets: offsets, totalScrollHeight: currentOffset };
    }, [filteredAlerts, neededHeights]);

    // Scroll state
    const [scrollRatio, setScrollRatio] = React.useState(0);
    const [isDragging, setIsDragging] = React.useState(false);
    const [scrollTopState, setScrollTopState] = React.useState(0);

    const updateScrollState = () => {
        if (scrollRef.current) {
            const { scrollTop, scrollHeight, clientHeight } = scrollRef.current;
            setScrollTopState(scrollTop);
            const maxScroll = scrollHeight - clientHeight;
            setScrollRatio(maxScroll > 0 ? scrollTop / maxScroll : 0);
        }
    };

    const handleMarkerDrag = (e: React.MouseEvent) => {
        if (!scrollRef.current || !scrollRef.current.parentElement) return;
        e.preventDefault();
        setIsDragging(true);

        const container = scrollRef.current.parentElement;
        const rect = container.getBoundingClientRect();

        const onMouseMove = (moveEvent: MouseEvent) => {
            const y = Math.max(0, Math.min(rect.height, moveEvent.clientY - rect.top));
            const ratio = y / (rect.height || 1);
            const scrollTarget = ratio * (totalScrollHeight - scrollRef.current!.clientHeight);
            scrollRef.current!.scrollTop = scrollTarget;
            setScrollRatio(ratio);
            setScrollTopState(scrollTarget);
        };

        const onMouseUp = () => {
            setIsDragging(false);
            document.removeEventListener('mousemove', onMouseMove);
            document.removeEventListener('mouseup', onMouseUp);
        };

        document.addEventListener('mousemove', onMouseMove);
        document.addEventListener('mouseup', onMouseUp);
    };

    const handleScroll = (e: React.UIEvent<HTMLDivElement>) => {
        updateScrollState();
        const target = e.currentTarget;
        if (target.scrollHeight - target.scrollTop <= target.clientHeight + 800) {
            loadMoreHistory(alerts.length);
        }
    };


    const prevFilterRef = React.useRef(activeFilter);
    const prevViewRef = React.useRef(view);
    const prevTermsRef = React.useRef(terms);
    React.useEffect(() => {
        if (prevFilterRef.current !== activeFilter || prevViewRef.current !== view || prevTermsRef.current !== terms) {
            if (scrollRef.current) scrollRef.current.scrollTop = 0;
            setScrollTopState(0);
            prevFilterRef.current = activeFilter;
            prevViewRef.current = view;
            prevTermsRef.current = terms;
        }
    }, [activeFilter, view, terms]);

    const hasInitialScrolled = React.useRef(false);
    React.useEffect(() => {
        if (!selectedAlertId || hasInitialScrolled.current || filteredAlerts.length === 0) return;
        
        const index = filteredAlerts.findIndex(a => a.id === selectedAlertId);
        if (index !== -1 && scrollRef.current) {
            const containerHeight = scrollRef.current.clientHeight || 800;
            const targetPos = cardOffsets[index] - (containerHeight / 2) + (ESTIMATED_AVG_HEIGHT / 2);
            
            const timer = setTimeout(() => {
                if (scrollRef.current) {
                    scrollRef.current.scrollTo({ top: Math.max(0, targetPos), behavior: 'smooth' });
                    hasInitialScrolled.current = true;
                }
            }, 600);
            return () => clearTimeout(timer);
        }
    }, [selectedAlertId, filteredAlerts.length, cardOffsets]);

    // Tick state for relative timestamps
    const [_tick, setTick] = React.useState(0);
    React.useEffect(() => {
        const interval = setInterval(() => setTick(t => t + 1), 30000);
        return () => clearInterval(interval);
    }, []);

    const getSeverityDetails = React.useCallback((level: number) => {
        if (level >= 13) return {
            label: 'CRITICAL',
            badge: 'bg-purple-500/10 border-purple-500/50 text-purple-400',
            bg: 'bg-gradient-to-br from-purple-500/[0.13] via-purple-500/[0.05] to-slate-900/40',
            border: 'border-purple-400/30',
            hover: 'hover:border-purple-400/60',
            time: 'text-purple-400',
            dot: 'bg-purple-400',
            selected: 'border-purple-400/60 ring-purple-500/20 bg-purple-500/[0.08] shadow-[inset_0_0_30px_rgba(168,85,247,0.06)] border-l-2 border-l-purple-400',
            bracket: 'border-purple-400'
        };
        if (level >= 10) return {
            label: 'HIGH',
            badge: 'bg-rose-500/10 border-rose-500/50 text-rose-400',
            bg: 'bg-gradient-to-br from-rose-500/[0.13] via-rose-500/[0.05] to-slate-900/40',
            border: 'border-rose-400/30',
            hover: 'hover:border-rose-400/60',
            time: 'text-rose-400',
            dot: 'bg-rose-400',
            selected: 'border-rose-400/60 ring-rose-500/20 bg-rose-500/[0.08] shadow-[inset_0_0_30px_rgba(244,63,94,0.06)] border-l-2 border-l-rose-400',
            bracket: 'border-rose-400'
        };
        if (level >= 7) return {
            label: 'MEDIUM',
            badge: 'bg-orange-500/10 border-orange-500/50 text-orange-400',
            bg: 'bg-gradient-to-br from-orange-500/[0.13] via-orange-500/[0.05] to-slate-900/40',
            border: 'border-orange-400/30',
            hover: 'hover:border-orange-400/60',
            time: 'text-orange-400',
            dot: 'bg-orange-400',
            selected: 'border-orange-400/60 ring-orange-500/20 bg-orange-500/[0.08] shadow-[inset_0_0_30px_rgba(249,115,22,0.06)] border-l-2 border-l-orange-400',
            bracket: 'border-orange-400'
        };
        if (level >= 4) return {
            label: 'LOW',
            badge: 'bg-yellow-500/10 border-yellow-500/50 text-yellow-400',
            bg: 'bg-gradient-to-br from-yellow-500/[0.13] via-yellow-500/[0.05] to-slate-900/40',
            border: 'border-yellow-400/30',
            hover: 'hover:border-yellow-400/60',
            time: 'text-yellow-400',
            dot: 'bg-yellow-400',
            selected: 'border-yellow-400/60 ring-yellow-500/20 bg-yellow-500/[0.08] shadow-[inset_0_0_30px_rgba(234,179,8,0.06)] border-l-2 border-l-yellow-400',
            bracket: 'border-yellow-400'
        };
        return {
            label: 'INFO',
            badge: 'bg-cyan-500/10 border-cyan-500/50 text-cyan-400',
            bg: 'bg-gradient-to-br from-cyan-500/[0.13] via-cyan-500/[0.05] to-slate-900/40',
            border: 'border-cyan-400/30',
            hover: 'hover:border-cyan-400/60',
            time: 'text-cyan-400',
            dot: 'bg-cyan-400',
            selected: 'border-cyan-400/60 ring-cyan-500/20 bg-cyan-500/[0.08] shadow-[inset_0_0_30px_rgba(6,182,212,0.06)] border-l-2 border-l-cyan-400',
            bracket: 'border-cyan-400'
        };
    }, []);

    const addUploadFiles = async (fileList: FileList | null) => {
        if (!fileList || !fileList.length) return;
        setUploadResult(null);
        setUploadError(null);
        setChoosingVisibility(false);
        const read = await Promise.all(Array.from(fileList).map(async (file) => {
            try {
                const parsed = parseAlertsText(await file.text());
                return { name: file.name, alerts: parsed.alerts, error: parsed.error || (parsed.alerts.length ? undefined : 'Empty file') };
            } catch {
                return { name: file.name, alerts: [], error: 'Could not read the file' };
            }
        }));
        setUploadFiles((prev) => [...prev, ...read]);
    };

    const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
        addUploadFiles(e.target.files);
        e.target.value = '';
    };

    const resetUpload = () => {
        setUploadJson(''); setUploadFiles([]); setUploadError(null); setUploadResult(null); setUploadProgress(null);
        setChoosingVisibility(false); setImportVisibility('private');
    };

    const closeUploadModal = () => {
        if (isUploading) return;
        setIsUploadModalOpen(false);
        resetUpload();
    };

    const handleUploadSubmit = async (visibility: AlertVisibility) => {
        setImportVisibility(visibility);
        setUploadError(null);
        setUploadResult(null);
        // Every alert with a label for the summary: the file (and its position), or the pasted text
        const items: { label: string; alert: any }[] = [];
        uploadFiles.forEach((f) => f.alerts.forEach((a, i) => items.push({ label: f.alerts.length > 1 ? `${f.name} #${i + 1}` : f.name, alert: a })));
        if (!pasted.error) pasted.alerts.forEach((a, i) => items.push({ label: pasted.alerts.length > 1 ? `Pasted alert #${i + 1}` : 'Pasted alert', alert: a }));
        if (!items.length) return;
        if (items.length > MAX_IMPORT) {
            setUploadError(`At most ${MAX_IMPORT.toLocaleString('en-US')} alerts per import (this one has ${items.length.toLocaleString('en-US')}).`);
            return;
        }

        // Stamp each alert with who imported it and when: stored in raw_data, shown under the card
        const stampedAt = new Date().toISOString();
        const stamp = (a: any) => (a && typeof a === 'object' && !Array.isArray(a)) ? { ...a, _injected_by: displayName, _injected_at: stampedAt } : a;

        setIsUploading(true);
        setUploadProgress({ done: 0, total: items.length });
        const skipped: { label: string; reason: string }[] = [];
        let imported = 0;
        let failed = false;
        try {
            for (let start = 0; start < items.length; start += IMPORT_BATCH) {
                const batch = items.slice(start, start + IMPORT_BATCH);
                const res = await fetch(`${apiBase()}/api/alerts/manual-upload/bulk`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        ...(token ? { Authorization: `Bearer ${token}` } : {})
                    },
                    body: JSON.stringify({ alerts: batch.map((item) => stamp(item.alert)), visibility })
                });
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || 'Import failed');
                // Add the new alerts to the live stream directly (the socket event may race)
                (data.imported || []).forEach((a: any) => injectAlert(a));
                imported += (data.imported || []).length;
                (data.skipped || []).forEach((s: { index: number; reason: string }) =>
                    skipped.push({ label: batch[s.index]?.label ?? `Alert #${start + s.index + 1}`, reason: s.reason }));
                setUploadProgress({ done: Math.min(start + IMPORT_BATCH, items.length), total: items.length });
            }
        } catch (err: any) {
            failed = true;
            setUploadError(err.message || 'Import failed');
        } finally {
            setIsUploading(false);
            setUploadProgress(null);
            setChoosingVisibility(false);
        }

        if (imported && scrollRef.current) {
            scrollRef.current.scrollTo({ top: 0, behavior: 'smooth' });
            setScrollTopState(0);
        }
        setUploadResult({ imported, skipped });
        if (imported) { setUploadJson(''); setUploadFiles([]); }
        // New imports have no case yet: from Open cases, show them where they are
        if (imported && view === 'cases') chooseView('mine');
        // Everything went in: close on its own, as before
        if (imported && !skipped.length && !failed) {
            setTimeout(() => { setIsUploadModalOpen(false); resetUpload(); }, 1500);
        }
    };

    return (
        <div className="glass-panel h-full flex flex-col relative rounded-r-2xl group/stream">

            {/* INJECT ALERT BUTTON — top-left corner */}
            <button
                onClick={() => { if (isUploadModalOpen) { closeUploadModal(); } else { setIsUploadModalOpen(true); setIsFilterModalOpen(false); } }}
                title="Import alerts"
                className={cn(
                    "absolute -top-3 -left-3 z-[110] w-7 h-7 rounded-full flex items-center justify-center border transition-all duration-200 shadow-lg",
                    isUploadModalOpen
                        ? "bg-cyan-500/40 border-cyan-300 text-cyan-100 shadow-[0_0_14px_rgba(34,211,238,0.6)]"
                        : "bg-slate-900 border-cyan-500/50 text-cyan-400 hover:bg-cyan-950 hover:border-cyan-300 hover:text-cyan-200 hover:shadow-[0_0_12px_rgba(34,211,238,0.4)]"
                )}
            >
                <Plus size={13} strokeWidth={2.5} />
            </button>

            {/* UPLOAD MODAL */}
            <AnimatePresence>
                {isUploadModalOpen && (
                    <motion.div
                        initial={{ opacity: 0 }}
                        animate={{ opacity: 1 }}
                        exit={{ opacity: 0 }}
                        className="absolute inset-x-0 top-[52px] bottom-0 z-[100] flex items-start justify-center bg-slate-950/60 backdrop-blur-[8px]"
                    >
                        <motion.div
                            initial={{ opacity: 0, y: -20 }}
                            animate={{ opacity: 1, y: 0 }}
                            exit={{ opacity: 0, y: -20 }}
                            transition={{ type: 'spring', damping: 25, stiffness: 350 }}
                            onClick={(e) => e.stopPropagation()}
                            className="w-full max-h-full overflow-y-auto cyber-scrollbar bg-slate-900 border-x border-b border-cyan-500/30 rounded-b-2xl shadow-[0_24px_60px_rgba(0,0,0,0.6)] font-sans"
                        >
                            <div className="p-5 space-y-4">
                                {/* Header */}
                                <div className="flex items-start justify-between gap-3">
                                    <div className="flex items-center gap-3">
                                        <div className="w-9 h-9 rounded-lg border border-cyan-500/30 bg-cyan-500/10 flex items-center justify-center text-cyan-300 shrink-0">
                                            <FileJson size={17} />
                                        </div>
                                        <div>
                                            <h3 className="text-[14px] font-semibold text-slate-100 leading-tight">Import alerts</h3>
                                            <p className="text-[11.5px] text-slate-400 mt-0.5">Wazuh alerts, one or many</p>
                                        </div>
                                    </div>
                                    <button onClick={closeUploadModal} title="Close" className="text-slate-500 hover:text-slate-200 hover:bg-slate-800/60 rounded-md transition-colors p-1.5">
                                        <X size={15} />
                                    </button>
                                </div>

                                {/* Files: picker or drag and drop, several at once */}
                                <input ref={fileInputRef} type="file" multiple accept=".json,.ndjson,.jsonl,application/json" className="hidden" onChange={handleFileSelect} />
                                <div
                                    role="button"
                                    tabIndex={0}
                                    onClick={() => fileInputRef.current?.click()}
                                    onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInputRef.current?.click(); } }}
                                    onDragOver={(e) => { e.preventDefault(); setIsFileOver(true); }}
                                    onDragLeave={() => setIsFileOver(false)}
                                    onDrop={(e) => { e.preventDefault(); setIsFileOver(false); addUploadFiles(e.dataTransfer.files); }}
                                    className={cn(
                                        "rounded-xl border border-dashed px-4 py-5 text-center cursor-pointer transition-all outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/50",
                                        isFileOver ? "border-cyan-400 bg-cyan-500/10" : "border-slate-600/60 bg-slate-950/40 hover:border-cyan-500/50 hover:bg-cyan-500/[0.04]"
                                    )}
                                >
                                    <Upload size={18} className="mx-auto text-cyan-300 mb-2" />
                                    <p className="text-[12.5px] text-slate-200"><span className="font-semibold text-cyan-300">Choose files</span> or drop them here</p>
                                    <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">JSON: one alert, a list, Wazuh's alerts.json (one per line) or an OpenSearch export</p>
                                </div>

                                {uploadFiles.length > 0 && (
                                    <ul className="space-y-1.5">
                                        {uploadFiles.map((f, i) => (
                                            <li key={`${f.name}-${i}`} className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-slate-800/40 border border-slate-700/50">
                                                <FileJson size={14} className={f.error ? "text-rose-400 shrink-0" : "text-slate-400 shrink-0"} />
                                                <span className="text-[12px] text-slate-200 truncate flex-1" title={f.name}>{f.name}</span>
                                                <span className={cn("text-[11px] whitespace-nowrap", f.error ? "text-rose-300" : "text-slate-400")}>
                                                    {f.error || `${f.alerts.length.toLocaleString('en-US')} alert${f.alerts.length === 1 ? '' : 's'}`}
                                                </span>
                                                <button
                                                    onClick={() => { setUploadFiles((prev) => prev.filter((_, j) => j !== i)); setChoosingVisibility(false); }}
                                                    disabled={isUploading}
                                                    title="Remove"
                                                    className="text-slate-500 hover:text-slate-200 transition-colors p-0.5 disabled:opacity-40"
                                                >
                                                    <X size={13} />
                                                </button>
                                            </li>
                                        ))}
                                    </ul>
                                )}

                                {/* Or paste */}
                                <div className="space-y-1.5">
                                    <div className="flex items-center justify-between gap-2">
                                        <label htmlFor="import-paste" className="text-[11.5px] font-medium text-slate-400">Or paste JSON</label>
                                        {uploadJson.trim() && (
                                            <span className={cn("text-[11px]", pasted.error ? "text-rose-300" : "text-emerald-300")}>
                                                {pasted.error || `${pasted.alerts.length.toLocaleString('en-US')} alert${pasted.alerts.length === 1 ? '' : 's'} found`}
                                            </span>
                                        )}
                                    </div>
                                    <textarea
                                        id="import-paste"
                                        value={uploadJson}
                                        onChange={(e) => { setUploadJson(e.target.value); setUploadError(null); setUploadResult(null); setChoosingVisibility(false); }}
                                        placeholder={'{\n  "rule": { "id": "5712", "level": 10, "description": "..." },\n  "agent": { "name": "workstation-1" }\n}'}
                                        rows={7}
                                        spellCheck={false}
                                        className="w-full bg-slate-950/70 border border-slate-700/60 rounded-lg px-3 py-2.5 text-[11.5px] leading-relaxed text-slate-200 font-mono outline-none focus:border-cyan-500/60 focus:ring-2 focus:ring-cyan-500/15 transition-all placeholder:text-slate-600 resize-none cyber-scrollbar"
                                    />
                                </div>

                                {/* Error, or what was imported and what was skipped */}
                                {uploadError && (
                                    <div className="flex items-start gap-2 px-3 py-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-[11.5px] text-rose-200">
                                        <TriangleAlert size={14} className="shrink-0 mt-px text-rose-300" />
                                        <span>{uploadError}</span>
                                    </div>
                                )}
                                {uploadResult && (
                                    <div className={cn(
                                        "px-3 py-2.5 rounded-lg border text-[11.5px]",
                                        uploadResult.skipped.length ? "bg-amber-500/10 border-amber-500/30" : "bg-emerald-500/10 border-emerald-500/30"
                                    )}>
                                        <div className="flex items-center gap-2">
                                            {uploadResult.skipped.length
                                                ? <TriangleAlert size={14} className="text-amber-300 shrink-0" />
                                                : <CircleCheck size={14} className="text-emerald-300 shrink-0" />}
                                            <span className="text-slate-100 font-medium">
                                                {uploadResult.imported.toLocaleString('en-US')} imported
                                                {uploadResult.skipped.length > 0 && <span className="text-amber-200"> · {uploadResult.skipped.length.toLocaleString('en-US')} skipped</span>}
                                            </span>
                                        </div>
                                        {uploadResult.skipped.length > 0 && (
                                            <ul className="mt-2 max-h-28 overflow-y-auto cyber-scrollbar space-y-1 pl-[22px]">
                                                {uploadResult.skipped.slice(0, 50).map((s, i) => (
                                                    <li key={i} className="text-[11px] leading-snug">
                                                        <span className="text-slate-200 font-medium">{s.label}</span>
                                                        <span className="text-slate-400">: {s.reason}</span>
                                                    </li>
                                                ))}
                                                {uploadResult.skipped.length > 50 && (
                                                    <li className="text-[11px] text-slate-500">and {(uploadResult.skipped.length - 50).toLocaleString('en-US')} more</li>
                                                )}
                                            </ul>
                                        )}
                                    </div>
                                )}

                                {/* After Import: who will see the alerts. Picking Private or Public runs the import */}
                                {choosingVisibility ? (
                                    <div className="space-y-2.5 pt-1">
                                        <div className="flex items-center justify-between gap-3">
                                            <span className="text-[12.5px] font-semibold text-slate-100">
                                                Who can see {importCount === 1 ? 'this alert' : `these ${importCount.toLocaleString('en-US')} alerts`}?
                                            </span>
                                            <button
                                                onClick={() => setChoosingVisibility(false)}
                                                disabled={isUploading}
                                                className="px-2 py-1 rounded-md text-[11.5px] font-medium text-slate-400 hover:text-white hover:bg-slate-800/60 transition-colors disabled:opacity-40"
                                            >
                                                Back
                                            </button>
                                        </div>
                                        <div className="grid grid-cols-2 gap-2">
                                            {([
                                                ['private', 'Private', `Only you. Share ${importCount === 1 ? 'it' : 'them'} later from My imports`, Lock],
                                                ['public', 'Public', 'Everyone, in the live stream', Users],
                                            ] as const).map(([value, label, hint, Icon]) => {
                                                const running = isUploading && importVisibility === value;
                                                return (
                                                    <button
                                                        key={value}
                                                        type="button"
                                                        onClick={() => handleUploadSubmit(value)}
                                                        disabled={isUploading}
                                                        className={cn(
                                                            "flex flex-col items-start gap-1 px-3 py-2.5 rounded-lg border text-left transition-all disabled:cursor-not-allowed",
                                                            value === 'private'
                                                                ? "border-cyan-400/60 bg-cyan-500/15 hover:bg-cyan-500/25 hover:border-cyan-300/80"
                                                                : "border-slate-600/70 bg-slate-950/40 hover:border-slate-400/70 hover:bg-white/[0.04]",
                                                            isUploading && !running && "opacity-40"
                                                        )}
                                                    >
                                                        <span className="flex items-center gap-1.5 text-[12.5px] font-semibold text-slate-100">
                                                            {running ? <Loader2 size={13} className="animate-spin" /> : <Icon size={13} strokeWidth={2.2} />}
                                                            {running
                                                                ? `Importing${uploadProgress ? ` ${uploadProgress.done.toLocaleString('en-US')} / ${uploadProgress.total.toLocaleString('en-US')}` : ''}`
                                                                : label}
                                                        </span>
                                                        <span className="text-[11px] text-slate-400 leading-snug">{hint}</span>
                                                    </button>
                                                );
                                            })}
                                        </div>
                                        <p className="text-[11px] text-slate-500">Imported alerts are not scanned automatically</p>
                                    </div>
                                ) : (
                                <div className="flex items-center justify-between gap-3 pt-1">
                                    <span className="text-[11px] text-slate-500">Imported alerts are not scanned automatically</span>
                                    <div className="flex items-center gap-2 shrink-0">
                                        <button
                                            onClick={closeUploadModal}
                                            disabled={isUploading}
                                            className="px-3.5 py-2 rounded-lg text-[12px] font-medium text-slate-300 hover:text-white hover:bg-slate-800/60 transition-colors disabled:opacity-40"
                                        >
                                            Cancel
                                        </button>
                                        <button
                                            onClick={() => setChoosingVisibility(true)}
                                            disabled={isUploading || !importCount || (!!uploadJson.trim() && !!pasted.error)}
                                            className={cn(
                                                "px-4 py-2 rounded-lg text-[12px] font-semibold flex items-center gap-2 transition-all whitespace-nowrap",
                                                isUploading || !importCount || (!!uploadJson.trim() && !!pasted.error)
                                                    ? "bg-slate-800/70 text-slate-500 cursor-not-allowed"
                                                    : "bg-cyan-500 text-slate-950 hover:bg-cyan-400 shadow-[0_8px_20px_-8px_rgba(0,242,234,0.6)] active:scale-[0.98]"
                                            )}
                                        >
                                            {isUploading
                                                ? <><Loader2 size={13} className="animate-spin" /> Importing {uploadProgress ? `${uploadProgress.done.toLocaleString('en-US')} / ${uploadProgress.total.toLocaleString('en-US')}` : ''}</>
                                                : importCount
                                                    ? `Import ${importCount.toLocaleString('en-US')} alert${importCount === 1 ? '' : 's'}`
                                                    : 'Import'}
                                        </button>
                                    </div>
                                </div>
                                )}
                            </div>
                        </motion.div>
                    </motion.div>
                )}
            </AnimatePresence>

            <div className="flex-none h-[52px] flex items-center justify-between pl-6 pr-4 relative z-20 bg-gradient-to-r from-slate-900/90 via-cyan-950/40 to-slate-900/90 border-b border-cyan-500/20 group rounded-tr-2xl">
                <div className="absolute top-0 left-0 w-full h-[1px] bg-gradient-to-r from-transparent via-cyan-400/50 to-transparent"></div>

                <div className="flex items-center gap-4 relative z-10">
                    <div className="relative flex h-3 w-3 items-center justify-center">
                        <div className="relative inline-flex h-1.5 w-1.5 bg-cyan-400 transform rotate-45"></div>
                    </div>
                    <h2 className="text-[13px] font-semibold text-slate-100 uppercase tracking-[0.14em]">
                        LIVE ALERTS
                    </h2>
                </div>

                <div className="relative z-10 flex items-center gap-2 shrink-0">
                    <div className="flex items-center gap-1">
                        <button
                            // Keeps the focus in the search field: otherwise leaving it closes an empty bar
                            // first, and this click would open it again instead of closing it
                            onMouseDown={(e) => e.preventDefault()}
                            onClick={() => (searchOpen ? closeSearch() : openSearch())}
                            title={searchOpen ? 'Close the search' : 'Search alerts (/)'}
                            aria-label={searchOpen ? 'Close the search' : 'Search alerts'}
                            aria-pressed={searchOpen}
                            className={cn(HEADER_TOOL, searchOpen ? HEADER_TOOL_ON : HEADER_TOOL_OFF)}
                        >
                            <Search size={14} />
                        </button>
                        <button
                            onClick={() => { setIsFilterModalOpen(!isFilterModalOpen); setIsUploadModalOpen(false); }}
                            title={activeFilterCount(activeFilter) > 0 ? `Filters (${activeFilterCount(activeFilter)} applied)` : 'Filters'}
                            aria-label={activeFilterCount(activeFilter) > 0 ? `Filters, ${activeFilterCount(activeFilter)} applied` : 'Filters'}
                            aria-pressed={isFilterModalOpen}
                            className={cn(HEADER_TOOL, isFilterModalOpen ? HEADER_TOOL_ON : HEADER_TOOL_OFF)}
                        >
                            <Filter size={14} />
                            {/* Filters in use: a dot, also while the panel is closed */}
                            {activeFilterCount(activeFilter) > 0 && (
                                <span aria-hidden="true" className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-cyan-300 ring-2 ring-slate-900 shadow-[0_0_6px_rgba(103,232,249,0.9)]" />
                            )}
                        </button>
                        {activeFilterCount(activeFilter) > 0 && (
                            <button
                                onClick={() => { setActiveFilter(defaultFilter); setDraftFilter(defaultFilter); setSelectedPreset(null); }}
                                className="text-red-500/80 hover:text-red-400 transition-colors hover:scale-110 p-0.5"
                                title="Clear Filter"
                            >
                                <X size={14} strokeWidth={2.5} />
                            </button>
                        )}
                    </div>
                    <div className="text-[11.5px] font-mono text-cyan-200 font-medium pl-3 pr-2 py-1 bg-cyan-950/30 rounded border border-cyan-500/20 backdrop-blur-md flex items-center gap-1.5 ml-2 mr-[-4px]">
                        <span>{filteredAlerts.length.toLocaleString('en-US')} event{filteredAlerts.length === 1 ? '' : 's'}</span>
                        <div className="tactical-tooltip-trigger">
                            <div className="tactical-tooltip-icon !text-cyan-300 !border-cyan-500 !shadow-[0_0_10px_rgba(6,182,212,0.3)] scale-[0.60]">
                                <svg viewBox="0 0 320 512" className="w-3 h-3 fill-current">
                                    <path d="M80 160c0-35.3 28.7-64 64-64h32c35.3 0 64 28.7 64 64v3.6c0 21.8-11.1 42.1-29.4 53.8l-42.2 27.1c-25.2 16.2-40.4 44.1-40.4 74V320c0 17.7 14.3 32 32 32s32-14.3 32-32v-1.4c0-8.2 4.2-15.8 11-20.2l42.2-27.1c36.6-23.6 58.8-64.1 58.8-107.7V160c0-70.7-57.3-128-128-128H144C73.3 32 16 89.3 16 160c0 17.7 14.3 32 32 32s32-14.3 32-32zm80 320a40 40 0 1 0 0-80 40 40 0 1 0 0 80z"></path>
                                </svg>
                            </div>
                            <div className="tactical-tooltip-content flex flex-col gap-1.5 text-center normal-case tracking-wide">
                                <span className="font-bold text-cyan-100 text-[11px] whitespace-nowrap uppercase">
                                    Monitoring Window : Since {(() => {
                                        if (alerts.length === 0) return 'Discovery';
                                        const timestamps = alerts.map(a => new Date(a.timestamp).getTime());
                                        const minTs = Math.min(...timestamps);
                                        return new Date(minTs).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
                                    })()}
                                </span>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            {/* SEARCH: its own row under the header, shown by the header's search button */}
            <AnimatePresence initial={false}>
                {searchOpen && (
                    <motion.div
                        initial={{ height: 0, opacity: 0 }}
                        animate={{ height: SEARCH_ROW_HEIGHT, opacity: 1 }}
                        exit={{ height: 0, opacity: 0 }}
                        transition={{ duration: 0.18 }}
                        className="flex-none overflow-hidden border-b border-cyan-500/15 bg-slate-950/30"
                    >
                        <div className="relative h-full flex items-center px-3">
                            <div className="relative w-full">
                                <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-cyan-400 pointer-events-none" />
                                <input
                                    ref={searchRef}
                                    type="search"
                                    value={searchInput}
                                    onChange={(e) => setSearchInput(e.target.value)}
                                    onKeyDown={(e) => {
                                        if (e.key === 'Escape') {
                                            e.preventDefault();
                                            if (searchInput) { setSearchInput(''); setSearchQuery(''); } else closeSearch();
                                        }
                                    }}
                                    onBlur={() => { if (!searchInput.trim()) setSearchOpen(false); }}
                                    placeholder="Search alerts"
                                    aria-label="Search alerts"
                                    title='Title, agent, IP, user, rule, MITRE, verdict, ID, log... Several words must all match; "quotes" for an exact phrase'
                                    className="w-full h-8 pl-8 pr-8 rounded-lg bg-slate-950/70 border border-cyan-500/40 text-[12.5px] text-slate-100 placeholder:text-slate-500 outline-none transition-colors focus:border-cyan-400/80 focus:ring-2 focus:ring-cyan-500/15 [&::-webkit-search-cancel-button]:appearance-none"
                                />
                                {searchInput && (
                                    <button
                                        type="button"
                                        onMouseDown={(e) => e.preventDefault()}
                                        onClick={() => { setSearchInput(''); setSearchQuery(''); searchRef.current?.focus(); }}
                                        title="Clear the search"
                                        aria-label="Clear the search"
                                        className="absolute right-1.5 top-1/2 -translate-y-1/2 p-1 rounded text-slate-400 hover:text-white hover:bg-white/10 transition-colors"
                                    >
                                        <X size={13} />
                                    </button>
                                )}
                            </div>
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>

            <AnimatePresence>
                {isFilterModalOpen && (
                    <motion.div
                        initial={{ opacity: 0 }}
                        animate={{ opacity: 1 }}
                        exit={{ opacity: 0 }}
                        onClick={() => setIsFilterModalOpen(false)}
                        className="absolute inset-x-0 top-[52px] bottom-0 z-[100] flex items-start justify-center bg-slate-950/60 backdrop-blur-[6px] overflow-hidden"
                    >
                        <AlertFilterPanel
                            draft={draftFilter}
                            setDraft={setDraftFilter}
                            preset={selectedPreset}
                            setPreset={setSelectedPreset}
                            onRelativeChange={handleRelativeTimeChange}
                            onApply={() => { setActiveFilter(draftFilter); setIsFilterModalOpen(false); }}
                            onClose={() => setIsFilterModalOpen(false)}
                        />
                    </motion.div>
                )}
            </AnimatePresence>

            {/* MY IMPORTS: how many are private or shared, and sharing (or hiding) all those listed at once */}
            {view === 'mine' && myImports.length > 0 && (
                <div className="flex-none h-[38px] flex items-center justify-between gap-3 pl-6 pr-4 border-b border-white/[0.06] bg-slate-950/30 text-[11.5px]">
                    <span className="flex items-center gap-3 text-slate-400 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5" title="Only you can see these">
                            <Lock size={11} strokeWidth={2.2} />
                            <span className="font-semibold text-slate-100 tabular-nums">{myPrivateIds.length.toLocaleString('en-US')}</span> private
                        </span>
                        <span className="inline-flex items-center gap-1.5" title="Everyone can see these">
                            <Users size={11} strokeWidth={2.2} />
                            <span className="font-semibold text-slate-100 tabular-nums">{mySharedIds.length.toLocaleString('en-US')}</span> public
                        </span>
                    </span>
                    <span className="flex items-center gap-1.5">
                        {visibilityBusy && <Loader2 size={12} className="animate-spin text-slate-400" />}
                        {myPrivateIds.length > 0 && (
                            <button
                                type="button"
                                onClick={() => requestVisibility(myPrivateIds, 'public')}
                                disabled={visibilityBusy}
                                title={`Share the ${myPrivateIds.length.toLocaleString('en-US')} private import${myPrivateIds.length === 1 ? '' : 's'} listed here with everyone`}
                                className="px-2 py-1 rounded-md border border-cyan-500/35 bg-cyan-500/10 text-cyan-200 font-semibold transition-colors hover:bg-cyan-500/20 hover:border-cyan-400/60 disabled:opacity-50"
                            >
                                Share all
                            </button>
                        )}
                        {mySharedIds.length > 0 && (
                            <button
                                type="button"
                                onClick={() => requestVisibility(mySharedIds, 'private')}
                                disabled={visibilityBusy}
                                title={`Make the ${mySharedIds.length.toLocaleString('en-US')} public import${mySharedIds.length === 1 ? '' : 's'} listed here private`}
                                className="px-2 py-1 rounded-md border border-slate-600/60 text-slate-300 font-semibold transition-colors hover:border-slate-400/70 hover:text-white hover:bg-white/5 disabled:opacity-50"
                            >
                                Make all private
                            </button>
                        )}
                    </span>
                </div>
            )}

            {/* TACTICAL NAVIGATION MARKER TRACK */}
            <div
                className="absolute left-0 bottom-[56px] w-[14px] z-[100] cursor-ns-resize"
                // Under the header, the search row and the My imports bar, when they show
                style={{ top: 52 + (searchOpen ? SEARCH_ROW_HEIGHT : 0) + (view === 'mine' && myImports.length > 0 ? 38 : 0) }}
                onMouseDown={handleMarkerDrag}
            >
                <motion.div
                    className="absolute left-[-8px] cursor-ns-resize z-[101]"
                    style={{ top: `${scrollRatio * 98}%` }}
                    animate={{ scale: isDragging ? 1.25 : 1, x: isDragging ? 1 : 0 }}
                >
                    <div className="w-0 h-0 border-t-[8px] border-t-transparent border-b-[8px] border-b-transparent border-l-[12px] border-l-cyan-400" />
                    {isDragging && (
                        <div className="absolute left-6 top-1/2 -translate-y-1/2 px-2 py-1 bg-slate-950/90 border border-cyan-400/50 rounded text-cyan-400 text-[10px] font-black font-mono shadow-[0_0_15px_rgba(6,182,212,0.3)] backdrop-blur-md z-50 tracking-tighter uppercase whitespace-nowrap">
                            {Math.round(scrollRatio * 100)}%
                        </div>
                    )}
                </motion.div>
            </div>

            <div
                ref={scrollRef}
                onScroll={handleScroll}
                className="flex-1 overflow-y-auto overflow-x-hidden p-4 relative cyber-scrollbar"
            >
                {/* VIRTUALIZED SCROLL CONTENT */}
                <div style={{ height: `${totalScrollHeight}px`, width: '100%', position: 'relative' }}>
                    {(() => {
                        // Virtualization Logic: Calculate which items are visible using offsets
                        const CONTAINER_HEIGHT = scrollRef.current?.clientHeight || 800;
                        
                        // Simple linear search for starters (binary search is safer for large lists)
                        let startIndex = 0;
                        while (startIndex < cardOffsets.length && cardOffsets[startIndex] < scrollTopState - 400) {
                            startIndex++;
                        }
                        
                        let endIndex = startIndex;
                        while (endIndex < cardOffsets.length && cardOffsets[endIndex] < scrollTopState + CONTAINER_HEIGHT + 400) {
                            endIndex++;
                        }
                        
                        return filteredAlerts.slice(startIndex, endIndex).map((alert, i) => {
                            const index = startIndex + i;
                            return (
                                <div 
                                    key={alert.id}
                                    style={{ 
                                        position: 'absolute', 
                                        top: 0, 
                                        left: 0, 
                                        width: '100%', 
                                        height: `${cardHeights[index]}px`,
                                        transform: `translateY(${cardOffsets[index]}px)` 
                                    }}
                                >
                                    <AlertItem 
                                        alert={alert}
                                        isSelected={selectedAlertId === alert.id}
                                        onSelect={onSelectAlert}
                                        onNeededHeight={handleNeededHeight}
                                        getSeverityDetails={getSeverityDetails}
                                        event={events[alert.id] || null}
                                        viewers={viewersByAlert[alert.id] || NO_VIEWERS}
                                        myUsername={myUsername}
                                        onRequestDelete={isMyImport(alert) ? requestDelete : undefined}
                                        onToggleVisibility={isMyImport(alert) ? toggleVisibility : undefined}
                                        highlight={terms}
                                        _tick={_tick}
                                    />
                                </div>
                            );
                        });
                    })()}
                </div>

                {filteredAlerts.length === 0 && view === 'all' && !searchQuery && (
                    <div className="flex flex-col items-center justify-center h-full gap-4 opacity-50">
                        {/* Empty state cleared as per request */}
                    </div>
                )}
                {/* A search that finds nothing says so, and offers to clear it */}
                {filteredAlerts.length === 0 && searchQuery && (
                    <div className="flex flex-col items-center justify-center h-full">
                        <div className="max-w-[280px] text-center">
                            <Search size={20} className="mx-auto mb-2 text-slate-500" />
                            <p className="text-[12.5px] font-semibold text-slate-200">No alert matches “{searchQuery}”</p>
                            <p className="mt-1 text-[11.5px] text-slate-400 leading-relaxed">
                                {activeFilterCount(activeFilter) > 0 || view !== 'all' ? 'The filters and the view chosen below also apply. ' : ''}
                                Every word must be found in the alert.
                            </p>
                            <button
                                type="button"
                                onClick={closeSearch}
                                className="mt-3 px-3 py-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 text-[11.5px] font-semibold text-cyan-200 hover:bg-cyan-500/20 transition-colors"
                            >
                                Clear the search
                            </button>
                        </div>
                    </div>
                )}
                {/* The two narrower views say what they list */}
                {filteredAlerts.length === 0 && view !== 'all' && !searchQuery && (
                    <div className="flex flex-col items-center justify-center h-full">
                        <div className="max-w-[260px] text-center">
                            <p className="text-[12.5px] font-semibold text-slate-200">{view === 'cases' ? 'No open cases' : 'No imports yet'}</p>
                            <p className="mt-1 text-[11.5px] text-slate-400 leading-relaxed">
                                {view === 'cases'
                                    ? 'Escalated alerts show up here while their case is open in TheHive or Flowintel.'
                                    : 'Alerts you import with the + button show up here. They stay private until you share them.'}
                            </p>
                        </div>
                    </div>
                )}
            </div>

            {/* Could not change who sees an import */}
            <AnimatePresence>
                {visibilityError && (
                    <motion.div
                        initial={{ opacity: 0, y: 6 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0, y: 6 }}
                        role="alert"
                        className="absolute left-4 right-4 bottom-[64px] z-[60] flex items-start gap-2 px-3 py-2.5 rounded-lg bg-slate-900/95 border border-rose-500/40 text-[11.5px] text-rose-200 shadow-[0_12px_30px_rgba(0,0,0,0.5)]"
                    >
                        <TriangleAlert size={14} className="shrink-0 mt-px text-rose-300" />
                        <span className="flex-1">{visibilityError}</span>
                        <button onClick={() => setVisibilityError(null)} title="Dismiss" className="text-rose-300/70 hover:text-rose-100"><X size={13} /></button>
                    </motion.div>
                )}
            </AnimatePresence>

            {/* VIEWS: every alert, the escalated ones whose case is still open, and your own imports */}
            <div className="flex-none h-[56px] flex items-center px-3 border-t border-cyan-500/20 bg-gradient-to-r from-slate-900/90 via-cyan-950/30 to-slate-900/90 rounded-br-2xl relative z-20">
                <div role="tablist" aria-label="Alerts shown" className="w-full grid grid-cols-3 gap-0.5 p-0.5 rounded-lg bg-slate-950/50 border border-white/5 shadow-inner">
                    {STREAM_VIEWS.map(v => {
                        const active = view === v.id;
                        const Icon = v.icon;
                        return (
                            <button
                                key={v.id}
                                type="button"
                                role="tab"
                                aria-selected={active}
                                title={v.hint}
                                onClick={() => chooseView(v.id)}
                                className={cn(
                                    "relative min-w-0 h-9 px-2 rounded-md flex items-center justify-center gap-1.5 text-[12px] font-semibold transition-colors",
                                    active ? "text-cyan-100" : "text-slate-400 hover:text-cyan-300"
                                )}
                            >
                                {active && (
                                    <motion.span
                                        layoutId="streamViewTab"
                                        className="absolute inset-0 rounded-md bg-cyan-500/20 border border-cyan-500/40 shadow-[0_0_10px_rgba(6,182,212,0.15)]"
                                        transition={{ type: 'spring', bounce: 0.2, duration: 0.5 }}
                                    />
                                )}
                                <Icon size={13} strokeWidth={2.2} className="relative z-10 shrink-0" />
                                <span className="relative z-10 truncate">{v.label}</span>
                                <span className={cn("relative z-10 shrink-0 font-mono text-[10.5px] tabular-nums", active ? "text-cyan-300" : "text-slate-500")}>
                                    {viewCounts[v.id].toLocaleString('en-US')}
                                </span>
                            </button>
                        );
                    })}
                </div>
            </div>

            {/* Confirm before deleting an alert (it goes for everyone and can't be undone) */}
            {createPortal(
                <AnimatePresence>
                    {pendingDelete && (
                        <motion.div
                            initial={{ opacity: 0 }}
                            animate={{ opacity: 1 }}
                            exit={{ opacity: 0 }}
                            className="fixed inset-0 z-[9999] flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
                            onClick={() => !deleting && setPendingDelete(null)}
                        >
                            <motion.div
                                initial={{ scale: 0.95, opacity: 0, y: 12 }}
                                animate={{ scale: 1, opacity: 1, y: 0 }}
                                exit={{ scale: 0.95, opacity: 0, y: 12 }}
                                role="dialog"
                                aria-modal="true"
                                aria-label="Delete this alert?"
                                className="w-full max-w-md bg-slate-900 border border-rose-500/30 rounded-xl overflow-hidden shadow-[0_20px_50px_rgba(0,0,0,0.5)]"
                                onClick={(e) => e.stopPropagation()}
                            >
                                <div className="bg-rose-950/40 p-4 border-b border-rose-500/30 flex items-center gap-3">
                                    <Trash2 className="text-rose-400" size={20} strokeWidth={2.2} />
                                    <h3 className="text-rose-300 font-bold font-mono tracking-tight text-sm uppercase">Delete this alert?</h3>
                                </div>
                                <div className="p-5 space-y-4">
                                    <div className="text-slate-300 text-sm leading-relaxed">
                                        <span className="font-semibold text-white">“{pendingDelete.title}”</span> will be removed from the live alert stream for everyone, with its AI analysis. This can't be undone.
                                    </div>
                                    {deleteError && (
                                        <div className="text-[12px] text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">{deleteError}</div>
                                    )}
                                    <div className="flex gap-3 pt-1">
                                        <button
                                            onClick={() => setPendingDelete(null)}
                                            disabled={deleting}
                                            className="flex-1 px-4 py-2 bg-slate-800 text-slate-300 border border-slate-700 rounded-lg hover:bg-slate-700 transition-all text-xs font-bold uppercase tracking-wider disabled:opacity-50"
                                        >
                                            Cancel
                                        </button>
                                        <button
                                            onClick={confirmDelete}
                                            disabled={deleting}
                                            className="flex-1 inline-flex items-center justify-center gap-2 px-4 py-2 bg-rose-500/20 text-rose-300 border border-rose-500/50 rounded-lg hover:bg-rose-500/30 transition-all text-xs font-bold uppercase tracking-wider disabled:opacity-60"
                                        >
                                            {deleting && <Loader2 size={13} className="animate-spin" />}
                                            {deleting ? 'Deleting...' : 'Delete alert'}
                                        </button>
                                    </div>
                                </div>
                            </motion.div>
                        </motion.div>
                    )}
                </AnimatePresence>,
                document.body
            )}

            {/* Confirm before changing who sees imports, saying what it does */}
            {createPortal(
                <AnimatePresence>
                    {pendingVisibility && (() => {
                        const share = pendingVisibility.target === 'public';
                        const count = pendingVisibility.ids.length;
                        const one = count === 1;
                        const chosen = new Set(pendingVisibility.ids);
                        const anyCase = one ? !!pendingVisibility.hasCase : alerts.some(a => chosen.has(a.id) && !!((a as any).case_id || (a as any).thehive_id || (a as any).flowintel_id));
                        const subject = <span className="font-semibold text-white">{one ? 'This alert' : `These ${count.toLocaleString('en-US')} alerts`}</span>;
                        const heading = share
                            ? (one ? 'Share this alert with everyone?' : `Share ${count.toLocaleString('en-US')} alerts with everyone?`)
                            : (one ? 'Make this alert private?' : `Make ${count.toLocaleString('en-US')} alerts private?`);
                        const points = share
                            ? [
                                `Your colleagues can open ${one ? 'it' : 'them'}, see the AI analysis, run a scan and escalate ${one ? 'it' : 'them'}.`,
                                `${one ? 'It counts' : 'They count'} in everyone's statistics.`,
                                `You can make ${one ? 'it' : 'them'} private again later, but colleagues may already have seen ${one ? 'it' : 'them'} by then.`,
                            ]
                            : [
                                `${one ? 'It leaves' : 'They leave'} your colleagues' live stream right away, and close${one ? 's' : ''} on their screen if one of them has ${one ? 'it' : 'one'} open.`,
                                `Nightshift won't escalate ${one ? 'it' : 'them'} automatically while ${one ? "it's" : "they're"} private.`,
                                ...(anyCase ? [`${one ? 'Its case' : 'Cases already created'} in TheHive or Flowintel stay${one ? 's' : ''} there, where the team can still see ${one ? 'it' : 'them'}.`] : []),
                                `You can share ${one ? 'it' : 'them'} again at any time from My imports.`,
                            ];
                        const Icon = share ? Users : Lock;
                        return (
                            <motion.div
                                initial={{ opacity: 0 }}
                                animate={{ opacity: 1 }}
                                exit={{ opacity: 0 }}
                                className="fixed inset-0 z-[9999] flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
                                onClick={closeVisibilityDialog}
                            >
                                <motion.div
                                    initial={{ scale: 0.95, opacity: 0, y: 12 }}
                                    animate={{ scale: 1, opacity: 1, y: 0 }}
                                    exit={{ scale: 0.95, opacity: 0, y: 12 }}
                                    role="dialog"
                                    aria-modal="true"
                                    aria-label={heading}
                                    className={cn("w-full max-w-md bg-slate-900 border rounded-xl overflow-hidden shadow-[0_20px_50px_rgba(0,0,0,0.5)]", share ? "border-cyan-500/30" : "border-slate-600/50")}
                                    onClick={(e) => e.stopPropagation()}
                                >
                                    <div className={cn("p-4 border-b flex items-center gap-3", share ? "bg-cyan-950/40 border-cyan-500/30" : "bg-slate-800/50 border-slate-600/40")}>
                                        <Icon className={share ? "text-cyan-300" : "text-slate-300"} size={20} strokeWidth={2.2} />
                                        <h3 className={cn("font-bold font-mono tracking-tight text-sm uppercase", share ? "text-cyan-200" : "text-slate-200")}>{heading}</h3>
                                    </div>
                                    <div className="p-5 space-y-4">
                                        <p className="text-slate-300 text-sm leading-relaxed">
                                            {subject} will be visible {share ? 'to everyone, in the live stream of every analyst.' : 'to you only.'}
                                        </p>
                                        <ul className="space-y-2">
                                            {points.map(p => (
                                                <li key={p} className="flex items-start gap-2.5 text-[12.5px] text-slate-400 leading-relaxed">
                                                    <span className={cn("mt-[7px] w-1 h-1 rounded-full shrink-0", share ? "bg-cyan-400/70" : "bg-slate-500")} />
                                                    {p}
                                                </li>
                                            ))}
                                        </ul>
                                        {pendingVisibilityError && (
                                            <div className="text-[12px] text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">{pendingVisibilityError}</div>
                                        )}
                                        <div className="flex gap-3 pt-1">
                                            <button
                                                onClick={closeVisibilityDialog}
                                                disabled={visibilityBusy}
                                                className="flex-1 px-4 py-2 bg-slate-800 text-slate-300 border border-slate-700 rounded-lg hover:bg-slate-700 transition-all text-xs font-bold uppercase tracking-wider disabled:opacity-50"
                                            >
                                                Cancel
                                            </button>
                                            <button
                                                onClick={confirmVisibility}
                                                disabled={visibilityBusy}
                                                className={cn(
                                                    "flex-1 inline-flex items-center justify-center gap-2 px-4 py-2 border rounded-lg transition-all text-xs font-bold uppercase tracking-wider whitespace-nowrap disabled:opacity-60",
                                                    share ? "bg-cyan-500/20 text-cyan-200 border-cyan-500/50 hover:bg-cyan-500/30" : "bg-slate-700/60 text-slate-100 border-slate-500/60 hover:bg-slate-600/60"
                                                )}
                                            >
                                                {visibilityBusy ? <Loader2 size={13} className="animate-spin" /> : <Icon size={13} strokeWidth={2.4} />}
                                                {visibilityBusy ? (share ? 'Sharing...' : 'Updating...') : share ? 'Share' : 'Make private'}
                                            </button>
                                        </div>
                                    </div>
                                </motion.div>
                            </motion.div>
                        );
                    })()}
                </AnimatePresence>,
                document.body
            )}
        </div>
    );
};
