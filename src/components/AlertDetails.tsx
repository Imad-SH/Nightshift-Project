import { useMemo, useRef, useState } from 'react';
import {
    Clock,
    Server,
    Download,
    Terminal,
    ChevronDown,
    User,
    Monitor,
    Globe,
    Cpu,
    FileText,
    Hash,
    Mail,
    Link,
    ListTree,
    Cog,
    Copy,
    Check,
    Search,
    Shield,
    Braces,
    Tag,
    ExternalLink,
    FolderOpen,
    Workflow,
    Lock,
} from 'lucide-react';
import { cn } from './DashboardLayout';
import { buildAlertFacts, alertBody, type EntityKind, type Fact } from '../utils/alertFacts';
import { Avatar } from './Presence';
import { runLabel, runTime, useMyUsername } from '../utils/presence';
import { aiVerdict, VERDICT_LOOK } from '../utils/aiVerdict';
import { soarInfo } from '../soar';
import type { ScanRun } from '../types';
import { SiemInvestigationTab, SiemVerdictLine } from './SiemInvestigation';
import { hasReport, siemOf } from '../utils/siemInvestigation';
import { threatIntelOf, triageOf } from '../utils/threatIntel';
import { ThreatIntelSummary } from './ThreatIntelSummary';

const ENTITY_ICON: Record<EntityKind, any> = {
    user: User, host: Monitor, ip: Globe, process: Cpu, file: FileText, hash: Hash,
    email: Mail, url: Link, registry: ListTree, service: Cog,
};

// Entity chips shown before "+N more"
const ENTITY_PREVIEW = 6;

// Keys Nightshift writes into the alert; left out of the JSON views and downloads
const AI_KEYS = ['ai_status', 'verdict', 'ai_analysis_results', 'graph_layout', 'last_updated', 'ai_run'];

const getSeverityConfig = (level: number) => {
    if (level >= 13) return { bars: 5, label: 'CRITICAL', color: 'text-purple-400', bg: 'bg-purple-500' };
    if (level >= 10) return { bars: 4, label: 'HIGH',     color: 'text-rose-400',   bg: 'bg-rose-500' };
    if (level >= 7)  return { bars: 3, label: 'MEDIUM',   color: 'text-orange-400', bg: 'bg-orange-500' };
    if (level >= 4)  return { bars: 2, label: 'LOW',      color: 'text-yellow-400', bg: 'bg-yellow-500' };
    return                 { bars: 1, label: 'INFO',      color: 'text-cyan-400',   bg: 'bg-cyan-500' };
};

const TONE: Record<NonNullable<Fact['tone']>, string> = {
    good: 'text-emerald-300',
    bad: 'text-rose-300',
    warn: 'text-amber-300',
};

const formatWhen = (ts: any): string | null => {
    const d = new Date(ts);
    if (isNaN(d.getTime())) return null;
    return d.toLocaleString('en-US', { month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
};

/** Copies a value and remembers which one, so its button can show a tick for a moment. */
function useCopy() {
    const [copied, setCopied] = useState<string | null>(null);
    const copy = (key: string, text: string) => {
        navigator.clipboard?.writeText(text).then(() => {
            setCopied(key);
            setTimeout(() => setCopied(c => (c === key ? null : c)), 1200);
        }).catch(() => {});
    };
    return { copied, copy };
}

const CopyButton = ({ id, text, copied, copy, className }: { id: string; text: string; copied: string | null; copy: (k: string, t: string) => void; className?: string }) => (
    <button
        onClick={(e) => { e.stopPropagation(); copy(id, text); }}
        title="Copy"
        className={cn("shrink-0 p-0.5 rounded text-slate-500 hover:text-cyan-300 transition-colors", copied === id ? "opacity-100" : "opacity-0 group-hover:opacity-100", className)}
    >
        {copied === id ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
    </button>
);

const SectionTitle = ({ icon: Icon, children, right }: { icon: any; children: React.ReactNode; right?: React.ReactNode }) => (
    <div className="flex items-center gap-2 pb-2 mb-2.5 border-b border-cyan-500/10">
        <Icon size={13} className="text-cyan-400 shrink-0" />
        <span className="text-[10px] font-bold uppercase tracking-widest text-cyan-200/80">{children}</span>
        {right && <span className="ml-auto">{right}</span>}
    </div>
);

/** A label / value row; the value can be copied from the button that appears on hover. */
const FactRow = ({ id, label, value, mono, tone, copied, copy }: { id: string; label: string; value: string; mono?: boolean; tone?: Fact['tone']; copied: string | null; copy: (k: string, t: string) => void }) => (
    <div className="group grid grid-cols-[110px_minmax(0,1fr)_16px] gap-3 py-[5px] items-start">
        <span className="text-[11px] text-slate-400 leading-[18px]">{label}</span>
        <span className={cn(
            "text-slate-100 leading-[18px] [overflow-wrap:anywhere]",
            mono ? "font-mono text-[11.5px]" : "text-[12.5px]",
            tone && TONE[tone]
        )}>
            {value}
        </span>
        <CopyButton id={id} text={value} copied={copied} copy={copy} />
    </div>
);

/**
 * Raw log line exactly as Wazuh delivered it (`full_log`). Collapsed to a few lines by default;
 * click to expand when the log is long enough to need it.
 */
const RawLogPanel = ({ fullLog, className }: { fullLog: string; className?: string }) => {
    const [expanded, setExpanded] = useState(false);
    const isLong = fullLog.length > 220 || fullLog.split('\n').length > 4;
    return (
        <section className={cn("rounded-xl border border-cyan-500/25 bg-slate-950/30 p-3", className)}>
            <SectionTitle
                icon={Terminal}
                right={isLong && (
                    <button onClick={() => setExpanded(v => !v)} className="flex items-center gap-1 text-[10px] text-cyan-400 hover:text-cyan-300 transition-colors">
                        {expanded ? 'Collapse' : 'Expand'}
                        <ChevronDown size={11} className={cn("transition-transform", expanded && "rotate-180")} />
                    </button>
                )}
            >
                Raw log
            </SectionTitle>
            <div className="relative">
                <pre className={cn(
                    "text-[11px] font-mono text-cyan-100 leading-relaxed whitespace-pre-wrap break-all",
                    expanded ? "max-h-[280px] overflow-y-auto cyber-scrollbar pr-1" : "max-h-[72px] overflow-hidden"
                )}>
                    {fullLog}
                </pre>
                {isLong && !expanded && (
                    <div className="absolute bottom-0 left-0 right-0 h-5 bg-gradient-to-t from-[#0b1224] to-transparent pointer-events-none" />
                )}
            </div>
        </section>
    );
};

type Tab = 'overview' | 'siem' | 'fields' | 'raw';

/** Open the panel on a tab, from outside it (n changes with every request) */
export interface OpenTabRequest { tab: 'siem'; alertId: string; n: number }

const AlertDetailsView = ({ alert, openRequest }: { alert: any; openRequest?: OpenTabRequest | null }) => {
    // Opened from elsewhere on a given tab (Agent 2's tooltip in the graph): start there; a request made
    // for another alert does not count
    const forThis = openRequest && openRequest.alertId === alert.id ? openRequest : null;
    const [tab, setTab] = useState<Tab>(forThis ? forThis.tab : 'overview');
    // A new request while open: switch tab (state adjusted during render, as React recommends for this)
    const [seenRequest, setSeenRequest] = useState(forThis?.n);
    if (forThis && forThis.n !== seenRequest) {
        setSeenRequest(forThis.n);
        setTab(forThis.tab);
    }
    const [query, setQuery] = useState('');
    const [allEntities, setAllEntities] = useState(false);
    const { copied, copy } = useCopy();
    const scrollRef = useRef<HTMLDivElement>(null);
    const headerRef = useRef<HTMLDivElement>(null);

    // Switching tab while scrolled past the header: start the new tab right under the pinned tab bar
    const openTab = (id: Tab) => {
        setTab(id);
        const box = scrollRef.current;
        const headerHeight = headerRef.current?.offsetHeight ?? 0;
        if (box && box.scrollTop > headerHeight) box.scrollTop = headerHeight;
    };

    // --- ROBUST DATA EXTRACTION ---
    let rawData = alert.rawData || alert;
    if (typeof rawData === 'string') {
        try { rawData = JSON.parse(rawData); } catch (e) { console.error("Failed to parse rawData", e); }
    }
    if (!rawData.rule && !rawData.agent && rawData.raw_data) {
        rawData = rawData.raw_data;
    }

    const info = useMemo(() => buildAlertFacts(rawData), [rawData]);
    const body = alertBody(rawData);
    const rule = body.rule || {};
    const agentData = body.agent || {};

    const level = alert.level !== undefined ? alert.level : (rule.level || 0);
    const config = getSeverityConfig(level);
    const title = alert.title || rule.description || rawData.title || 'Security event';
    // When the event happened; for an imported alert, alert.timestamp is when it was imported
    const when = formatWhen(body.timestamp || alert.timestamp);
    const ruleId = rule.id || null;
    const agentName = agentData.name || alert.agent || null;

    // AI result: the extractor's one-line summary and the judge's verdict
    const aiSummary: string | null = rawData.ai_analysis_results?.agent_screener?.summary || alert.node_results?.agent_screener?.summary || null;
    const verdictRaw: string = alert.verdict || rawData.verdict || alert.node_results?.agent_judge?.verdict || '';
    // Name, icon and colour as on the alert cards; for Already Blocked, what blocked it
    const judge = rawData.ai_analysis_results?.agent_judge || alert.node_results?.agent_judge;
    const verdict = aiVerdict(verdictRaw, judge, rawData.ai_analysis_results?.agent_screener || alert.node_results?.agent_screener);
    // The judge's confidence in its verdict (0-100), when it gave one
    const confidenceRaw = Number(judge?.confidence_score);
    const confidence = verdict && judge?.confidence_score != null && Number.isFinite(confidenceRaw) && confidenceRaw > 0
        ? Math.round(Math.min(100, confidenceRaw)) : null;
    // Who started the analysis, and when
    const me = useMyUsername();
    const run: ScanRun | undefined = alert.run || rawData.ai_run;
    const runText = run ? [runLabel(run, me), runTime(run.at)].filter(Boolean).join(' · ') : null;
    const runStarterName = run && !run.auto && run.by ? { username: run.by, name: run.name || run.by } : null;

    // The case its escalation created: which SOAR, whether it is still open there, and who escalated it
    const caseRef: string | null = alert.case_id || alert.thehive_id || alert.flowintel_id || null;
    const caseSoar = soarInfo(alert.case_system || (alert.thehive_id ? 'thehive' : alert.flowintel_id ? 'flowintel' : null));
    const caseUrl: string | null = alert.case_url ? String(alert.case_url).replace(/host\.docker\.internal/g, window.location.hostname) : null;
    const escalatedBySystem = !!alert.escalated_by && !alert.escalated_by_user;

    // Rule context
    const mitre = rule.mitre || {};
    const asList = (v: any): string[] => (Array.isArray(v) ? v : v ? [v] : []).map(String);
    const mitreIds = asList(mitre.id);
    const mitreNames = asList(mitre.technique);
    const mitreTactics = asList(mitre.tactic);
    const groups = [...new Set(asList(rule.groups))];
    const compliance = ([
        ['PCI DSS', rule.pci_dss], ['HIPAA', rule.hipaa], ['GDPR', rule.gdpr], ['NIST 800-53', rule.nist_800_53], ['TSC', rule.tsc], ['GPG13', rule.gpg13],
    ] as [string, any][]).map(([name, ids]) => [name, asList(ids)] as [string, string[]]).filter(([, ids]) => ids.length > 0);
    const osInfo = agentData.os ? [agentData.os.name, agentData.os.version].filter(Boolean).join(' ') : null;
    const agentIp = agentData.ip && !/^(::1|127\.0\.0\.1|0{4}(:0{4}){6}:0{3}1)$/.test(agentData.ip) ? agentData.ip : null;
    const fullLog: string | null = typeof body.full_log === 'string' && body.full_log.trim() ? body.full_log : null;
    // The Overview shows the raw log in its own panel unless the key facts already include it
    const showLogPanel = !!fullLog && !info.logInFacts;

    const exportJson = () => {
        const data = { ...rawData };
        AI_KEYS.forEach(k => delete (data as any)[k]);
        return data;
    };
    const downloadJson = () => {
        const blob = new Blob([JSON.stringify(exportJson(), null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `wazuh-alert-${ruleId || 'rule'}-${alert.id || 'raw'}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    };

    const q = query.trim().toLowerCase();
    const shownFields = q ? info.fields.filter(r => r.path.toLowerCase().includes(q) || r.value.toLowerCase().includes(q)) : info.fields;

    // Agent 2's SIEM investigation: shown once the alert was analysed, or while an analysis runs
    const scanning = alert.pipeline_status === 'running';
    // While a new analysis runs, only its own result (not the previous run's, still stored with the alert)
    const siem = scanning ? siemOf({ node_results: alert.node_results }, null) : siemOf(alert, rawData);
    const intel = scanning ? threatIntelOf({ node_results: alert.node_results }, null) : threatIntelOf(alert, rawData);
    const triage = scanning ? triageOf({ node_results: alert.node_results }, null) : triageOf(alert, rawData);
    const showSiem = !!siem || scanning || !!verdict;
    const investigateInSiem = () => window.dispatchEvent(new CustomEvent('nightshift:investigate-siem', { detail: { alert_id: alert.id } }));

    const tabs: { id: Tab; label: string; count?: number }[] = [
        { id: 'overview', label: 'Overview' },
        ...(showSiem ? [{ id: 'siem' as Tab, label: 'SIEM investigation', count: hasReport(siem) ? (siem.searches || []).length : undefined }] : []),
        { id: 'fields', label: 'All fields', count: info.fields.length },
        { id: 'raw', label: fullLog ? 'Raw log & JSON' : 'JSON' },
    ];

    return (
        // The whole panel scrolls; the tab bar stays pinned at the top once the header has scrolled away
        <div ref={scrollRef} className="h-full overflow-y-auto cyber-scrollbar bg-slate-950/30">
            {/* === HEADER: severity, title, when / rule / agent / type, JSON download === */}
            <div ref={headerRef} className="px-4 pt-3 pb-3 border-b border-cyan-500/30">
                <div className="flex items-start gap-4">
                    <div className="flex-none flex flex-col items-start gap-1 pt-0.5" title={`Severity level ${level}`}>
                        <div className="flex items-end gap-[3px] h-4">
                            {[1, 2, 3, 4, 5].map((i) => (
                                <div
                                    key={i}
                                    className={cn(
                                        "w-[5px] rounded-sm",
                                        i <= config.bars ? config.bg : "bg-slate-700/50",
                                        i === 1 ? "h-1.5" : i === 2 ? "h-2" : i === 3 ? "h-2.5" : i === 4 ? "h-3" : "h-4"
                                    )}
                                />
                            ))}
                        </div>
                        <span className={cn("text-[11px] font-bold tracking-widest leading-none", config.color)}>{config.label}</span>
                        <span className={cn("text-[9.5px] font-mono leading-none opacity-70", config.color)}>LVL {level}</span>
                    </div>

                    <div className="flex-1 min-w-0">
                        <h2 className="text-[16px] font-bold text-white leading-snug">{title}</h2>
                        <div className="mt-1.5 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-[11px] text-slate-400">
                            {when && <span className="inline-flex items-center gap-1.5"><Clock size={11} className="text-cyan-400/80" />{when}</span>}
                            {ruleId && <span>Rule <span className="font-mono text-slate-200">{ruleId}</span></span>}
                            {agentName && <span className="inline-flex items-center gap-1.5"><Server size={11} className="text-cyan-400/80" /><span className="font-mono text-slate-200">{agentName}</span></span>}
                            <span className="inline-flex items-center gap-1.5 px-2 py-[1px] rounded-md border border-cyan-500/25 bg-cyan-500/[0.07] text-cyan-200">
                                <Tag size={10} />{info.category}
                            </span>
                            {alert.visibility === 'private' && (
                                <span title="You imported this alert and kept it private: only you can see it" className="inline-flex items-center gap-1.5 px-2 py-[1px] rounded-md border border-slate-600/60 text-slate-300">
                                    <Lock size={10} />Private import
                                </span>
                            )}
                        </div>
                    </div>

                    <div className="flex-none flex items-center gap-2">
                        {/* The same alert in the Wazuh dashboard, so nobody has to search for it there */}
                        {alert.siem_url && (
                            <a
                                href={alert.siem_url}
                                target="_blank"
                                rel="noopener noreferrer"
                                title={`Opens this alert in Wazuh's Discover (alert id ${rawData.id || alert.id})`}
                                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 text-[11px] font-semibold transition-all hover:border-cyan-400/70 hover:bg-cyan-500/15"
                            >
                                <span aria-hidden="true" className="w-3.5 h-3.5 shrink-0 bg-current" style={{ WebkitMaskImage: 'url("/assets/Wazuh Logo.png")', maskImage: 'url("/assets/Wazuh Logo.png")', WebkitMaskSize: 'contain', maskSize: 'contain', WebkitMaskRepeat: 'no-repeat', maskRepeat: 'no-repeat', WebkitMaskPosition: 'center', maskPosition: 'center' }} />
                                Open in Wazuh
                                <ExternalLink size={11} />
                            </a>
                        )}
                        <button
                            onClick={downloadJson}
                            title="Download the alert as JSON"
                            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 text-[11px] font-semibold transition-all hover:border-cyan-400/70 hover:bg-cyan-500/15"
                        >
                            <Download size={13} />
                            Download
                        </button>
                    </div>
                </div>

                {/* AI result, when the alert was analysed: the verdict's emblem and name as the headline, what
                    blocked it, the judge's confidence as a meter, then the summary and who ran it. Colour stays
                    on the emblem, the hairline along the top and the meter; the text is plain */}
                {(aiSummary || verdict) && (() => {
                    const look = verdict ? VERDICT_LOOK[verdict.kind] : null;
                    const Emblem = look ? look.icon : VERDICT_LOOK.other.icon;
                    return (
                        <section aria-label={verdict ? 'AI verdict' : 'AI analysis'} className="mt-3 relative rounded-xl border border-white/[0.07] bg-slate-950/35 overflow-hidden">
                            <span aria-hidden="true" className={cn("absolute inset-x-0 top-0 h-px bg-gradient-to-r via-transparent to-transparent", look ? look.hairline : "from-cyan-400/60")} />
                            <div className="flex items-start gap-3.5 px-3.5 pt-3 pb-3.5">
                                <Emblem size={36} strokeWidth={1.6} className={cn("flex-none mt-0.5", look ? look.text : "text-cyan-300")} />
                                <div className="min-w-0 flex-1">
                                    <div className="flex items-start justify-between gap-4">
                                        <div className="min-w-0">
                                            <div className="text-[11px] font-medium text-slate-400">{verdict ? 'AI verdict' : 'AI analysis'}</div>
                                            {verdict && (
                                                <div className="flex items-baseline gap-2 min-w-0 mt-0.5">
                                                    <span className="text-[17px] font-semibold tracking-[-0.01em] leading-tight text-white whitespace-nowrap">{verdict.label}</span>
                                                    {verdict.blockedBy && (
                                                        <span className="min-w-0 truncate text-[12.5px] text-slate-400" title={`Blocked by ${verdict.blockedBy}`}>
                                                            by <span className="text-slate-200">{verdict.blockedBy}</span>
                                                        </span>
                                                    )}
                                                </div>
                                            )}
                                        </div>
                                        {look && confidence !== null && (
                                            <div className="flex-none pt-0.5" title="How confident the AI judge is in this verdict">
                                                <div className="text-[11px] font-medium text-slate-400 text-right">Confidence</div>
                                                <div className="mt-1.5 flex items-center gap-2">
                                                    <div className="w-20 h-1.5 rounded-full bg-white/[0.08] overflow-hidden">
                                                        <div className={cn("h-full rounded-full", look.bar)} style={{ width: `${confidence}%` }} />
                                                    </div>
                                                    <span className="font-mono tabular-nums text-[12.5px] font-semibold text-white">{confidence}%</span>
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                    {aiSummary && <p className="mt-2 max-w-[85ch] text-[12.5px] text-slate-300 leading-relaxed [text-wrap:pretty]">{aiSummary}</p>}
                                    <SiemVerdictLine siem={siem} onOpen={() => openTab('siem')} />
                                    {runText && (
                                        <div className="mt-2 flex items-center gap-1.5 text-[11px] text-slate-500">
                                            {runStarterName && <Avatar username={runStarterName.username} name={runStarterName.name} size={15} ring="ring-transparent" />}
                                            {runText}
                                        </div>
                                    )}
                                </div>
                            </div>
                        </section>
                    );
                })()}

                {/* Escalated: the case in the SOAR, whether it is still open there, and who escalated it
                    (an analyst, or the automatic escalation) */}
                {caseRef && (() => {
                    const status = alert.case_status === 'closed' ? 'closed' : alert.case_status === 'open' ? 'open' : null;
                    const who = alert.escalated_by_user && alert.escalated_by_user === me ? 'you' : alert.escalated_by;
                    const when = runTime(alert.escalated_at || undefined);
                    return (
                        <section aria-label="Case" className="mt-2.5 flex items-center gap-3 rounded-xl border border-white/[0.07] bg-slate-950/35 px-3.5 py-2.5">
                            {caseSoar.logo
                                ? <img src={caseSoar.logo} alt="" className="h-5 w-5 object-contain flex-none" />
                                : <FolderOpen size={18} className="flex-none text-slate-400" />}
                            <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                    <span className="text-[12.5px] font-semibold text-white">Case in {caseSoar.name}</span>
                                    <span
                                        title={status === 'open' ? `Still open in ${caseSoar.name}` : status === 'closed' ? `Closed (or deleted) in ${caseSoar.name}` : `Not confirmed by ${caseSoar.name} yet`}
                                        className={cn(
                                            "inline-flex items-center gap-1.5 px-1.5 py-[2px] rounded-md border text-[10.5px] font-semibold leading-none",
                                            status === 'open' ? "border-cyan-400/40 text-cyan-200" : "border-slate-600/60 text-slate-400"
                                        )}
                                    >
                                        <span className={cn("w-1.5 h-1.5 rounded-full", status === 'open' ? "bg-cyan-400" : status === 'closed' ? "bg-slate-400" : "bg-slate-600")} />
                                        {status === 'open' ? 'Open' : status === 'closed' ? 'Closed' : 'Status unknown'}
                                    </span>
                                </div>
                                <div className="mt-1 flex items-center gap-1.5 min-w-0 text-[11.5px] text-slate-400">
                                    {who ? (
                                        <>
                                            {escalatedBySystem
                                                ? <Workflow size={13} className="flex-none text-slate-400" />
                                                : <Avatar username={alert.escalated_by_user} name={alert.escalated_by} size={15} ring="ring-transparent" />}
                                            <span className="truncate">
                                                Escalated by <span className="font-medium text-slate-200">{who}</span>
                                                {escalatedBySystem && ' (automatic escalation)'}
                                                {when && <span className="text-slate-500"> · {when}</span>}
                                            </span>
                                        </>
                                    ) : (
                                        <span>Escalated by: not recorded (older escalation)</span>
                                    )}
                                </div>
                            </div>
                            {caseUrl && (
                                <a
                                    href={caseUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="flex-none inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 text-[11px] font-semibold transition-all hover:border-cyan-400/70 hover:bg-cyan-500/15"
                                >
                                    Open in {caseSoar.name}
                                    <ExternalLink size={11} />
                                </a>
                            )}
                        </section>
                    );
                })()}
            </div>

            {/* === TABS: pinned while scrolling, on a solid copy of the panel's gradient so content
                 passing underneath doesn't show through === */}
            <div className="sticky top-0 z-10 flex items-center gap-1 px-4 border-b border-cyan-500/30 bg-gradient-to-r from-[#0b2133] via-[#0b1f31] to-[#0c182a]">
                {tabs.map(t => (
                    <button
                        key={t.id}
                        onClick={() => openTab(t.id)}
                        className={cn(
                            "px-3 py-2 -mb-px border-b-2 text-[11.5px] font-semibold transition-colors",
                            tab === t.id ? "border-cyan-400 text-cyan-200" : "border-transparent text-slate-400 hover:text-slate-200"
                        )}
                    >
                        {t.label}
                        {t.count !== undefined && <span className="ml-1.5 text-[10px] font-mono text-slate-500">{t.count}</span>}
                    </button>
                ))}
            </div>

            {/* === CONTENT (extra bottom room so the last rows scroll clear of the panel's corner buttons) === */}
            <div className="p-4 pb-16">
                {tab === 'overview' && (
                    <div className="flex flex-col gap-3">
                        {/* Entities: who and what the alert involves */}
                        {info.entities.length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                                {(allEntities ? info.entities : info.entities.slice(0, ENTITY_PREVIEW)).map((e, i) => {
                                    const Icon = ENTITY_ICON[e.kind];
                                    const id = `entity-${i}`;
                                    return (
                                        <button
                                            key={id}
                                            onClick={() => copy(id, e.value)}
                                            title={`${e.role ? e.role + ': ' : ''}${e.value} (click to copy)`}
                                            className="group inline-flex items-center gap-1.5 max-w-full h-7 pl-2 pr-2 rounded-md border border-cyan-500/20 bg-slate-900/60 hover:border-cyan-400/50 transition-colors text-[11.5px]"
                                        >
                                            <Icon size={12} className="text-cyan-300 shrink-0" />
                                            {e.role && <span className="text-slate-500 shrink-0">{e.role}</span>}
                                            <span className="font-mono text-slate-100 truncate max-w-[280px]">{e.value}</span>
                                            {copied === id ? <Check size={11} className="text-emerald-400 shrink-0" /> : <Copy size={11} className="text-slate-500 shrink-0 opacity-0 group-hover:opacity-100" />}
                                        </button>
                                    );
                                })}
                                {info.entities.length > ENTITY_PREVIEW && (
                                    <button
                                        onClick={() => setAllEntities(v => !v)}
                                        className="inline-flex items-center h-7 px-2.5 rounded-md border border-dashed border-cyan-500/30 text-[11px] text-cyan-300 hover:border-cyan-400/60 hover:text-cyan-200 transition-colors"
                                    >
                                        {allEntities ? 'Show less' : `+${info.entities.length - ENTITY_PREVIEW} more`}
                                    </button>
                                )}
                            </div>
                        )}

                        {/* What the threat-intelligence services say about each public indicator, weighed */}
                        {((intel && intel.length > 0) || triage.some(d => d.decision === 'skip')) && (
                            <ThreatIntelSummary items={intel || []} triage={triage} alertId={alert.id} copied={copied} copy={copy} />
                        )}

                        {/* Key facts and the raw log on the left, Rule & source on the right across both:
                            the shorter side stretches, so no gap opens under a short card (index.css) */}
                        <div className={cn("alert-overview-grid", !showLogPanel && "alert-overview-grid--no-log")}>
                            {/* Key facts for this type of alert */}
                            <section className="[grid-area:facts] rounded-xl border border-cyan-500/25 bg-slate-950/30 p-3">
                                <SectionTitle icon={Shield}>{info.category}</SectionTitle>
                                {info.message && <p className="text-[11.5px] text-slate-400 leading-relaxed mb-1.5">{info.message}</p>}
                                {info.facts.length > 0 ? (
                                    <div className="flex flex-col">
                                        {info.facts.map((fact, i) => (
                                            <FactRow key={fact.label + i} id={`fact-${i}`} {...fact} copied={copied} copy={copy} />
                                        ))}
                                    </div>
                                ) : (
                                    <p className="text-[11.5px] text-slate-500 italic">No details beyond the rule. See All fields.</p>
                                )}
                            </section>

                            {/* The rule and where the alert comes from */}
                            <section className="[grid-area:rule] rounded-xl border border-cyan-500/25 bg-slate-950/30 p-3">
                                <SectionTitle icon={FileText}>Rule & source</SectionTitle>
                                <div className="flex flex-col">
                                    {ruleId && <FactRow id="rule" label="Rule" value={`${ruleId} · level ${level}`} mono copied={copied} copy={copy} />}
                                    {rule.description && rule.description !== title && <FactRow id="desc" label="Description" value={rule.description} copied={copied} copy={copy} />}
                                    {rule.firedtimes != null && <FactRow id="fired" label="Fired" value={`${rule.firedtimes} time${Number(rule.firedtimes) === 1 ? '' : 's'}`} copied={copied} copy={copy} />}
                                    {agentName && <FactRow id="agent" label="Agent" value={[agentName, agentData.id && agentData.id !== '000' ? `#${agentData.id}` : null, agentIp].filter(Boolean).join(' · ')} mono copied={copied} copy={copy} />}
                                    {osInfo && <FactRow id="os" label="OS" value={osInfo} copied={copied} copy={copy} />}
                                    {body.manager?.name && <FactRow id="manager" label="Manager" value={body.manager.name} mono copied={copied} copy={copy} />}
                                    {body.location && <FactRow id="location" label="Log source" value={body.location} mono copied={copied} copy={copy} />}
                                    {body.decoder?.name && <FactRow id="decoder" label="Decoder" value={body.decoder.name} mono copied={copied} copy={copy} />}
                                </div>

                                {mitreIds.length > 0 && (
                                    <div className="mt-2.5 pt-2.5 border-t border-cyan-500/10">
                                        <div className="text-[11px] text-slate-400 mb-1.5">MITRE ATT&CK</div>
                                        <div className="flex flex-wrap gap-1">
                                            {mitreIds.map((id, i) => (
                                                <span key={id} className="px-1.5 py-0.5 rounded text-[10.5px] border border-violet-400/35 bg-violet-500/10 text-violet-200">
                                                    <span className="font-mono font-bold">{id}</span>{mitreNames[i] ? ` · ${mitreNames[i]}` : ''}
                                                </span>
                                            ))}
                                        </div>
                                        {mitreTactics.length > 0 && <div className="mt-1.5 text-[11px] text-slate-400">Tactics: <span className="text-slate-300">{mitreTactics.join(', ')}</span></div>}
                                    </div>
                                )}

                                {groups.length > 0 && (
                                    <div className="mt-2.5 pt-2.5 border-t border-cyan-500/10 flex flex-wrap gap-1">
                                        {groups.map(g => (
                                            <span key={g} className="px-1.5 py-0.5 rounded text-[10px] font-mono border border-cyan-500/20 bg-cyan-500/10 text-cyan-200/80">#{g}</span>
                                        ))}
                                    </div>
                                )}

                                {compliance.length > 0 && (
                                    <details className="mt-2.5 pt-2.5 border-t border-cyan-500/10 group/compliance">
                                        <summary className="cursor-pointer list-none flex items-center gap-1 text-[11px] text-slate-400 hover:text-slate-200">
                                            <ChevronDown size={11} className="transition-transform -rotate-90 group-open/compliance:rotate-0" />
                                            Compliance · {compliance.map(([name]) => name).join(', ')}
                                        </summary>
                                        <div className="mt-1.5 flex flex-col gap-1">
                                            {compliance.map(([name, ids]) => (
                                                <div key={name} className="flex flex-wrap items-center gap-1">
                                                    <span className="text-[9.5px] font-bold font-mono text-emerald-400 uppercase tracking-wider mr-0.5">{name}</span>
                                                    {ids.map(id => (
                                                        <span key={id} className="px-1.5 py-0.5 rounded text-[10px] font-mono border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">{id}</span>
                                                    ))}
                                                </div>
                                            ))}
                                        </div>
                                    </details>
                                )}
                            </section>

                            {showLogPanel && <RawLogPanel fullLog={fullLog} className="[grid-area:log]" />}
                        </div>
                    </div>
                )}

                {tab === 'siem' && (
                    <SiemInvestigationTab siem={siem} scanning={scanning} stage={alert.current_node} logs={alert.log_monologue || []}
                        onInvestigate={investigateInSiem} copied={copied} copy={copy} />
                )}

                {tab === 'fields' && (
                    <div className="flex flex-col gap-2">
                        <div className="relative">
                            <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
                            <input
                                value={query}
                                onChange={(e) => setQuery(e.target.value)}
                                placeholder="Filter by field name or value"
                                className="w-full h-8 pl-8 pr-3 rounded-lg border border-cyan-500/25 bg-slate-950/50 text-[12px] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400/60"
                            />
                        </div>
                        <div className="rounded-xl border border-cyan-500/20 overflow-hidden">
                            {shownFields.length === 0 && <div className="px-3 py-3 text-[11.5px] text-slate-500">No field matches "{query}".</div>}
                            {shownFields.map((r, i) => (
                                <div key={r.path} className={cn("group grid grid-cols-[minmax(0,38%)_minmax(0,1fr)_16px] gap-3 px-3 py-1.5 border-b border-white/[0.04] last:border-0 items-start", i % 2 === 1 && "bg-white/[0.015]")}>
                                    <span className="font-mono text-[11px] text-cyan-200/75 break-all leading-[18px]">{r.path}</span>
                                    <span className="font-mono text-[11.5px] text-slate-200 [overflow-wrap:anywhere] leading-[18px]">{r.value}</span>
                                    <CopyButton id={`field-${r.path}`} text={r.value} copied={copied} copy={copy} />
                                </div>
                            ))}
                        </div>
                    </div>
                )}

                {tab === 'raw' && (
                    <div className="flex flex-col gap-3">
                        {fullLog && (
                            <section className="rounded-xl border border-cyan-500/25 bg-slate-950/30 p-3">
                                <SectionTitle icon={Terminal} right={<CopyButton id="full-log" text={fullLog} copied={copied} copy={copy} className="opacity-100" />}>Raw log</SectionTitle>
                                <pre className="text-[11px] font-mono text-cyan-100 leading-relaxed whitespace-pre-wrap break-all">{fullLog}</pre>
                            </section>
                        )}
                        <section className="rounded-xl border border-cyan-500/25 bg-slate-950/30 p-3">
                            <SectionTitle icon={Braces} right={<CopyButton id="json" text={JSON.stringify(exportJson(), null, 2)} copied={copied} copy={copy} className="opacity-100" />}>Alert JSON</SectionTitle>
                            <pre className="text-[11px] font-mono text-slate-200 leading-relaxed whitespace-pre-wrap break-all">{JSON.stringify(exportJson(), null, 2)}</pre>
                        </section>
                    </div>
                )}
            </div>
        </div>
    );
};

export const AlertDetails = ({ alert, openTab }: { alert: any; openTab?: OpenTabRequest | null }) => {
    if (!alert) return <div className="h-full flex items-center justify-center text-slate-400 font-mono">SELECT_SIGNAL</div>;
    // Keyed by alert so the tab and the field filter start fresh for each alert
    return <AlertDetailsView key={alert.id} alert={alert} openRequest={openTab} />;
};
