/**
 * Agent 2's SIEM investigation in the alert panel, one section under the other: what Agent 2 did, the key
 * findings (AI, with the full summary on request), the facts that make the alert more or less worrying
 * (computed from the results), the timeline, who and what is involved, every search it ran (read-only, by
 * round, each with its answer, counts, sample events and a link to the same search in the SIEM), and what is
 * still to check.
 */
import { Fragment, useEffect, useRef, useState } from 'react';
import { ArrowDownRight, ArrowUpRight, Check, ChevronDown, ChevronRight, Copy, ExternalLink, Loader2, Radar, RotateCcw } from 'lucide-react';
import { cn } from './DashboardLayout';
import {
    byStrength, day, durationText, FACET_LABEL, FOCUS, hasReport, levelColor, lowering, modelName, MONO_FACETS, PILL, raising, splitCitations, STRENGTH_LABEL, stripCitations, time,
    type SiemEvent, type SiemInvestigation, type SiemSearch, type SiemSignal,
} from '../utils/siemInvestigation';
import { useNarrow } from '../utils/useNarrow';

const CARD = 'rounded-xl border border-cyan-500/25 bg-slate-950/30 px-4 pt-3.5 pb-4';

const Heading = ({ children, aside, id }: { children: React.ReactNode; aside?: React.ReactNode; id?: string }) => (
    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 mb-2.5">
        <h4 id={id} className="text-[13px] font-semibold text-slate-100">{children}</h4>
        {aside && <span className="text-[11.5px] text-slate-400">{aside}</span>}
    </div>
);

/** "[S3]" in a text: a small link that opens that search further down */
const Cite = ({ id, onGo }: { id: string; onGo: (id: string) => void }) => (
    <button
        onClick={() => onGo(id)}
        aria-label={`Go to search ${id}`}
        title={`Go to search ${id}`}
        className={cn("inline-flex items-center h-[17px] px-1 mx-0.5 rounded border border-cyan-500/30 bg-cyan-500/[0.08] font-mono text-[10px] text-cyan-200 align-[1px] hover:border-cyan-400/60 hover:bg-cyan-500/15 transition-colors", FOCUS)}
    >
        {id}
    </button>
);

const WithCites = ({ text, onGo }: { text: string; onGo: (id: string) => void }) => (
    <>{splitCitations(text).map((part, i) => typeof part === 'string'
        ? <Fragment key={i}>{part}</Fragment>
        : <Cite key={i} id={part.cite} onGo={onGo} />)}</>
);

/** A finding or question: the sentence, then the searches it comes from */
const CitedText = ({ text, onGo }: { text: string; onGo: (id: string) => void }) => {
    const { text: clean, cites } = stripCitations(text);
    return <>{clean}{cites.length > 0 && <span className="whitespace-nowrap ml-1">{cites.map(c => <Cite key={c} id={c} onGo={onGo} />)}</span>}</>;
};

export const LevelBadge = ({ level }: { level: number }) => (
    <span title={`Level ${level}`} className="inline-flex items-center gap-1 h-[19px] px-1.5 rounded-full border border-slate-400/20 bg-slate-500/[0.10] font-mono tabular-nums text-[10.5px] text-slate-200">
        <span aria-hidden="true" className={cn("w-1.5 h-1.5 rounded-full", levelColor(level))} />
        {level}
    </span>
);

export const EventLine = ({ e }: { e: SiemEvent }) => {
    const meta = [e.host, e.users.join(', '), e.src_ip, e.process ? e.process.split(/[\\/]/).pop() : ''].filter(Boolean);
    return (
        <div className="min-w-0">
            <div className={cn("text-[12.5px] leading-[19px] [overflow-wrap:anywhere]", e.is_alert ? "text-white font-semibold" : "text-slate-200")}>
                {e.is_alert && <span className="inline-flex items-center h-[18px] px-1.5 mr-1.5 rounded-full border border-cyan-400/40 bg-cyan-500/10 text-[10.5px] font-semibold text-cyan-200 align-[1px]">This alert</span>}
                {e.rule}
            </div>
            {meta.length > 0 && <div className="text-[11px] leading-[17px] text-slate-400 truncate" title={meta.join(' · ')}>{meta.join(' · ')}</div>}
        </div>
    );
};

// ---- What changes the picture --------------------------------------------------------------------

const SignalGroup = ({ direction, items, onGo, narrow }: { direction: 'raises' | 'lowers'; items: SiemSignal[]; onGo: (id: string) => void; narrow: boolean }) => {
    const up = direction === 'raises';
    const Icon = up ? ArrowUpRight : ArrowDownRight;
    return (
        <div>
            <div className="flex items-center gap-1.5 text-[12px] font-medium text-slate-300">
                <Icon size={15} strokeWidth={2.2} aria-hidden="true" className={up ? "text-rose-300" : "text-emerald-300"} />
                {up ? 'Raises concern' : 'Lowers concern'}
                {items.length > 0 && <span className="text-slate-400 font-normal tabular-nums">({items.length})</span>}
            </div>
            {items.length === 0 ? (
                <p className="mt-1 pl-[21px] text-[12px] text-slate-400">Nothing in the searches {up ? 'raises' : 'lowers'} concern.</p>
            ) : (
                <ul className="mt-1 flex flex-col">
                    {items.map((s, i) => (
                        <li key={s.id + i} className={cn("grid items-start py-1.5 pl-[21px]", narrow ? "grid-cols-1 gap-1" : "grid-cols-[94px_minmax(0,1fr)] gap-3")}>
                            <span className={cn(PILL, "justify-self-start mt-[1px]")} title="How much this fact weighs">
                                <span aria-hidden="true" className={cn("w-1.5 h-1.5 rounded-full mr-1.5", up ? "bg-rose-400" : "bg-emerald-400")} />
                                {STRENGTH_LABEL[s.strength]}
                            </span>
                            <span className="text-[12.5px] leading-[20px] text-slate-200 max-w-[95ch] [overflow-wrap:anywhere]">
                                {s.text}{s.search && <Cite id={s.search} onGo={onGo} />}
                            </span>
                        </li>
                    ))}
                </ul>
            )}
        </div>
    );
};

// ---- Timeline --------------------------------------------------------------------------------------

const Timeline = ({ events, onGo }: { events: SiemEvent[]; onGo: (id: string) => void }) => {
    const days = events.map(e => day(e.time));
    const last = events.length - 1;
    return (
        <ol className="flex flex-col">
            {events.map((e, i) => {
                const showDay = i === 0 || days[i] !== days[i - 1];
                const meta = [e.host, e.users.join(', '), e.src_ip, e.process ? e.process.split(/[\\/]/).pop() || '' : ''].filter(Boolean);
                return (
                    <Fragment key={(e.id || 'alert') + i}>
                        {showDay && (
                            <li aria-hidden="true" className="pb-1.5 pt-0.5 text-[11.5px] font-medium text-slate-400">{days[i]}</li>
                        )}
                        <li className={cn("relative grid grid-cols-[62px_18px_minmax(0,1fr)] gap-x-2.5 items-start rounded-lg px-2 -mx-2", e.is_alert && "bg-cyan-500/[0.07]")}>
                            <time dateTime={e.time || undefined} className="pt-2 font-mono tabular-nums text-[11.5px] leading-[19px] text-slate-400">{time(e.time)}</time>
                            {/* The rail: a line through the events, a dot per event in its level's colour */}
                            <span aria-hidden="true" className="relative self-stretch flex justify-center">
                                <span className={cn("absolute w-px bg-cyan-500/20", i === 0 ? "top-[14px]" : "top-0", i === last ? "h-[14px]" : "bottom-0")} />
                                <span className={cn("relative mt-[10px] w-2.5 h-2.5 rounded-full ring-[3px] ring-[#0a1e28]", levelColor(e.level), e.is_alert && "ring-cyan-400/40")} />
                            </span>
                            <div className="min-w-0 py-2">
                                <div className={cn("text-[12.5px] leading-[19px] [overflow-wrap:anywhere]", e.is_alert ? "text-white font-semibold" : "text-slate-200")}>
                                    {e.is_alert && <span className="inline-flex items-center h-[18px] px-1.5 mr-1.5 rounded-full border border-cyan-400/40 bg-cyan-500/10 text-[10.5px] font-semibold text-cyan-200 align-[1px]">This alert</span>}
                                    {e.rule}
                                </div>
                                <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11.5px] leading-[17px] text-slate-400">
                                    <span className="tabular-nums">Level {e.level}</span>
                                    {meta.map((m, k) => <span key={k} translate="no" className="font-mono text-[11px] text-slate-400 [overflow-wrap:anywhere]">{m}</span>)}
                                    {e.search && <span>Found by<Cite id={e.search} onGo={onGo} /></span>}
                                </div>
                            </div>
                        </li>
                    </Fragment>
                );
            })}
        </ol>
    );
};

// ---- Involved ------------------------------------------------------------------------------------

const Chips = ({ label, values, copied, copy, narrow }: { label: string; values: string[]; copied: string | null; copy: (k: string, t: string) => void; narrow: boolean }) => (
    values.length === 0 ? null : (
        <div className={cn("grid py-1 items-start", narrow ? "grid-cols-1 gap-1" : "grid-cols-[96px_minmax(0,1fr)] gap-3")}>
            <span className={cn("text-[12px] text-slate-400", !narrow && "leading-[26px]")}>{label}</span>
            <div className="flex flex-wrap gap-1.5">
                {values.map(v => {
                    const id = `scope-${label}-${v}`;
                    return (
                        <button key={v} onClick={() => copy(id, v)} title={`${v} (click to copy)`}
                            className={cn("group inline-flex items-center gap-1.5 max-w-full h-[26px] px-2 rounded-md border border-cyan-500/20 bg-slate-900/60 hover:border-cyan-400/50 transition-colors text-[11.5px]", FOCUS)}>
                            <span className="font-mono text-slate-100 truncate max-w-[300px]" translate="no">{v}</span>
                            {copied === id ? <Check size={11} className="text-emerald-400 shrink-0" /> : <Copy size={11} className="text-slate-400 shrink-0 opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100" />}
                        </button>
                    );
                })}
            </div>
        </div>
    )
);

// ---- Searches ------------------------------------------------------------------------------------

const ROUND_TITLE: Record<number, string> = {
    1: "First round: the standard checks and the AI's questions for this alert",
    2: 'Second round: follow-ups on what the first round found',
    3: 'Third round: last follow-ups',
};

const SearchRow = ({ s, open, onToggle, siemName, rowRef, narrow }: { s: SiemSearch; open: boolean; onToggle: () => void; siemName: string; rowRef: (el: HTMLLIElement | null) => void; narrow: boolean }) => {
    const facets = Object.entries(s.facets || {}).filter(([, v]) => v && v.length > 0);
    const events = s.events || [];
    const byAi = s.origin === 'ai';
    const fixedOrder = (s.reason || '').startsWith('Chosen by the fixed order');
    // Why it was asked: the AI's reason for its own question, or why a standard follow-up was picked
    const why = !s.reason ? '' : byAi ? s.reason : fixedOrder ? s.reason : `Picked by the AI: ${s.reason}`;
    const none = s.total === 0;
    const tag = (
        <span className={cn(PILL, "mt-[1px]")}>
            <span aria-hidden="true" className={cn("w-1.5 h-1.5 rounded-full mr-1.5", byAi ? "bg-cyan-400" : "bg-slate-400")} />
            {byAi ? 'AI question' : 'Standard check'}
        </span>
    );
    const count = s.total == null ? '' : none ? 'None' : `${s.total.toLocaleString()}${s.exact === false ? '+' : ''} ${s.total === 1 ? 'result' : 'results'}`;
    return (
        <li ref={rowRef} id={`siem-search-${s.id}`} className="border-t border-white/[0.06] first:border-t-0 scroll-mt-14">
            <button onClick={onToggle} aria-expanded={open}
                className={cn("w-full grid gap-x-3 items-start py-2.5 px-1.5 -mx-1.5 text-left rounded-lg hover:bg-white/[0.025] transition-colors",
                    narrow ? "grid-cols-[30px_minmax(0,1fr)_14px]" : "grid-cols-[34px_minmax(0,1fr)_auto_auto_14px]", FOCUS)}>
                <span className="font-mono text-[11px] leading-[20px] text-cyan-300/80">{s.id}</span>
                <span className="min-w-0">
                    <span className="block text-[12.5px] leading-[20px] font-medium text-slate-100">{s.question}</span>
                    <span className={cn("block text-[12px] leading-[18px] mt-0.5 [overflow-wrap:anywhere]", s.error ? "text-slate-400 italic" : none ? "text-slate-400" : "text-slate-400", !open && "line-clamp-2")}>{s.answer}</span>
                    {/* Narrow panel: who asked and the count under the answer */}
                    {narrow && (
                        <span className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
                            {tag}
                            {count && <span className={cn("tabular-nums text-[11.5px]", none ? "text-slate-400" : "text-slate-400")}>{count}</span>}
                        </span>
                    )}
                </span>
                {!narrow && tag}
                {!narrow && (
                    <span className={cn("w-[84px] text-right tabular-nums text-[12px] leading-[20px] whitespace-nowrap", none ? "text-slate-400" : "text-slate-300")}>{count}</span>
                )}
                <ChevronDown size={14} aria-hidden="true" className={cn("mt-[3px] text-slate-400 transition-transform", open && "rotate-180")} />
            </button>
            {open && (
                <div className={cn("pr-1 pb-4 flex flex-col gap-3 max-w-[1100px]", narrow ? "pl-[42px]" : "pl-[46px]")}>
                    <dl className={cn("grid text-[12px] leading-[18px]", narrow ? "grid-cols-1 gap-y-0.5 [&_dd]:mb-1.5" : "grid-cols-[120px_minmax(0,1fr)] gap-x-3 gap-y-1.5")}>
                        <dt className="text-slate-400">Asked by</dt>
                        <dd className="text-slate-300">{byAi ? 'The AI, for this alert' : 'Standard check, asked for every alert'}</dd>
                        {why && <><dt className="text-slate-400">Why</dt><dd className="text-slate-300">{why}</dd></>}
                        <dt className="text-slate-400">Searched</dt>
                        <dd className="text-slate-300 [overflow-wrap:anywhere]">
                            {s.query}
                            {s.took_ms != null && <span className="text-slate-400"> ({s.took_ms.toLocaleString()} ms)</span>}
                        </dd>
                        {facets.map(([name, values]) => (
                            <Fragment key={name}>
                                <dt className="text-slate-400">{FACET_LABEL[name] || name}</dt>
                                <dd className="text-slate-300 [overflow-wrap:anywhere]">
                                    {values.slice(0, 5).map((v, i) => (
                                        <Fragment key={v.value}>{i > 0 && ', '}<span className={cn('text-slate-200', MONO_FACETS.has(name) && 'font-mono text-[11.5px]')}>{v.value}</span> <span className="tabular-nums text-slate-400">({v.count.toLocaleString()})</span></Fragment>
                                    ))}
                                </dd>
                            </Fragment>
                        ))}
                    </dl>
                    {events.length > 0 && (
                        <div>
                            <div className="mb-1 text-[11.5px] text-slate-400">Sample events</div>
                            <ol className="flex flex-col rounded-lg border border-white/[0.06] bg-slate-900/40 px-2.5 py-1">
                                {events.map((e, i) => narrow ? (
                                    <li key={e.id + i} className="flex flex-col gap-1 py-1.5 border-t border-white/[0.04] first:border-t-0">
                                        <span className="flex items-center gap-2">
                                            <time dateTime={e.time || undefined} className="font-mono tabular-nums text-[11px] text-slate-400">{day(e.time).replace(/, \d{4}$/, '')} {time(e.time)}</time>
                                            <LevelBadge level={e.level} />
                                        </span>
                                        <EventLine e={e} />
                                    </li>
                                ) : (
                                    <li key={e.id + i} className="grid grid-cols-[118px_44px_minmax(0,1fr)] gap-2 items-start py-1.5 border-t border-white/[0.04] first:border-t-0">
                                        <time dateTime={e.time || undefined} className="font-mono tabular-nums text-[11px] leading-[19px] text-slate-400">{day(e.time).replace(/, \d{4}$/, '')} {time(e.time)}</time>
                                        <LevelBadge level={e.level} />
                                        <EventLine e={e} />
                                    </li>
                                ))}
                            </ol>
                        </div>
                    )}
                    {s.link && (
                        <a href={s.link} target="_blank" rel="noopener noreferrer"
                            className={cn("self-start inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 text-[11.5px] font-semibold transition-colors hover:border-cyan-400/70 hover:bg-cyan-500/15", FOCUS)}>
                            Open this search in {siemName}
                            <ExternalLink size={11} aria-hidden="true" />
                        </a>
                    )}
                </div>
            )}
        </li>
    );
};

/** When there is no report: searching now, not set up, on demand, turned off, failed, or an older analysis */
const StateCard = ({ siem, scanning, stage, logs, onInvestigate }: { siem: SiemInvestigation | null; scanning: boolean; stage?: string; logs: string[]; onInvestigate?: () => void }) => {
    if (scanning) {
        const lines = logs.filter(l => l.startsWith('[SIEM]')).map(l => l.replace(/^\[SIEM\]\s*/, '')).slice(-6);
        // Which agent is at work: Agent 1 first, then Agent 2 searches, then the Judge
        const searching = stage === 'agent_investigator' || lines.length > 0;
        const title = searching ? 'Agent 2 is searching the SIEM around this alert'
            : stage === 'agent_judge' ? 'The Judge is weighing the evidence'
            : 'Agent 1 is extracting the indicators. Agent 2 searches the SIEM next.';
        return (
            <section className={CARD} aria-live="polite">
                <div className="flex items-center gap-2 text-[12.5px] font-semibold text-slate-100">
                    <Loader2 size={14} className="animate-spin text-cyan-300" />
                    {title}
                </div>
                {lines.length > 0 ? (
                    <ul className="mt-2 flex flex-col gap-1">
                        {lines.map((l, i) => <li key={i} className="text-[12px] leading-[18px] text-slate-400 [overflow-wrap:anywhere]">{l}</li>)}
                    </ul>
                ) : searching ? (
                    <p className="mt-1.5 text-[12px] text-slate-400">The searches appear here as they finish.</p>
                ) : null}
            </section>
        );
    }
    const status = siem?.status;
    const text =
        status === 'unavailable' ? 'Agent 2 could not search the SIEM: no search connection is set up. An administrator can add the Wazuh indexer, with a read-only account, under Integrations.' :
        status === 'disabled' ? 'The SIEM investigation is turned off in LLM Settings.' :
        status === 'on_demand' ? 'The SIEM investigation runs when an analyst asks for it. It searches what else happened around this alert and runs the analysis again with what it finds.' :
        status === 'error' ? (siem?.message || 'The SIEM investigation failed.') :
        'This alert was analysed before Agent 2 searched the SIEM. Run the investigation to see what else happened around it.';
    const action = status === 'on_demand' || status === 'error' || !status ? (status === 'error' ? 'Try again' : 'Investigate in the SIEM') : null;
    return (
        <section className={CARD}>
            <p className="text-[12.5px] leading-relaxed text-slate-300 max-w-[80ch]">{text}</p>
            {action && onInvestigate && (
                <button onClick={onInvestigate}
                    className={cn("mt-3 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyan-500/50 bg-cyan-500/10 text-cyan-200 text-[12px] font-semibold transition-colors hover:bg-cyan-500/20 hover:border-cyan-400/70", FOCUS)}>
                    {status === 'error' ? <RotateCcw size={13} /> : <Radar size={13} />}
                    {action}
                </button>
            )}
        </section>
    );
};

export const SiemInvestigationTab = ({ siem, scanning, stage, logs, onInvestigate, copied, copy }: {
    siem: SiemInvestigation | null;
    scanning: boolean;
    stage?: string;
    logs: string[];
    onInvestigate?: () => void;
    copied: string | null;
    copy: (k: string, t: string) => void;
}) => {
    const [open, setOpen] = useState<Record<string, boolean>>({});
    const [fullSummary, setFullSummary] = useState(false);
    const [ref, narrow] = useNarrow(720);
    const rows = useRef<Record<string, HTMLLIElement | null>>({});
    const target = useRef<string | null>(null);

    // A citation opens its search and brings it into view once rendered
    useEffect(() => {
        const id = target.current;
        if (!id) return;
        target.current = null;
        rows.current[id]?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, [open]);
    const go = (id: string) => { target.current = id; setOpen(o => ({ ...o, [id]: true })); };

    // The report as soon as Agent 2 is done, even while the Judge still works
    if (!hasReport(siem)) {
        return <StateCard siem={siem} scanning={scanning} stage={stage} logs={logs} onInvestigate={onInvestigate} />;
    }

    const siemName = siem.siem || 'the SIEM';
    const searches = siem.searches || [];
    const up = raising(siem).sort(byStrength);
    const down = lowering(siem).sort(byStrength);
    const stats = siem.stats;
    const scope = siem.scope || { hosts: [], users: [], ips: [] };
    const failed = stats?.failed || 0;
    const byAi = siem.summary_by === 'model';
    const findings = siem.key_findings || [];
    const timeline = siem.timeline || [];
    const rounds = [...new Set(searches.map(s => s.round || 1))].sort((a, b) => a - b);
    const aiCount = searches.filter(s => s.origin === 'ai').length;
    const authorship = byAi ? `Written by AI${stats?.model ? ` (${modelName(stats.model)})` : ''}` : 'The facts as found (the AI model was unavailable)';
    const facts = [
        `${searches.length} read-only ${searches.length === 1 ? 'search' : 'searches'}`,
        stats?.duration_ms ? `in ${durationText(stats.duration_ms)}` : '',
        siem.lookback_days ? `looking back ${siem.lookback_days} days` : '',
        siem.fleet_size ? `across ${siem.fleet_size.toLocaleString()} reporting ${siem.fleet_size === 1 ? 'host' : 'hosts'}` : '',
    ].filter(Boolean);

    return (
        <div ref={ref} className="flex flex-col gap-3">
            {/* What Agent 2 did */}
            <header className="flex items-start gap-3 px-1 pt-0.5 pb-1">
                {/wazuh/i.test(siemName) && <img src="/assets/Wazuh Logo.png" alt="" aria-hidden="true" width={28} height={28} className="flex-none w-7 h-7 mt-0.5 object-contain" />}
                <div className="min-w-0 flex-1">
                    <h3 className="text-[14px] font-semibold text-white">Agent 2 searched {siemName} around this alert</h3>
                    <p className="mt-0.5 text-[12px] text-slate-400">
                        {facts[0]}{facts.length > 1 ? ` ${facts.slice(1).join(', ')}` : ''}.
                        {siem.collector_host && <> {siem.collector_host} only collects these cloud logs, so Agent 2 followed the accounts and addresses instead of that machine.</>}
                    </p>
                </div>
                {failed > 0 && <span className={cn(PILL, "mt-1")} title={siem.message}>{failed} {failed === 1 ? 'search' : 'searches'} failed</span>}
            </header>

            {/* The story, as short findings; the full summary on request */}
            {(findings.length > 0 || siem.summary) && (
                <section className={CARD} aria-labelledby="siem-findings">
                    <Heading id="siem-findings" aside={authorship}>Key findings</Heading>
                    {findings.length > 0 ? (
                        <>
                            <ul className="flex flex-col">
                                {findings.map((f, i) => (
                                    <li key={i} className="grid grid-cols-[12px_minmax(0,1fr)] gap-2.5 py-1.5">
                                        <span aria-hidden="true" className="mt-[8px] w-[5px] h-[5px] rounded-full bg-cyan-400/80" />
                                        <span className="text-[12.5px] leading-[20px] text-slate-200 max-w-[100ch] [text-wrap:pretty]"><CitedText text={f} onGo={go} /></span>
                                    </li>
                                ))}
                            </ul>
                            {siem.summary && (
                                <div className="mt-2 pt-2.5 border-t border-white/[0.06]">
                                    <button onClick={() => setFullSummary(v => !v)} aria-expanded={fullSummary}
                                        className={cn("inline-flex items-center gap-1.5 text-[12px] font-medium text-cyan-300 hover:text-cyan-200 rounded", FOCUS)}>
                                        <ChevronDown size={13} aria-hidden="true" className={cn("transition-transform", !fullSummary && "-rotate-90")} />
                                        {fullSummary ? 'Hide the full summary' : 'Read the full summary'}
                                    </button>
                                    {fullSummary && (
                                        <p className="mt-2 max-w-[100ch] text-[12.5px] leading-[21px] text-slate-300 [text-wrap:pretty]">
                                            <WithCites text={siem.summary} onGo={go} />
                                        </p>
                                    )}
                                </div>
                            )}
                        </>
                    ) : (
                        <p className="max-w-[100ch] text-[12.5px] leading-[21px] text-slate-200 [text-wrap:pretty]">
                            <WithCites text={siem.summary || ''} onGo={go} />
                        </p>
                    )}
                </section>
            )}

            {/* Facts that make the alert more or less worrying (computed from the results, not written by AI) */}
            <section className={CARD} aria-labelledby="siem-signals">
                <Heading id="siem-signals" aside="Computed from the search results, not written by AI">What changes the picture</Heading>
                <div className="flex flex-col gap-3">
                    <SignalGroup direction="raises" items={up} onGo={go} narrow={narrow} />
                    <div className="border-t border-white/[0.06] pt-3"><SignalGroup direction="lowers" items={down} onGo={go} narrow={narrow} /></div>
                </div>
            </section>

            {/* Around the alert, in time order */}
            {timeline.length > 1 && (
                <section className={CARD} aria-labelledby="siem-timeline">
                    <Heading id="siem-timeline" aside={`${timeline.length - 1} related ${timeline.length - 1 === 1 ? 'event' : 'events'}, in your time zone`}>Timeline</Heading>
                    <Timeline events={timeline} onGo={go} />
                </section>
            )}

            {(scope.hosts.length + scope.users.length + scope.ips.length) > 0 && (
                <section className={CARD} aria-labelledby="siem-involved">
                    <Heading id="siem-involved" aside="Click to copy">Involved</Heading>
                    <Chips label="Accounts" values={scope.users} copied={copied} copy={copy} narrow={narrow} />
                    <Chips label="Addresses" values={scope.ips} copied={copied} copy={copy} narrow={narrow} />
                    <Chips label="Hosts" values={scope.hosts} copied={copied} copy={copy} narrow={narrow} />
                </section>
            )}

            {/* Every search, with its answer and evidence, by round */}
            <section className={CARD} aria-labelledby="siem-searches">
                <Heading id="siem-searches" aside={aiCount > 0 ? `${aiCount} of ${searches.length} written by the AI for this alert, all read-only` : 'All read-only'}>Searches in {siemName}</Heading>
                <div className="flex flex-col gap-3">
                    {rounds.map(r => (
                        <div key={r}>
                            {rounds.length > 1 && <h5 className="mb-0.5 text-[12px] font-medium text-slate-400">{ROUND_TITLE[r] || `Round ${r}: follow-ups`}</h5>}
                            <ul className="flex flex-col">
                                {searches.filter(s => (s.round || 1) === r).map(s => (
                                    <SearchRow key={s.id} s={s} siemName={siemName} open={!!open[s.id]} narrow={narrow}
                                        onToggle={() => setOpen(o => ({ ...o, [s.id]: !o[s.id] }))}
                                        rowRef={el => { rows.current[s.id] = el; }} />
                                ))}
                            </ul>
                        </div>
                    ))}
                </div>
            </section>

            {(siem.open_questions || []).length > 0 && (
                <section className={CARD} aria-labelledby="siem-todo">
                    <Heading id="siem-todo" aside="Written by AI">Still to check</Heading>
                    <ul className="flex flex-col">
                        {(siem.open_questions || []).map((q, i) => (
                            <li key={i} className="grid grid-cols-[14px_minmax(0,1fr)] gap-2 py-1.5 text-[12.5px] leading-[20px] text-slate-200">
                                <ChevronRight size={13} aria-hidden="true" className="mt-[4px] text-cyan-400/70" />
                                <span className="max-w-[100ch] [text-wrap:pretty]"><CitedText text={q} onGo={go} /></span>
                            </li>
                        ))}
                    </ul>
                </section>
            )}

            {(siem.notes || []).length > 0 && (
                <p className="px-1 text-[11.5px] leading-relaxed text-slate-400">{(siem.notes || []).join(' ')}</p>
            )}
        </div>
    );
};

/** One line in the AI verdict card: what the SIEM investigation found, opening its tab */
export const SiemVerdictLine = ({ siem, onOpen }: { siem: SiemInvestigation | null; onOpen: () => void }) => {
    if (!hasReport(siem)) return null;
    const up = raising(siem).length;
    const down = lowering(siem).length;
    const n = (siem.searches || []).length;
    const found = up || down
        ? [up ? `${up} ${up === 1 ? 'finding raises' : 'findings raise'} concern` : '', down ? `${down} ${down === 1 ? 'lowers' : 'lower'} it` : ''].filter(Boolean).join(', ')
        : 'nothing changes the picture';
    return (
        <button onClick={onOpen}
            className={cn("mt-2 inline-flex items-center gap-1.5 max-w-full text-left text-[11.5px] text-slate-400 hover:text-cyan-200 transition-colors rounded", FOCUS)}>
            <Radar size={12} className="flex-none text-cyan-400" aria-hidden="true" />
            <span className="truncate">Agent 2 ran {n} {n === 1 ? 'search' : 'searches'} in {siem.siem || 'the SIEM'}: <span className="text-slate-200">{found}</span></span>
            <ChevronRight size={12} className="flex-none" aria-hidden="true" />
        </button>
    );
};
