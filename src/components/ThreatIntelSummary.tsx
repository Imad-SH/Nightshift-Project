/**
 * Threat intelligence in the alert's Overview, as a table: for each public indicator, its level (each service
 * weighed by what its answer means, the same digest the Judge reads), then one row per service with what it
 * said and a link to its page. A service that did not answer shows a warning with the cause. Indicators flagged
 * in an earlier scan show the stored answers and can be checked again; indicators that were not worth a lookup
 * are listed with the reason and can be checked anyway.
 */
import { useState } from 'react';
import { AlertTriangle, Check, ChevronDown, Copy, ExternalLink, Loader2, RotateCcw } from 'lucide-react';
import { cn } from './DashboardLayout';
import { useSocAuth } from '../contexts/AuthContext';
import { FOCUS, PILL } from '../utils/siemInvestigation';
import { useNarrow } from '../utils/useNarrow';
import {
    checkIndicator, INTEL_LOOK, iocKind, serviceLogo, serviceUrl, sourceResult,
    type IntelExtra, type IntelSource, type IntelSummary, type TriageDecision,
} from '../utils/threatIntel';

const SHOWN = 5;
type Row = IntelSummary & IntelExtra;
const FLAGGED = new Set(['strong', 'moderate', 'weak']);

const when = (iso: string | null | undefined) => {
    const d = new Date(iso || '');
    return isNaN(d.getTime()) ? '' : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
};

/** The service's logo, straight on the panel (the logos are transparent; dark ones have light copies) */
const ServiceLogo = ({ tool }: { tool: string }) => {
    const [failed, setFailed] = useState(false);
    const logo = serviceLogo(tool);
    if (!logo || failed) {
        // A service without a logo (a custom source): its initials
        return (
            <span aria-hidden="true" className="flex-none w-[21px] h-[21px] rounded-[5px] border border-slate-400/25 bg-slate-500/10 flex items-center justify-center text-[9px] font-semibold text-slate-200">
                {tool.replace(/[^A-Za-z0-9 ]/g, '').split(/\s+/).map(w => w[0]).join('').slice(0, 2).toUpperCase()}
            </span>
        );
    }
    return (
        <img src={logo} alt="" aria-hidden="true" width={21} height={21} loading="lazy" onError={() => setFailed(true)}
            className="flex-none w-[21px] h-[21px] object-contain" />
    );
};

/** "No answer" with a warning; the cause shows on hover and keyboard focus */
const NoAnswer = ({ id, tool, error }: { id: string; tool: string; error?: string }) => (
    <span className="relative inline-flex group/tip">
        <button type="button" aria-describedby={id}
            className={cn("inline-flex items-center gap-1.5 rounded text-amber-300 cursor-help", FOCUS)}>
            <AlertTriangle size={13} strokeWidth={2.2} aria-hidden="true" className="flex-none text-amber-400" />
            No answer
        </button>
        <span id={id} role="tooltip"
            className="pointer-events-none absolute left-0 bottom-full mb-1.5 z-30 w-max max-w-[300px] whitespace-normal rounded-md border border-cyan-500/25 bg-[#0b2430] px-2.5 py-1.5 text-[11.5px] font-normal leading-[17px] text-slate-200 shadow-[0_8px_24px_rgba(0,0,0,0.45)] opacity-0 invisible transition-opacity duration-150 motion-reduce:transition-none group-hover/tip:opacity-100 group-hover/tip:visible group-focus-within/tip:opacity-100 group-focus-within/tip:visible">
            {tool} didn't answer: {error || 'the service returned an error.'}
        </span>
    </span>
);

const SourceRow = ({ ioc, type, s, narrow }: { ioc: string; type: string; s: IntelSource; narrow: boolean }) => {
    const look = sourceResult(s);
    // The service's own link, or its page for this indicator when it sent none (not seen, no answer)
    // (URLScan links stored before the fix point to its API: its result page instead)
    const url = (s.url || serviceUrl(s.tool, ioc, type) || '').replace('urlscan.io/api/v1/result/', 'urlscan.io/result/') || null;
    const detail = (
        <span className={cn("line-clamp-2 max-w-[110ch] text-[12px] leading-[18px] [overflow-wrap:anywhere]", s.result === 'no_answer' ? "text-slate-400" : "text-slate-300")} title={s.detail}>
            {s.detail}
        </span>
    );
    return (
        <tr className="hover:bg-white/[0.02] transition-colors">
            <td className="py-[5px] pl-3 pr-3 align-top">
                <span className="flex items-center gap-2.5 min-w-0">
                    <ServiceLogo tool={s.tool} />
                    {url ? (
                        <a href={url} target="_blank" rel="noopener noreferrer" title={`Open ${s.tool}'s page for ${ioc}`}
                            className={cn("group/link inline-flex items-center gap-1 min-w-0 text-[12.5px] text-slate-100 hover:text-cyan-200 underline decoration-cyan-500/0 hover:decoration-cyan-400/50 underline-offset-[3px] transition-colors rounded", FOCUS)}>
                            <span className="truncate">{s.tool}</span>
                            <ExternalLink size={10} aria-hidden="true" className="flex-none text-slate-400 group-hover/link:text-cyan-300" />
                            <span className="sr-only"> (opens {s.tool}'s page for this indicator)</span>
                        </a>
                    ) : (
                        <span className="truncate text-[12.5px] text-slate-100">{s.tool}</span>
                    )}
                </span>
                {/* Narrow panel: the details under the service, aligned with its name */}
                {narrow && <span className="block mt-0.5 pl-[31px]">{detail}</span>}
            </td>
            <td className="pt-[7px] pb-[5px] pr-1 align-top text-[12px] leading-[18px] font-medium whitespace-nowrap">
                {s.result === 'no_answer'
                    ? <NoAnswer id={`ti-err-${ioc}-${s.tool}`.replace(/[^A-Za-z0-9-]/g, '_')} tool={s.tool} error={s.error} />
                    : <span className={look.tone}>{look.label}</span>}
            </td>
            {!narrow && <td className="pt-[7px] pb-[5px] pr-1 align-top">{detail}</td>}
        </tr>
    );
};

export const ThreatIntelSummary = ({ items, triage, alertId, copied, copy }: {
    items: Row[]; triage: TriageDecision[]; alertId?: string | null; copied: string | null; copy: (k: string, t: string) => void;
}) => {
    const { token } = useSocAuth();
    const [ref, narrow] = useNarrow(620);
    const cols = narrow ? 2 : 3;
    const [all, setAll] = useState(false);
    const [showSkipped, setShowSkipped] = useState(false);
    // Fresh answers from "Check again" / "Check anyway", by indicator, over what the scan stored
    const [fresh, setFresh] = useState<Record<string, Row>>({});
    const [busy, setBusy] = useState<string | null>(null);
    const [errors, setErrors] = useState<Record<string, string>>({});

    const rows: Row[] = [
        ...Object.values(fresh).filter(f => !items.some(i => i.ioc === f.ioc)),
        ...items.map(i => fresh[i.ioc] || i),
    ];
    const skipped = triage.filter(d => d.decision === 'skip' && !fresh[d.ioc]);
    if (rows.length === 0 && skipped.length === 0) return null;
    const shown = all ? rows : rows.slice(0, SHOWN);
    const flagged = rows.filter(r => FLAGGED.has(r.level)).length;
    const headline = rows.length === 0 ? ''
        : flagged === 0 ? (rows.length === 1 ? 'The indicator looked up is not flagged' : `None of the ${rows.length} indicators looked up is flagged`)
        : `${flagged} of ${rows.length} ${rows.length === 1 ? 'indicator' : 'indicators'} flagged`;

    const check = async (ioc: string, type: string) => {
        if (!token) return;
        setBusy(ioc);
        setErrors(e => { const n = { ...e }; delete n[ioc]; return n; });
        try {
            const summary = await checkIndicator(token, ioc, type, alertId);
            setFresh(f => ({ ...f, [ioc]: summary }));
        } catch (err) {
            setErrors(e => ({ ...e, [ioc]: err instanceof Error ? err.message : 'The lookup failed.' }));
        } finally {
            setBusy(null);
        }
    };

    return (
        <section ref={ref} aria-labelledby="ti-heading" className="rounded-xl border border-cyan-500/25 bg-slate-950/30 px-4 pt-3.5 pb-3">
            <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                <h3 id="ti-heading" className="text-[13px] font-semibold text-slate-100">Threat intelligence</h3>
                {headline && <span className="text-[11.5px] text-slate-400">{headline}</span>}
            </div>
            {rows.length === 0 && <p className="mt-2 text-[12px] text-slate-400">No indicator in this alert was worth a lookup.</p>}

            {rows.length > 0 && (
                <table className="mt-2 w-full table-fixed border-collapse text-left">
                    <caption className="sr-only">Each indicator, then what each threat-intelligence service said about it</caption>
                    {narrow ? (
                        <colgroup><col /><col className="w-[124px]" /></colgroup>
                    ) : (
                        <colgroup><col className="w-[210px]" /><col className="w-[150px]" /><col /></colgroup>
                    )}
                    <thead className="sr-only">
                        <tr><th scope="col">Service</th><th scope="col">Result</th>{!narrow && <th scope="col">Details</th>}</tr>
                    </thead>
                    {shown.map(s => {
                        const look = INTEL_LOOK[s.level] || INTEL_LOOK.unknown;
                        const id = `intel-${s.ioc}`;
                        const isBusy = busy === s.ioc;
                        const kind = iocKind(s.type);
                        const sources = s.sources || [];
                        const meta = s.checked ? `Checked ${when(s.checked.at)} by ${s.checked.by}`
                            : s.from_store ? `From the check of ${when(s.from_store.checked_at)}, kept because it was flagged` : '';
                        return (
                            <tbody key={s.ioc} className="border-t border-white/[0.06] first-of-type:border-t-0">
                                <tr>
                                    <th scope="rowgroup" colSpan={cols} className="pt-3 pb-1.5 font-normal text-left">
                                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                                            <button onClick={() => copy(id, s.ioc)} title={`${s.ioc} (click to copy)`}
                                                className={cn("group inline-flex items-center gap-1.5 min-w-0 max-w-full text-left font-mono text-[12.5px] font-medium text-white hover:text-cyan-200 rounded", FOCUS)}>
                                                <span className="truncate" translate="no">{s.ioc}</span>
                                                {copied === id
                                                    ? <Check size={12} className="flex-none text-emerald-400" />
                                                    : <Copy size={12} className="flex-none text-slate-400 opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100" />}
                                            </button>
                                            {kind && <span className="text-[11.5px] text-slate-400">{kind}</span>}
                                            <span className={PILL} title={look.hint}>
                                                <span aria-hidden="true" className={cn("w-1.5 h-1.5 rounded-full mr-1.5", look.dot)} />
                                                {look.label}
                                            </span>
                                            {s.stale && <span className="text-[11.5px] text-slate-400">Bad reports are old, so they weigh less</span>}
                                            {(meta || s.from_store || s.checked) && (
                                                <span className="ml-auto flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px]">
                                                    {meta && <span className="text-slate-400">{meta}</span>}
                                                    <button onClick={() => check(s.ioc, s.type)} disabled={isBusy}
                                                        title="Ask the threat-intelligence services again now; the answers replace the stored ones"
                                                        className={cn("inline-flex items-center gap-1 font-semibold text-cyan-300 hover:text-cyan-200 disabled:text-slate-400 rounded", FOCUS)}>
                                                        {isBusy ? <Loader2 size={12} className="animate-spin" /> : <RotateCcw size={12} />}
                                                        {isBusy ? 'Checking…' : 'Check again'}
                                                    </button>
                                                </span>
                                            )}
                                        </div>
                                        {errors[s.ioc] && <p className="mt-1 text-[11.5px] text-slate-400">{errors[s.ioc]}</p>}
                                    </th>
                                </tr>
                                {sources.length > 0 ? sources.map(src => <SourceRow key={src.tool} ioc={s.ioc} type={s.type} s={src} narrow={narrow} />) : (
                                    // Alerts analysed before the per-service table: the digest sentence and the links
                                    <tr>
                                        <td colSpan={cols} className="pb-2 pl-3">
                                            <p className="text-[12px] leading-[19px] text-slate-300 max-w-[90ch] [overflow-wrap:anywhere]">{s.text}</p>
                                            {(s.links || []).length > 0 && (
                                                <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px]">
                                                    {(s.links || []).map(l => (
                                                        <a key={l.tool} href={l.url} target="_blank" rel="noopener noreferrer"
                                                            className={cn("inline-flex items-center gap-1 text-cyan-300/90 hover:text-cyan-200 underline decoration-cyan-500/30 underline-offset-2 rounded", FOCUS)}>
                                                            {l.tool}<ExternalLink size={10} aria-hidden="true" />
                                                        </a>
                                                    ))}
                                                </div>
                                            )}
                                        </td>
                                    </tr>
                                )}
                                <tr aria-hidden="true"><td colSpan={cols} className="h-1.5" /></tr>
                            </tbody>
                        );
                    })}
                </table>
            )}
            {rows.length > SHOWN && (
                <button onClick={() => setAll(v => !v)} className={cn("mt-1 text-[11.5px] font-semibold text-cyan-300 hover:text-cyan-200 rounded", FOCUS)}>
                    {all ? 'Show fewer' : `Show all ${rows.length} indicators`}
                </button>
            )}

            {/* Indicators that were not worth a lookup, and why (an analyst can check them anyway) */}
            {skipped.length > 0 && (
                <div className={cn(rows.length > 0 && "mt-1.5 pt-2.5 border-t border-white/[0.06]")}>
                    <button onClick={() => setShowSkipped(v => !v)} aria-expanded={showSkipped}
                        className={cn("inline-flex items-center gap-1.5 text-[12px] text-slate-400 hover:text-slate-200 rounded", FOCUS)}>
                        <ChevronDown size={13} aria-hidden="true" className={cn("transition-transform", !showSkipped && "-rotate-90")} />
                        Not looked up: {skipped.length} {skipped.length === 1 ? 'indicator' : 'indicators'} not worth checking
                    </button>
                    {showSkipped && (
                        <ul className="mt-1.5 flex flex-col">
                            {skipped.map(d => (
                                <li key={d.ioc} className={cn("grid gap-x-4 gap-y-1 items-center py-1.5 pl-3", narrow ? "grid-cols-[minmax(0,1fr)_auto]" : "grid-cols-[minmax(0,210px)_minmax(0,1fr)_auto_auto]")}>
                                    <span className="font-mono text-[12px] text-slate-300 truncate" title={d.ioc} translate="no">{d.ioc}</span>
                                    <span className={cn("text-[12px] leading-[18px] text-slate-400", narrow && "col-span-2 row-start-2")}>
                                        {d.why}
                                        {narrow && <span className="text-slate-400"> ({d.by === 'rule' ? 'built-in rule' : 'decided by AI'})</span>}
                                        {errors[d.ioc] && <span className="block text-slate-400">{errors[d.ioc]}</span>}
                                    </span>
                                    <span className={cn(PILL, narrow && "hidden")}>
                                        <span aria-hidden="true" className={cn("w-1.5 h-1.5 rounded-full mr-1.5", d.by === 'rule' ? "bg-slate-400" : "bg-cyan-400")} />
                                        {d.by === 'rule' ? 'Built-in rule' : 'Decided by AI'}
                                    </span>
                                    <button onClick={() => check(d.ioc, d.type)} disabled={busy === d.ioc}
                                        className={cn("inline-flex items-center gap-1 text-[12px] font-semibold text-cyan-300 hover:text-cyan-200 disabled:text-slate-400 whitespace-nowrap rounded", FOCUS)}>
                                        {busy === d.ioc && <Loader2 size={12} className="animate-spin" />}
                                        {busy === d.ioc ? 'Checking…' : 'Check anyway'}
                                    </button>
                                </li>
                            ))}
                        </ul>
                    )}
                </div>
            )}
        </section>
    );
};
