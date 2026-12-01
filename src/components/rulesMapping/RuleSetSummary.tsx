import { useMemo, useRef, useState } from 'react';
import { ChartBarBig, ChartLine, Check, Copy, ImageDown } from 'lucide-react';
import { cn } from '../DashboardLayout';
import { TacticChart } from './TacticChart';
import { canCopyImage, chartPng } from './tacticChartPng';
import { SOURCE_COLOR, SOURCE_LABEL, accepted, ruleSource } from '../../utils/rulesMapping';
import type { MappedRule, RuleSource, TacticCoverage } from '../../utils/rulesMapping';

export type SourceFilter = 'all' | RuleSource;

type CoverageView = 'chart' | 'list';
const VIEWS: { id: CoverageView; label: string; icon: typeof ChartLine }[] = [
    { id: 'chart', label: 'Rules per tactic', icon: ChartLine },
    { id: 'list', label: 'Techniques covered', icon: ChartBarBig },
];
// The view each analyst last chose (a convenience: the chart when storage is unavailable)
const VIEW_KEY = 'nightshift.rulesMapping.coverageView';
const EXPORT_BUTTON = 'h-8 px-3 rounded-lg border border-cyan-500/35 text-cyan-200 text-[13px] inline-flex items-center gap-1.5 hover:bg-cyan-500/10 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50';

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const pct = (n: number, total: number) => (total ? Math.round((n / total) * 100) : 0);

// Track of the progress bar and the meters: the unmapped remainder, a quiet step of the same teal
const TRACK = 'bg-[#00aba5]/[0.14]';
const TRACK_COLOR = 'rgba(0, 171, 165, 0.14)';

/** A share in whole percent; "<1%" rather than a misleading 0% for a small part that is there. */
const share = (n: number, total: number) => {
    const p = total ? (n / total) * 100 : 0;
    return n > 0 && p < 1 ? '<1%' : `${Math.round(p)}%`;
};

const TIP_WIDTH = 204;

/**
 * The rules split by mapping source, as one thin bar. Pointing at a part (or tapping it) lifts it,
 * dims the others and shows its share: the percentage first, then what it is and the count. The
 * same figures are in the bar's accessible name and on the filter chips below, so nothing rests on
 * hovering.
 */
const SourceBar = ({ parts, total }: {
    parts: { id: string; n: number; label: string; color: string; faint?: boolean }[];
    total: number;
}) => {
    const box = useRef<HTMLDivElement>(null);
    const [active, setActive] = useState<number | null>(null);
    const [boxWidth, setBoxWidth] = useState(0);
    // Each part's start and width, in percent of the bar
    const placed = parts.filter(p => p.n > 0).reduce<(typeof parts[number] & { left: number; width: number })[]>((out, p) => {
        const prev = out[out.length - 1];
        const left = prev ? prev.left + prev.width : 0;
        return [...out, { ...p, left, width: total ? (p.n / total) * 100 : 0 }];
    }, []);
    const tip = active != null ? placed[active] : null;
    const show = (i: number) => { setBoxWidth(box.current?.clientWidth ?? 0); setActive(i); };

    // The tooltip stays inside the bar's width; its pointer stays on the part's centre
    const centre = tip ? ((tip.left + tip.width / 2) / 100) * boxWidth : 0;
    const tipLeft = Math.min(Math.max(0, centre - TIP_WIDTH / 2), Math.max(0, boxWidth - TIP_WIDTH));

    return (
        <div ref={box} className="relative" onMouseLeave={() => setActive(null)}>
            <div role="img" className="flex w-full gap-[2px] -my-2"
                aria-label={`Rules by mapping source: ${placed.map(p => `${p.label}, ${p.n} of ${total} (${share(p.n, total)})`).join('; ')}`}>
                {placed.map((p, i) => (
                    // The hit area is the full 24px height around the 8px bar
                    <span key={p.id} onMouseEnter={() => show(i)} onClick={() => (active === i ? setActive(null) : show(i))}
                        className="h-6 flex items-center" style={{ width: `${p.width}%` }}>
                        <span className={cn('block w-full rounded-full transition-[height,opacity] duration-150 ease-out',
                            active === i ? 'h-3' : 'h-2', active != null && active !== i && 'opacity-40',
                            p.faint && active === i && 'ring-1 ring-inset ring-[#00aba5]/60')}
                            style={{ background: p.color }} />
                    </span>
                ))}
            </div>
            {tip && boxWidth > 0 && (
                <div role="presentation" className="tip-rise pointer-events-none absolute bottom-full mb-2 z-20 rounded-lg border border-cyan-500/30 bg-slate-950/95 px-3 py-2 shadow-[0_10px_28px_rgba(0,0,0,0.5)]"
                    style={{ left: tipLeft, width: TIP_WIDTH }}>
                    <div className="text-[20px] leading-tight font-semibold text-white tabular-nums">{share(tip.n, total)}</div>
                    <div className="mt-1 flex items-center gap-2 text-[13px] text-slate-100">
                        <span aria-hidden="true" className={cn('w-3 h-[3px] rounded-full shrink-0', tip.faint && 'outline outline-1 outline-[#00aba5]/60')}
                            style={{ background: tip.faint ? TRACK_COLOR : tip.color }} />
                        {tip.label}
                    </div>
                    <div className="mt-0.5 text-[12px] text-slate-400 tabular-nums">{tip.n.toLocaleString()} of {total.toLocaleString()} rules</div>
                    {/* The pointer, on the part's centre */}
                    <span aria-hidden="true" className="absolute top-full -mt-[5px] w-2.5 h-2.5 rotate-45 bg-slate-950 border-r border-b border-cyan-500/30"
                        style={{ left: Math.min(Math.max(10, centre - tipLeft), TIP_WIDTH - 10) - 5 }} />
                </div>
            )}
        </div>
    );
};

/**
 * What the rule set adds up to, in words first: how many rules came mapped in the file, how many were
 * mapped here (accepted AI suggestions, techniques added by hand), how many wait for a review, how many
 * are not mapped; then the ATT&CK techniques they cover, per tactic. Every line is also a filter.
 */
export const RuleSetSummary = ({ rules, coverage, techniques, subtechniques, techniqueTotal, source, tactic, onSource, onTactic, setName = 'Rule set' }: {
    rules: MappedRule[];
    coverage: TacticCoverage[];
    techniques: number;
    subtechniques: number;
    techniqueTotal: number;
    source: SourceFilter;
    tactic: string | null;
    onSource: (s: SourceFilter) => void;
    onTactic: (t: string | null) => void;
    /** The exported chart's subtitle and file name */
    setName?: string;
}) => {
    const [view, setView] = useState<CoverageView>(() => {
        try { return localStorage.getItem(VIEW_KEY) === 'list' ? 'list' : 'chart'; } catch { return 'chart'; }
    });
    const choose = (v: CoverageView) => {
        setView(v);
        try { localStorage.setItem(VIEW_KEY, v); } catch { /* storage unavailable: the choice lasts this visit */ }
    };
    const [exporting, setExporting] = useState(false);
    const [notice, setNotice] = useState<string | null>(null);

    // Rules mapped to each tactic (accepted mappings only, as in the coverage and the Excel file)
    const points = useMemo(() => coverage.map(t => ({
        id: t.id, name: t.name, covered: t.covered, total: t.total,
        rules: rules.filter(r => r.mappings.some(m => m.status === 'accepted' && m.tactic === t.id)).length,
    })), [coverage, rules]);
    const anyMapped = points.some(p => p.rules > 0);

    const exportChart = async (how: 'copy' | 'download') => {
        setExporting(true);
        setNotice(null);
        // A report figure: the title says what is plotted, the subtitle which rule set; nothing else
        const heading = { title: 'Detection Rules by MITRE ATT&CK Tactic', subtitle: setName };
        try {
            if (how === 'copy') {
                // The promise goes straight into the clipboard item, so the browser keeps the click's permission
                await navigator.clipboard.write([new ClipboardItem({ 'image/png': chartPng(points, heading) })]);
                setNotice('Copied');
                setTimeout(() => setNotice(n => (n === 'Copied' ? null : n)), 2500);
            } else {
                const url = URL.createObjectURL(await chartPng(points, heading));
                const a = document.createElement('a');
                a.href = url;
                a.download = `${setName.replace(/[\\/:*?"<>|]+/g, '-')} - detection rules by ATT&CK tactic.png`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
            }
        } catch (e) {
            setNotice(how === 'copy'
                ? 'The image could not be copied: this browser refused access to the clipboard. Use Download PNG instead.'
                : `The image could not be created: ${e instanceof Error ? e.message : 'unknown error'}`);
        } finally {
            setExporting(false);
        }
    };

    const counts = useMemo(() => {
        const c = { file: 0, here: 0, review: 0, unmapped: 0, tacticOnly: 0, hereAi: 0 };
        for (const rule of rules) {
            const s = ruleSource(rule);
            c[s] += 1;
            if (s === 'unmapped' && accepted(rule).length) c.tacticOnly += 1;
            if (s === 'here' && rule.mappings.some(m => m.status === 'accepted' && m.origin === 'ai' && m.technique)) c.hereAi += 1;
        }
        return c;
    }, [rules]);
    const total = rules.length;

    // The status in plain sentences
    const sentences = [
        `${plural(total, 'rule')} in this set.`,
        counts.file ? `${counts.file.toLocaleString()} came with ATT&CK techniques in the file.` : 'None came with ATT&CK techniques in the file.',
        counts.here ? `${counts.here.toLocaleString()} ${counts.here === 1 ? 'was' : 'were'} mapped here${counts.hereAi === counts.here ? ' with AI' : counts.hereAi ? ', with AI or by hand' : ' by hand'}.` : '',
        counts.review ? `${counts.review.toLocaleString()} ${counts.review === 1 ? 'has' : 'have'} AI suggestions waiting for your review.` : '',
        counts.unmapped ? `${counts.unmapped.toLocaleString()} ${counts.unmapped === 1 ? 'is' : 'are'} not mapped yet.` : '',
    ].filter(Boolean);

    const segments: { id: Exclude<RuleSource, 'unmapped'>; n: number; label: string }[] = [
        { id: 'file', n: counts.file, label: 'Mapped in the file' },
        { id: 'here', n: counts.here, label: 'Mapped by AI or by you' },
        { id: 'review', n: counts.review, label: 'AI suggestions to review' },
    ];

    const legend: { id: SourceFilter; n: number; label: string; hint?: string; swatch?: string }[] = [
        { id: 'all', n: total, label: 'All rules' },
        { id: 'file', n: counts.file, label: SOURCE_LABEL.file, swatch: SOURCE_COLOR.file },
        ...(counts.here ? [{ id: 'here' as const, n: counts.here, label: SOURCE_LABEL.here, swatch: SOURCE_COLOR.here }] : []),
        ...(counts.review ? [{ id: 'review' as const, n: counts.review, label: SOURCE_LABEL.review, swatch: SOURCE_COLOR.review }] : []),
        { id: 'unmapped', n: counts.unmapped, label: SOURCE_LABEL.unmapped,
          hint: counts.tacticOnly ? `${counts.tacticOnly.toLocaleString()} name only a tactic` : undefined },
    ];

    return (
        <section aria-label="Summary" className="grid grid-cols-1 2xl:grid-cols-[minmax(0,6fr)_minmax(0,7fr)] gap-x-10 gap-y-6 rounded-2xl border border-cyan-500/15 bg-slate-950/25 px-5 py-4">
            <div className="flex flex-col gap-3 min-w-0">
                <h3 className="text-[16px] font-semibold text-white">Rules</h3>
                <p className="text-[14px] text-slate-300 leading-relaxed max-w-[70ch]">{sentences.join(' ')}</p>

                {/* Thin segmented bar: the share of rules per source, the last part what is not mapped yet */}
                <SourceBar total={total} parts={[
                    ...segments.map(s => ({ id: s.id, n: s.n, label: s.label, color: SOURCE_COLOR[s.id] })),
                    { id: 'unmapped', n: counts.unmapped, label: SOURCE_LABEL.unmapped, color: TRACK_COLOR, faint: true },
                ]} />

                {/* Filter chips: each one also names a colour of the bar above, so the chips are its legend */}
                <div className="flex flex-col gap-2">
                    <span id="source-filter-label" className="text-[13px] text-slate-400">Filter the rules</span>
                    <div role="group" aria-labelledby="source-filter-label" className="flex flex-wrap gap-2">
                        {legend.map(item => {
                            const active = source === item.id;
                            const empty = item.n === 0 && item.id !== 'all';
                            const tint = item.swatch ?? '#00aba5';
                            return (
                                <button key={item.id} type="button" aria-pressed={active} disabled={empty}
                                    title={item.hint ? `${item.label}: ${item.n} (${item.hint})` : undefined}
                                    onClick={() => onSource(active && item.id !== 'all' ? 'all' : item.id)}
                                    className={cn('group inline-flex items-center gap-2 h-9 pl-3 pr-1.5 rounded-full border text-[13px] transition-colors',
                                        'focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                                        'disabled:opacity-45 disabled:cursor-not-allowed',
                                        active ? 'text-white' : 'border-slate-500/45 bg-slate-900/40 text-slate-200 enabled:hover:border-slate-300/70 enabled:hover:bg-white/[0.06] enabled:hover:text-white')}
                                    style={active ? { borderColor: tint, background: `${tint}33` } : undefined}>
                                    {active
                                        ? <Check size={14} strokeWidth={2.6} aria-hidden="true" className="shrink-0" style={{ color: item.id === 'all' ? '#e2e8f0' : tint }} />
                                        : item.id === 'all'
                                            ? null
                                            : <span aria-hidden="true" className={cn('w-2.5 h-2.5 rounded-full shrink-0', !item.swatch && cn('border border-[#00aba5]/60', TRACK))}
                                                style={item.swatch ? { background: item.swatch } : undefined} />}
                                    <span className="whitespace-nowrap">{item.label}</span>
                                    <span className={cn('min-w-[26px] h-6 px-2 rounded-full inline-flex items-center justify-center text-[12px] font-semibold tabular-nums',
                                        active ? 'bg-white/15 text-white' : 'bg-white/[0.07] text-slate-200')}>
                                        {item.n.toLocaleString()}
                                    </span>
                                </button>
                            );
                        })}
                    </div>
                    {counts.tacticOnly > 0 && (
                        <span className="text-[12px] text-slate-400">{counts.tacticOnly.toLocaleString()} of the rules not mapped yet name a tactic only.</span>
                    )}
                </div>
            </div>

            <div className="flex flex-col gap-3 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
                    <h3 className="text-[16px] font-semibold text-white">ATT&amp;CK coverage</h3>
                    {/* Two views of the same coverage: the chart first, the bars per tactic on demand */}
                    <div role="group" aria-label="Show the coverage as" className="inline-flex p-0.5 rounded-[10px] border border-cyan-500/20 bg-slate-950/40">
                        {VIEWS.map(v => (
                            <button key={v.id} type="button" aria-pressed={view === v.id} onClick={() => choose(v.id)}
                                className={cn('h-8 px-3 rounded-lg inline-flex items-center gap-1.5 text-[13px] transition-colors',
                                    'focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                                    view === v.id ? 'bg-cyan-500/20 text-white' : 'text-slate-300 hover:text-white hover:bg-white/[0.05]')}>
                                <v.icon size={14} aria-hidden="true" className={view === v.id ? 'text-cyan-300' : 'text-slate-400'} />
                                {v.label}
                            </button>
                        ))}
                    </div>
                </div>
                <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
                    <p className="text-[13px] text-slate-400 leading-relaxed text-pretty max-w-[64ch]">
                        <span className="text-white font-semibold tabular-nums">{techniques}</span> of {techniqueTotal} techniques
                        {subtechniques > 0 && <> and <span className="text-white font-semibold tabular-nums">{subtechniques}</span> sub-techniques</>} are covered.{' '}
                        {view === 'chart'
                            ? 'The line counts the rules mapped to each tactic; a rule with several tactics counts in each. Select a tactic to list its rules.'
                            : 'Each bar is the share of a tactic’s techniques that the mapped rules cover. Select a tactic to list its rules.'}
                    </p>
                    {view === 'chart' && anyMapped && (
                        <div className="flex flex-wrap items-center gap-2">
                            {canCopyImage() && (
                                <button type="button" onClick={() => void exportChart('copy')} disabled={exporting}
                                    className={EXPORT_BUTTON}>
                                    {notice === 'Copied' ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                                    {notice === 'Copied' ? 'Copied' : 'Copy image'}
                                </button>
                            )}
                            <button type="button" onClick={() => void exportChart('download')} disabled={exporting}
                                className={EXPORT_BUTTON}>
                                <ImageDown size={14} aria-hidden="true" />Download PNG
                            </button>
                        </div>
                    )}
                </div>
                <span className="sr-only" aria-live="polite">{notice === 'Copied' ? 'The chart was copied as an image, on a white background.' : notice ?? ''}</span>
                {notice && notice !== 'Copied' && <p role="alert" className="text-[13px] text-amber-200">{notice}</p>}

                {view === 'chart' ? (anyMapped
                    ? <TacticChart points={points} active={tactic} onSelect={onTactic} />
                    : <p className="text-[14px] text-slate-400 py-6">No rule is mapped to a tactic yet, so there is nothing to chart.</p>
                ) : (
                /* Meter list: one row per tactic, in MITRE's order; the bar is the share of its techniques covered */
                <ul className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-x-6 gap-y-0.5 -mx-2">
                    {coverage.map(t => {
                        const active = tactic === t.id;
                        return (
                            <li key={t.id}>
                                <button type="button" onClick={() => onTactic(active ? null : t.id)} aria-pressed={active}
                                    aria-label={`${t.name}: ${t.covered} of ${t.total} techniques covered`}
                                    title={`${t.name} (${t.id}): ${t.covered} of ${t.total} techniques covered (${pct(t.covered, t.total)}%)`}
                                    className={cn('w-full flex flex-col gap-1 px-2 py-1.5 rounded-lg text-left transition-colors',
                                        'focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                                        active ? 'bg-cyan-500/[0.12] ring-1 ring-cyan-400/50' : 'hover:bg-white/[0.05]')}>
                                    {/* The name gets its own line, so long tactic names are never cut; the bar and the
                                        figure share the line below */}
                                    <span className={cn('text-[13px] truncate', t.covered ? 'text-slate-100' : 'text-slate-400')}>{t.name}</span>
                                    <span className="flex items-center gap-3">
                                        <span className={cn('flex-1 h-1 rounded-full overflow-hidden', TRACK)} aria-hidden="true">
                                            <span className="block h-full rounded-full" style={{ width: `${pct(t.covered, t.total)}%`, background: SOURCE_COLOR.file }} />
                                        </span>
                                        <span className="shrink-0 w-[52px] text-right text-[12px] tabular-nums text-slate-400">
                                            <span className={t.covered ? 'text-white font-semibold' : ''}>{t.covered}</span> of {t.total}
                                        </span>
                                    </span>
                                </button>
                            </li>
                        );
                    })}
                </ul>
                )}
            </div>
        </section>
    );
};
