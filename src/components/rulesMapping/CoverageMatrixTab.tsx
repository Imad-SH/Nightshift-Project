import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { ChevronDown, ChevronRight, Maximize2, Minimize2, Search, X } from 'lucide-react';
import { cn } from '../DashboardLayout';
import { coverageIndex } from '../../utils/rulesMapping';
import type { CellCoverage, MappedRule, MatrixTactic, MatrixTechnique } from '../../utils/rulesMapping';

const EMPTY: CellCoverage = { accepted: [], pending: [] };

/** The cell's coverage in words, so it never rests on colour alone (and needs no legend). */
const coverText = (c: CellCoverage) => c.accepted.length ? `${c.accepted.length} rule${c.accepted.length === 1 ? '' : 's'}` : c.pending.length ? 'AI suggestion to review' : '';

/** One colour for a covered cell, whatever the number of rules; dashed amber when only AI suggestions do. */
const tone = (c: CellCoverage) => {
    if (c.accepted.length) return 'bg-cyan-500/20 border-cyan-400/50 text-white';
    if (c.pending.length) return 'border-dashed border-amber-400/60 bg-amber-500/[0.05] text-amber-100';
    return 'bg-slate-900/35 border-slate-500/15 text-slate-300';
};

/** The smallest the matrix gets, so a short window still shows a useful part of it. */
const MIN_HEIGHT = 460;
/** Room kept above the tabs when the matrix is brought into view. */
const TOP_GAP = 12;

/** The nearest ancestor that scrolls vertically: the panel the rule set sits in. */
const scrollParent = (el: HTMLElement | null): HTMLElement | null => {
    for (let p = el?.parentElement ?? null; p; p = p.parentElement) {
        const overflow = getComputedStyle(p).overflowY;
        if (overflow === 'auto' || overflow === 'scroll') return p;
    }
    return null;
};

type Selected = { tactic: MatrixTactic; tech: MatrixTechnique; sub?: MatrixTechnique };

/**
 * The ATT&CK matrix of the rule set: tactics as columns, techniques as cells, coloured when a rule covers
 * them. In the page it takes the panel's full height below the tabs (and scrolls there when opened);
 * "Expand" shows it over the whole window. A search and a "Covered only" switch narrow the cells.
 */
export const CoverageMatrixTab = ({ matrix, rules, setName, anchorId, onOpenRule }: {
    matrix: MatrixTactic[];
    rules: MappedRule[];
    /** The rule set's name, for the expanded view's title */
    setName: string;
    /** The id of an element just above the matrix (the tab); the matrix fills the panel below it */
    anchorId: string;
    onOpenRule: (key: string) => void;
}) => {
    const cells = useMemo(() => coverageIndex(rules), [rules]);
    // Sub-technique lists the analyst opened, or closed where a search or "Covered only" opens them
    const [toggled, setToggled] = useState<Set<string>>(new Set());
    const [selected, setSelected] = useState<Selected | null>(null);
    const [query, setQuery] = useState('');
    const [coveredOnly, setCoveredOnly] = useState(false);
    const [expandedView, setExpandedView] = useState(false);
    const [height, setHeight] = useState(640);
    const box = useRef<HTMLDivElement>(null);
    const expandButton = useRef<HTMLButtonElement>(null);
    const closeButton = useRef<HTMLButtonElement>(null);
    const cell = (tactic: string, code: string) => cells.get(`${tactic}|${code}`) ?? EMPTY;
    const touched = (tactic: string, code: string) => { const c = cell(tactic, code); return c.accepted.length + c.pending.length > 0; };

    const toggle = (key: string) => setToggled(prev => {
        const next = new Set(prev);
        if (next.has(key)) next.delete(key); else next.add(key);
        return next;
    });

    // In the page: as tall as the panel below the tabs, and brought into view when it does not fit
    useLayoutEffect(() => {
        if (expandedView) return;
        const el = box.current;
        const scroller = scrollParent(el);
        if (!el || !scroller) return;
        const anchor = () => document.getElementById(anchorId)?.parentElement ?? el;
        const measure = () => {
            const offset = el.getBoundingClientRect().top - anchor().getBoundingClientRect().top;
            const padding = parseFloat(getComputedStyle(scroller).paddingBottom) || 0;
            setHeight(Math.max(MIN_HEIGHT, Math.floor(scroller.clientHeight - offset - padding - TOP_GAP)));
        };
        measure();
        const observer = new ResizeObserver(measure);
        observer.observe(scroller);
        return () => observer.disconnect();
    }, [anchorId, expandedView]);

    useEffect(() => {
        const el = box.current;
        const scroller = scrollParent(el);
        if (!el || !scroller) return;
        const frame = requestAnimationFrame(() => {
            const view = scroller.getBoundingClientRect();
            if (el.getBoundingClientRect().bottom <= view.bottom + 1) return;
            const anchorTop = (document.getElementById(anchorId)?.parentElement ?? el).getBoundingClientRect().top;
            const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
            scroller.scrollTo({ top: scroller.scrollTop + anchorTop - view.top - TOP_GAP, behavior: smooth ? 'smooth' : 'auto' });
        });
        return () => cancelAnimationFrame(frame);
        // Once, when the tab opens
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    // The full view: focus goes in, Escape closes it, and focus comes back to the button that opened it
    const closeExpanded = () => { setExpandedView(false); requestAnimationFrame(() => expandButton.current?.focus()); };
    useEffect(() => {
        if (!expandedView) return;
        closeButton.current?.focus();
        const onKey = (e: KeyboardEvent) => {
            if (e.key !== 'Escape' || e.defaultPrevented) return;
            setExpandedView(false);
            requestAnimationFrame(() => expandButton.current?.focus());
        };
        document.addEventListener('keydown', onKey);
        return () => document.removeEventListener('keydown', onKey);
    }, [expandedView]);
    // Tab stays inside the full view while it is open
    const trapFocus = (e: React.KeyboardEvent<HTMLDivElement>) => {
        if (e.key !== 'Tab') return;
        const focusable = [...e.currentTarget.querySelectorAll<HTMLElement>('button:not([disabled]), input, [tabindex="0"]')];
        if (!focusable.length) return;
        const first = focusable[0], last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };

    const q = query.trim().toLowerCase();
    const matches = (t: MatrixTechnique) => t.name.toLowerCase().includes(q) || t.t_code.toLowerCase().includes(q);

    // What each column shows once the search and "Covered only" apply
    const columns = useMemo(() => matrix.map(tactic => {
        const covered = tactic.techniques.filter(t => cell(tactic.id, t.t_code).accepted.length ||
            (t.subtechniques ?? []).some(s => cell(tactic.id, s.t_code).accepted.length)).length;
        const techniques = tactic.techniques.flatMap(tech => {
            const subs = tech.subtechniques ?? [];
            const techMatch = !q || matches(tech);
            const shownSubs = subs.filter(s => (!coveredOnly || touched(tactic.id, s.t_code)) && (techMatch || matches(s)));
            const visible = (!coveredOnly || touched(tactic.id, tech.t_code) || shownSubs.length > 0) && (techMatch || shownSubs.length > 0);
            if (!visible) return [];
            // A search that only finds sub-techniques, or "Covered only", opens the list on what it found
            const forced = shownSubs.length > 0 && ((!!q && !techMatch) || coveredOnly);
            return [{ tech, subs: shownSubs, allSubs: subs, forced }];
        });
        return { tactic, covered, techniques };
    // A search shows only the tactics it found something in; "Covered only" keeps every tactic, gaps included
    }).filter(c => !q || c.techniques.length > 0),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [matrix, cells, q, coveredOnly]);
    const shown = columns.reduce((n, c) => n + c.techniques.length, 0);
    const coveredTotal = useMemo(() => {
        const codes = new Set<string>();
        for (const tactic of matrix) for (const t of tactic.techniques) {
            if (cell(tactic.id, t.t_code).accepted.length || (t.subtechniques ?? []).some(s => cell(tactic.id, s.t_code).accepted.length)) codes.add(t.t_code);
        }
        return codes.size;
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [matrix, cells]);

    const chosen = selected ? cell(selected.tactic.id, (selected.sub ?? selected.tech).t_code) : null;

    const toolbar = (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
            <label className="relative w-full sm:w-[300px]">
                <span className="sr-only">Find a technique</span>
                <Search size={15} aria-hidden="true" className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400 pointer-events-none" />
                <input type="search" value={query} onChange={e => setQuery(e.target.value)} name="technique-search" autoComplete="off" spellCheck={false}
                    onKeyDown={e => { if (e.key === 'Escape' && query) { e.preventDefault(); setQuery(''); } }}
                    placeholder="Find a technique, such as Brute Force or T1110…"
                    className="w-full h-9 pl-9 pr-3 rounded-[10px] bg-slate-950/40 border border-cyan-500/25 text-[13px] text-white placeholder:text-slate-400 focus:outline-none focus:border-cyan-400/70 focus-visible:ring-2 focus-visible:ring-cyan-300/40" />
            </label>
            <div role="group" aria-label="Techniques to show" className="inline-flex h-9 p-0.5 rounded-[10px] border border-cyan-500/20 bg-slate-950/30">
                {([[false, 'All techniques'], [true, 'Covered only']] as const).map(([value, label]) => (
                    <button key={label} type="button" aria-pressed={coveredOnly === value} onClick={() => setCoveredOnly(value)}
                        className={cn('px-3 rounded-lg text-[13px] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                            coveredOnly === value ? 'bg-cyan-500/15 text-white font-medium' : 'text-slate-400 hover:text-slate-100')}>
                        {label}
                    </button>
                ))}
            </div>
            <span className="text-[13px] text-slate-400 tabular-nums">
                {coveredTotal.toLocaleString()} {coveredTotal === 1 ? 'technique' : 'techniques'} covered
            </span>
            <span className="flex-1" />
            {expandedView ? (
                <button ref={closeButton} type="button" onClick={closeExpanded}
                    className="h-9 px-3.5 rounded-[10px] border border-slate-500/40 text-[13px] font-medium text-slate-200 hover:border-slate-300/60 hover:text-white inline-flex items-center gap-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                    <Minimize2 size={15} aria-hidden="true" /> Close full view
                </button>
            ) : (
                <button ref={expandButton} type="button" onClick={() => setExpandedView(true)}
                    className="h-9 px-3.5 rounded-[10px] border border-cyan-400/50 text-[13px] font-medium text-cyan-200 hover:bg-cyan-500/15 hover:text-white inline-flex items-center gap-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                    <Maximize2 size={15} aria-hidden="true" /> Full view
                </button>
            )}
        </div>
    );

    const grid = (
        <div className="flex-1 flex gap-3 min-h-0">
            <div className="flex-1 min-w-0 overflow-auto overscroll-contain cyber-scrollbar rounded-xl border border-cyan-500/15 bg-slate-950/20 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70"
                tabIndex={0} role="region" aria-label="ATT&CK coverage matrix: tactics as columns, techniques as cells">
                {shown === 0 ? (
                    <div className="h-full flex flex-col items-center justify-center gap-3 px-6 text-center">
                        <p className="text-[14px] text-slate-200">
                            {q ? <>No technique matches “{query.trim()}”{coveredOnly ? ' among the covered ones' : ''}.</> : 'No technique is covered yet.'}
                        </p>
                        <p className="text-[13px] text-slate-400 max-w-[52ch]">
                            {q ? 'Check the spelling, or search by ID, such as T1110.' : 'Accept AI suggestions or add techniques to the rules, and they will show here.'}
                        </p>
                        <div className="flex gap-2">
                            {q && <button type="button" onClick={() => setQuery('')} className="h-8 px-3 rounded-lg border border-cyan-500/35 text-cyan-200 text-[13px] hover:bg-cyan-500/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">Clear the search</button>}
                            {coveredOnly && <button type="button" onClick={() => setCoveredOnly(false)} className="h-8 px-3 rounded-lg border border-cyan-500/35 text-cyan-200 text-[13px] hover:bg-cyan-500/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">Show all techniques</button>}
                        </div>
                    </div>
                ) : (
                <div className="flex w-max min-w-full">
                    {columns.map(({ tactic, covered, techniques }) => {
                        const share = tactic.techniques.length ? covered / tactic.techniques.length : 0;
                        return (
                            <div key={tactic.id} className="w-[208px] shrink-0 border-r border-cyan-500/10 last:border-r-0">
                                <div className="sticky top-0 z-10 px-3 pt-2.5 pb-2 bg-slate-900/95 backdrop-blur border-b border-cyan-500/25">
                                    <div className="text-[13px] font-semibold text-cyan-200 leading-tight">{tactic.name}</div>
                                    <div className="mt-1 text-[12px] text-slate-400 tabular-nums">{covered} of {tactic.techniques.length} covered</div>
                                    <div className="mt-1.5 h-1 rounded-full bg-slate-700/50 overflow-hidden" aria-hidden="true">
                                        <div className="h-full rounded-full bg-cyan-400" style={{ width: `${Math.round(share * 100)}%` }} />
                                    </div>
                                </div>
                                <div className="p-2 flex flex-col gap-1.5">
                                    {techniques.length === 0 && (
                                        <p className="px-1.5 py-2 text-[12px] text-slate-400">Nothing covered in this tactic</p>
                                    )}
                                    {techniques.map(({ tech, subs, allSubs, forced }) => {
                                        // Per view: what was opened while searching does not carry over to the full list
                                        const key = `${coveredOnly ? 1 : 0}:${q}#${tactic.id}-${tech.t_code}`;
                                        const open = forced ? !toggled.has(key) : toggled.has(key);
                                        const subCovered = allSubs.filter(s => cell(tactic.id, s.t_code).accepted.length).length;
                                        const isSel = selected?.tactic.id === tactic.id && selected.tech.t_code === tech.t_code && !selected.sub;
                                        return (
                                            <div key={tech.t_code} className="flex flex-col gap-1">
                                                <div className={cn('rounded-lg border text-[12px] leading-snug flex', tone(cell(tactic.id, tech.t_code)), isSel && 'ring-2 ring-white/80')}>
                                                    <button type="button" onClick={() => setSelected({ tactic, tech })}
                                                        className="flex-1 min-w-0 text-left px-2 py-1.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 rounded-lg">
                                                        <span className="block">{tech.name}</span>
                                                        <span className="mt-0.5 flex flex-wrap gap-x-2 text-[12px]">
                                                            <span translate="no" className="font-mono">{tech.t_code}</span>
                                                            {coverText(cell(tactic.id, tech.t_code)) && <span>{coverText(cell(tactic.id, tech.t_code))}</span>}
                                                            {subCovered > 0 && <span>{subCovered} sub covered</span>}
                                                        </span>
                                                    </button>
                                                    {subs.length > 0 && (
                                                        <button type="button" onClick={() => toggle(key)} aria-expanded={open}
                                                            aria-label={`${open ? 'Hide' : 'Show'} the sub-techniques of ${tech.name}`}
                                                            className="px-1.5 self-stretch flex items-center rounded-r-lg hover:bg-white/5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                                                            {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                                                        </button>
                                                    )}
                                                </div>
                                                {open && subs.length > 0 && (
                                                    <div className="ml-2.5 pl-2 border-l border-slate-500/25 flex flex-col gap-1">
                                                        {subs.map(sub => {
                                                            const isSubSel = selected?.sub?.t_code === sub.t_code && selected.tactic.id === tactic.id;
                                                            return (
                                                                <button key={sub.t_code} type="button" onClick={() => setSelected({ tactic, tech, sub })}
                                                                    className={cn('text-left rounded-md border px-2 py-1 text-[12px] leading-snug focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                                                                        tone(cell(tactic.id, sub.t_code)), isSubSel && 'ring-2 ring-white/80')}>
                                                                    <span className="block">{sub.name}</span>
                                                                    <span className="flex flex-wrap gap-x-2"><span translate="no" className="font-mono">{sub.t_code}</span>{coverText(cell(tactic.id, sub.t_code)) && <span>{coverText(cell(tactic.id, sub.t_code))}</span>}</span>
                                                                </button>
                                                            );
                                                        })}
                                                    </div>
                                                )}
                                            </div>
                                        );
                                    })}
                                </div>
                            </div>
                        );
                    })}
                </div>
                )}
            </div>

            {selected && chosen && (
                <aside className="w-[320px] shrink-0 rounded-xl border border-cyan-500/20 bg-slate-950/35 p-4 flex flex-col gap-3 overflow-y-auto overscroll-contain cyber-scrollbar"
                    aria-label="Rules covering the selected technique">
                    <div className="flex items-start gap-2">
                        <div className="flex-1 min-w-0">
                            <h3 className="text-[16px] font-semibold text-white leading-snug">{(selected.sub ?? selected.tech).name}</h3>
                            <div className="mt-1 text-[13px] text-slate-400"><span className="font-mono text-cyan-300">{(selected.sub ?? selected.tech).t_code}</span> in {selected.tactic.name}</div>
                        </div>
                        <button type="button" onClick={() => setSelected(null)} aria-label="Close"
                            className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-white/5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                            <X size={15} />
                        </button>
                    </div>
                    <p className="text-[13px] text-slate-300">
                        {chosen.accepted.length === 0 ? 'No rule covers it yet.' : `${chosen.accepted.length} rule${chosen.accepted.length === 1 ? ' covers' : 's cover'} it.`}
                    </p>
                    {[...chosen.accepted.map(r => [r, false] as const), ...chosen.pending.map(r => [r, true] as const)].map(([r, isPending]) => (
                        <button key={`${r.key}-${isPending}`} type="button" onClick={() => { setExpandedView(false); onOpenRule(r.key); }}
                            className={cn('text-left rounded-lg border px-3 py-2 flex flex-col gap-0.5 hover:border-cyan-300/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                                isPending ? 'border-dashed border-amber-400/50' : 'border-cyan-500/15 bg-slate-900/30')}>
                            {r.rule_id && <span className="font-mono text-[12px] text-cyan-300">{r.rule_id}</span>}
                            <span className="text-[13px] text-slate-100 [overflow-wrap:anywhere]">{r.name}</span>
                            {isPending && <span className="text-[12px] text-amber-200">AI suggestion to review</span>}
                        </button>
                    ))}
                </aside>
            )}
        </div>
    );

    if (expandedView && typeof document !== 'undefined') {
        return (
            <>
                <p className="text-[14px] text-slate-400 py-6">The coverage matrix is open in full view.</p>
                {createPortal(
                    <div className="fixed inset-0 z-[9999] bg-slate-950/80 backdrop-blur-sm p-3 sm:p-5"
                        onMouseDown={e => { if (e.target === e.currentTarget) closeExpanded(); }}>
                        <div role="dialog" aria-modal="true" aria-labelledby="matrix-full-title" onKeyDown={trapFocus}
                            className="h-full flex flex-col gap-4 rounded-[20px] border border-cyan-500/30 bg-slate-900 bg-gradient-to-br from-slate-800/40 via-cyan-900/10 to-slate-900/40 p-4 sm:p-5 shadow-[0_20px_50px_rgba(0,0,0,0.5)]">
                            <div className="flex flex-col gap-0.5 min-w-0">
                                <h2 id="matrix-full-title" className="text-[18px] font-semibold text-white">Coverage matrix</h2>
                                <p className="text-[13px] text-slate-400 truncate">{setName}</p>
                            </div>
                            {toolbar}
                            {grid}
                        </div>
                    </div>,
                    document.body,
                )}
            </>
        );
    }

    return (
        <div className="flex flex-col gap-3">
            {toolbar}
            <div ref={box} className="flex" style={{ height }}>{grid}</div>
        </div>
    );
};
