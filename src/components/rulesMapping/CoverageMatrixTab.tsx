import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, X } from 'lucide-react';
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
    return 'bg-slate-900/35 border-slate-500/15 text-slate-400';
};

export const CoverageMatrixTab = ({ matrix, rules, onOpenRule }: {
    matrix: MatrixTactic[];
    rules: MappedRule[];
    onOpenRule: (key: string) => void;
}) => {
    const cells = useMemo(() => coverageIndex(rules), [rules]);
    const [expanded, setExpanded] = useState<Set<string>>(new Set());
    const [selected, setSelected] = useState<{ tactic: MatrixTactic; tech: MatrixTechnique; sub?: MatrixTechnique } | null>(null);
    const cell = (tactic: string, code: string) => cells.get(`${tactic}|${code}`) ?? EMPTY;

    const toggle = (key: string) => setExpanded(prev => {
        const next = new Set(prev);
        if (next.has(key)) next.delete(key); else next.add(key);
        return next;
    });

    const chosen = selected ? cell(selected.tactic.id, (selected.sub ?? selected.tech).t_code) : null;

    return (
        // Fills the tab panel exactly (absolute), so the matrix's own scrollbars, horizontal included, stay on screen
        <div className="absolute inset-0 flex flex-col">
            <div className="flex-1 flex gap-3 min-h-0">
                <div className="flex-1 min-w-0 overflow-auto cyber-scrollbar rounded-xl border border-cyan-500/15">
                    <div className="flex w-max min-w-full">
                        {matrix.map(tactic => {
                            const covered = tactic.techniques.filter(t => cell(tactic.id, t.t_code).accepted.length ||
                                (t.subtechniques ?? []).some(s => cell(tactic.id, s.t_code).accepted.length)).length;
                            return (
                                <div key={tactic.id} className="w-[196px] shrink-0 border-r border-cyan-500/10 last:border-r-0">
                                    <div className="sticky top-0 z-10 px-3 py-2.5 bg-slate-900/95 backdrop-blur border-b border-cyan-500/25">
                                        <div className="text-[13px] font-semibold text-cyan-200 leading-tight">{tactic.name}</div>
                                        <div className="mt-0.5 text-[12px] text-slate-400 tabular-nums">{covered} of {tactic.techniques.length} covered</div>
                                    </div>
                                    <div className="p-2 flex flex-col gap-1.5">
                                        {tactic.techniques.map(tech => {
                                            const subs = tech.subtechniques ?? [];
                                            const key = `${tactic.id}-${tech.t_code}`;
                                            const open = expanded.has(key);
                                            const subCovered = subs.filter(s => cell(tactic.id, s.t_code).accepted.length).length;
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
                                                    {open && (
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
                            <button key={`${r.key}-${isPending}`} type="button" onClick={() => onOpenRule(r.key)}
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
        </div>
    );
};
