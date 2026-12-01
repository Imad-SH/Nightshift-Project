/**
 * The Live Alerts filter window: time range (presets, a relative offset or dates), severity, and AI
 * analysis (verdicts and analysis states). Edits a draft; Apply puts it to use. Keyword search is the
 * search bar in the Live Alerts header.
 */
import React from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Filter, X, Clock, CalendarDays, TriangleAlert, Cpu, Check, RotateCcw } from 'lucide-react';
import { cn } from './DashboardLayout';
import { VERDICT_LOOK, type VerdictIcon } from '../utils/aiVerdict';
import { FailedGlyph, RunningGlyph } from './VerdictGlyphs';
import { activeFilterCount, defaultFilter, type FilterState } from '../utils/alertFilter';

type RelativeChange = (typeOrFull: 'd' | 'h' | 'm' | 'full', val: string | { d?: string; h?: string; m?: string }) => void;

const TIME_PRESETS = [
    { label: '1H', hint: 'Last hour', d: '0', h: '1', m: '0' },
    { label: '6H', hint: 'Last 6 hours', d: '0', h: '6', m: '0' },
    { label: '24H', hint: 'Last 24 hours', d: '1', h: '0', m: '0' },
    { label: '7D', hint: 'Last 7 days', d: '7', h: '0', m: '0' },
];

// Severity buttons: the dot and the colour of each band, plain and selected (with a check badge)
const SEVERITIES = [
    { level: 1, name: 'Info', range: 'levels 0 to 3', dot: 'bg-cyan-400', badge: 'bg-cyan-300',
      idle: 'border-cyan-500/35 bg-cyan-500/[0.04] text-cyan-300 hover:border-cyan-400/70',
      on: 'border-cyan-300 bg-cyan-500/[0.16] text-cyan-100 shadow-[0_0_16px_-3px_rgba(34,211,238,0.6)]' },
    { level: 2, name: 'Low', range: 'levels 4 to 6', dot: 'bg-yellow-400', badge: 'bg-yellow-300',
      idle: 'border-yellow-500/35 bg-yellow-500/[0.04] text-yellow-300 hover:border-yellow-400/70',
      on: 'border-yellow-300 bg-yellow-500/[0.16] text-yellow-100 shadow-[0_0_16px_-3px_rgba(250,204,21,0.55)]' },
    { level: 3, name: 'Medium', range: 'levels 7 to 9', dot: 'bg-orange-400', badge: 'bg-orange-300',
      idle: 'border-orange-500/35 bg-orange-500/[0.04] text-orange-300 hover:border-orange-400/70',
      on: 'border-orange-300 bg-orange-500/[0.16] text-orange-100 shadow-[0_0_16px_-3px_rgba(251,146,60,0.6)]' },
    { level: 4, name: 'High', range: 'levels 10 to 12', dot: 'bg-rose-500', badge: 'bg-rose-300',
      idle: 'border-rose-500/35 bg-rose-500/[0.04] text-rose-300 hover:border-rose-400/70',
      on: 'border-rose-300 bg-rose-500/[0.16] text-rose-100 shadow-[0_0_16px_-3px_rgba(251,113,133,0.6)]' },
    { level: 5, name: 'Critical', range: 'levels 13 and above', dot: 'bg-purple-400', badge: 'bg-purple-300',
      idle: 'border-purple-500/35 bg-purple-500/[0.04] text-purple-300 hover:border-purple-400/70',
      on: 'border-purple-300 bg-purple-500/[0.16] text-purple-100 shadow-[0_0_16px_-3px_rgba(192,132,252,0.6)]' },
];

// AI filters, with the icons and colours the alert cards use. The values are the filter's own
type AiOption = { value: string; label: string; icon: VerdictIcon; color: string };
const VERDICTS: AiOption[] = [
    { value: 'malicious', label: 'Malicious', icon: VERDICT_LOOK.malicious.icon, color: VERDICT_LOOK.malicious.text },
    { value: 'suspicious', label: 'Suspicious', icon: VERDICT_LOOK.suspicious.icon, color: VERDICT_LOOK.suspicious.text },
    { value: 'already blocked', label: 'Already blocked', icon: VERDICT_LOOK.blocked.icon, color: VERDICT_LOOK.blocked.text },
    { value: 'false positive', label: 'False positive', icon: VERDICT_LOOK.false_positive.icon, color: VERDICT_LOOK.false_positive.text },
];
const ANALYSIS_STATES: AiOption[] = [
    { value: 'failed', label: 'Failed', icon: FailedGlyph, color: 'text-orange-300' },
    { value: 'pending', label: 'Pending', icon: RunningGlyph, color: 'text-cyan-300' },
];

const Section = ({ icon: Icon, title, children }: { icon: typeof Filter; title: string; children: React.ReactNode }) => (
    <section className="px-3.5 py-2.5 border-t border-cyan-500/10 first:border-t-0">
        <h4 className="flex items-center gap-2 mb-2 text-[10px] font-mono font-bold uppercase tracking-[0.18em] text-slate-100">
            <Icon size={13} strokeWidth={2} className="text-cyan-400 shrink-0" />
            {title}
        </h4>
        {children}
    </section>
);

const SubLabel = ({ children }: { children: React.ReactNode }) => (
    <div className="text-[9px] font-mono font-semibold uppercase tracking-[0.16em] text-slate-500 mb-1">{children}</div>
);

const OptionCard = ({ option, selected, onToggle }: { option: AiOption; selected: boolean; onToggle: () => void }) => {
    const Icon = option.icon;
    return (
        <button
            type="button"
            role="checkbox"
            aria-checked={selected}
            onClick={onToggle}
            className={cn(
                "flex items-center gap-2 h-8 px-2.5 rounded-lg border text-left transition-all",
                selected
                    ? "border-cyan-400/70 bg-cyan-500/[0.12] shadow-[0_0_14px_-5px_rgba(34,211,238,0.7)]"
                    : "border-cyan-500/20 bg-slate-950/40 hover:border-cyan-400/45 hover:bg-cyan-500/[0.05]"
            )}
        >
            <Icon size={14} className={cn("shrink-0", option.color)} />
            <span className={cn("flex-1 min-w-0 truncate text-[9.5px] font-mono font-bold uppercase tracking-[0.08em]", selected ? "text-cyan-50" : "text-slate-300")}>
                {option.label}
            </span>
            <span className={cn("w-3.5 h-3.5 rounded-full border flex items-center justify-center shrink-0 transition-colors", selected ? "bg-cyan-400 border-cyan-300" : "border-slate-500")}>
                {selected && <Check size={9} strokeWidth={3.5} className="text-slate-950" />}
            </span>
        </button>
    );
};

const inputCls = "w-full h-8 bg-slate-950/60 border border-cyan-500/25 rounded-lg px-2.5 text-[11px] text-slate-100 outline-none transition-colors focus:border-cyan-400/70 focus:ring-2 focus:ring-cyan-500/15 placeholder:text-slate-500";

export function AlertFilterPanel({ draft, setDraft, preset, setPreset, onRelativeChange, onApply, onClose }: {
    draft: FilterState;
    setDraft: (f: FilterState) => void;
    /** The time preset chosen (its label), if any */
    preset: string | null;
    setPreset: (p: string | null) => void;
    onRelativeChange: RelativeChange;
    onApply: () => void;
    onClose: () => void;
}) {
    const count = activeFilterCount(draft);
    const hasRelative = !!(draft.relativeDays || draft.relativeHours || draft.relativeMinutes);
    // Custom: a relative offset typed by hand, or dates without a preset
    const [showCustom, setShowCustom] = React.useState(!preset && (hasRelative || !!draft.startDate || !!draft.endDate));
    const customOn = !preset && (showCustom || hasRelative);

    const choosePreset = (p: typeof TIME_PRESETS[number]) => {
        setShowCustom(false);
        if (preset === p.label) {
            setPreset(null);
            setDraft({ ...draft, relativeDays: '', relativeHours: '', relativeMinutes: '', startDate: '', endDate: '' });
        } else {
            onRelativeChange('full', { d: p.d, h: p.h, m: p.m });
            setPreset(p.label);
        }
    };
    const toggleSeverity = (level: number) => setDraft({
        ...draft,
        severities: draft.severities.includes(level) ? draft.severities.filter(s => s !== level) : [...draft.severities, level],
    });
    const toggleAi = (value: string) => setDraft({
        ...draft,
        selectedVerdicts: draft.selectedVerdicts.includes(value) ? draft.selectedVerdicts.filter(v => v !== value) : [...draft.selectedVerdicts, value],
    });
    const resetAll = () => { setDraft(defaultFilter); setPreset(null); setShowCustom(false); };

    return (
        <motion.div
            initial={{ opacity: 0, y: -16 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -16 }}
            transition={{ type: 'spring', damping: 26, stiffness: 340 }}
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Filter configuration"
            className="w-full max-h-full flex flex-col bg-gradient-to-b from-[#0a2230] to-[#061620] border-x border-b border-cyan-400/40 rounded-b-2xl shadow-[0_24px_60px_rgba(0,0,0,0.6)] overflow-hidden"
        >
            {/* Header: title, how many filters are set, close */}
            <div className="flex-none flex items-center justify-between gap-3 h-11 px-3.5 border-b border-cyan-500/20">
                <div className="flex items-center gap-2.5 min-w-0">
                    <Filter size={14} strokeWidth={2} className="text-cyan-400 shrink-0" />
                    <h3 className="text-[11px] font-mono font-bold uppercase tracking-[0.18em] text-slate-50 truncate">Filter configuration</h3>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                    <button onClick={onClose} title="Close" aria-label="Close" className="p-1.5 rounded-md text-slate-400 hover:text-cyan-300 hover:bg-white/5 transition-colors">
                        <X size={15} />
                    </button>
                </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto cyber-scrollbar">
                {/* Time range: presets, or Custom (a relative offset); dates either way */}
                <Section icon={Clock} title="Time range">
                    <div className="grid grid-cols-5 gap-1">
                        {TIME_PRESETS.map(p => {
                            const on = preset === p.label;
                            return (
                                <button
                                    key={p.label}
                                    type="button"
                                    aria-pressed={on}
                                    title={p.hint}
                                    onClick={() => choosePreset(p)}
                                    className={cn(
                                        "h-7 min-w-0 rounded-md border inline-flex items-center justify-center gap-1 text-[9.5px] font-mono font-bold tracking-wide transition-all",
                                        on ? "border-cyan-400/80 bg-cyan-500/15 text-cyan-50 shadow-[0_0_14px_-4px_rgba(34,211,238,0.7)]" : "border-cyan-500/20 text-slate-300 hover:border-cyan-400/50 hover:text-cyan-100"
                                    )}
                                >
                                    <CalendarDays size={11} className={cn("shrink-0", on ? "text-cyan-300" : "text-slate-500")} />
                                    {p.label}
                                </button>
                            );
                        })}
                        <button
                            type="button"
                            aria-pressed={customOn}
                            title="A relative offset or dates of your own"
                            onClick={() => { setPreset(null); setShowCustom(!customOn); }}
                            className={cn(
                                "h-7 min-w-0 rounded-md border inline-flex items-center justify-center gap-1 text-[9.5px] font-mono font-bold tracking-wide transition-all",
                                customOn ? "border-cyan-400/80 bg-cyan-500/15 text-cyan-50 shadow-[0_0_14px_-4px_rgba(34,211,238,0.7)]" : "border-cyan-500/20 text-slate-300 hover:border-cyan-400/50 hover:text-cyan-100"
                            )}
                        >
                            <CalendarDays size={11} className={cn("shrink-0", customOn ? "text-cyan-300" : "text-slate-500")} />
                            CUSTOM
                        </button>
                    </div>

                    <AnimatePresence initial={false}>
                        {customOn && (
                            <motion.div initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }} className="overflow-hidden">
                                <div className="mt-2 flex items-center gap-2">
                                    <span className="text-[11px] text-slate-400 shrink-0">Last</span>
                                    {([['d', 'days', draft.relativeDays], ['h', 'hours', draft.relativeHours], ['m', 'minutes', draft.relativeMinutes]] as const).map(([unit, word, value]) => (
                                        <label key={unit} className="flex items-center gap-1.5 flex-1 min-w-0">
                                            <input
                                                type="number"
                                                min={0}
                                                inputMode="numeric"
                                                value={value || ''}
                                                onChange={(e) => { onRelativeChange(unit, e.target.value); setPreset(null); }}
                                                placeholder="0"
                                                aria-label={word}
                                                className={cn(inputCls, "h-7 px-2 text-center font-mono [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none")}
                                            />
                                            <span className="text-[11px] text-slate-500 shrink-0">{word}</span>
                                        </label>
                                    ))}
                                </div>
                            </motion.div>
                        )}
                    </AnimatePresence>

                    <div className="mt-2 grid grid-cols-2 gap-2">
                        {([['startDate', 'Start date'], ['endDate', 'End date']] as const).map(([key, label]) => (
                            <label key={key} className="block min-w-0">
                                <span className="block mb-1 text-[9px] font-mono font-semibold uppercase tracking-[0.16em] text-slate-500">{label}</span>
                                <input
                                    type="datetime-local"
                                    value={draft[key] || ''}
                                    onChange={(e) => { setDraft({ ...draft, [key]: e.target.value, relativeDays: '', relativeHours: '', relativeMinutes: '' }); setPreset(null); }}
                                    className={cn(inputCls, "h-7 px-2 font-mono text-[10.5px] [color-scheme:dark]")}
                                />
                            </label>
                        ))}
                    </div>
                </Section>

                {/* Severity */}
                <Section icon={TriangleAlert} title="Alert severity">
                    <div className="grid grid-cols-5 gap-1 pt-1 pr-1">
                        {SEVERITIES.map(s => {
                            const on = draft.severities.includes(s.level);
                            return (
                                <button
                                    key={s.level}
                                    type="button"
                                    role="checkbox"
                                    aria-checked={on}
                                    title={`${s.name}: ${s.range}`}
                                    onClick={() => toggleSeverity(s.level)}
                                    className={cn(
                                        "relative h-7 min-w-0 px-1 rounded-md border inline-flex items-center justify-center gap-1 text-[9px] font-mono font-bold uppercase transition-all",
                                        on ? s.on : s.idle
                                    )}
                                >
                                    <span className={cn("w-1.5 h-1.5 rounded-full shrink-0", s.dot)} />
                                    <span className="truncate">{s.name}</span>
                                    {on && (
                                        <span className={cn("absolute -top-1 -right-1 w-3.5 h-3.5 rounded-full flex items-center justify-center ring-2 ring-[#0a2230]", s.badge)}>
                                            <Check size={9} strokeWidth={3.5} className="text-slate-950" />
                                        </span>
                                    )}
                                </button>
                            );
                        })}
                    </div>
                </Section>

                {/* AI analysis: only analysed alerts, then which verdicts or analysis states */}
                <Section icon={Cpu} title="AI analysis">
                    <div className="flex items-center justify-between gap-3">
                        <span className="text-[11px] text-slate-400">AI-analyzed alerts only</span>
                        <button
                            type="button"
                            role="switch"
                            aria-checked={draft.showOnlyAnalyzed}
                            aria-label="AI-analyzed alerts only"
                            onClick={() => setDraft({ ...draft, showOnlyAnalyzed: !draft.showOnlyAnalyzed })}
                            className={cn(
                                "relative w-8 h-[18px] rounded-full border transition-colors shrink-0",
                                draft.showOnlyAnalyzed ? "bg-cyan-500/30 border-cyan-400 shadow-[0_0_12px_-2px_rgba(34,211,238,0.6)]" : "bg-slate-950/60 border-slate-600"
                            )}
                        >
                            <span className={cn("absolute top-px left-px w-3.5 h-3.5 rounded-full transition-transform", draft.showOnlyAnalyzed ? "translate-x-3.5 bg-cyan-200" : "bg-slate-500")} />
                        </button>
                    </div>

                    <AnimatePresence initial={false}>
                        {draft.showOnlyAnalyzed && (
                            <motion.div initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }} className="overflow-hidden">
                                <div className="pt-2">
                                    <SubLabel>Verdict</SubLabel>
                                    <div className="grid grid-cols-2 gap-1.5">
                                        {VERDICTS.map(o => <OptionCard key={o.value} option={o} selected={draft.selectedVerdicts.includes(o.value)} onToggle={() => toggleAi(o.value)} />)}
                                    </div>
                                    <div className="mt-2">
                                        <SubLabel>Analysis</SubLabel>
                                        <div className="grid grid-cols-2 gap-1.5">
                                            {ANALYSIS_STATES.map(o => <OptionCard key={o.value} option={o} selected={draft.selectedVerdicts.includes(o.value)} onToggle={() => toggleAi(o.value)} />)}
                                        </div>
                                    </div>
                                    <p className="mt-1.5 text-[10px] text-slate-500">None selected: every analyzed alert.</p>
                                </div>
                            </motion.div>
                        )}
                    </AnimatePresence>
                </Section>
            </div>

            {/* Footer: clear the form, or apply it */}
            <div className="flex-none flex items-center gap-2 px-3.5 py-2 border-t border-cyan-500/20 bg-slate-950/40">
                <button
                    type="button"
                    onClick={resetAll}
                    className="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-lg text-[10px] font-mono font-bold uppercase tracking-[0.12em] text-cyan-300 hover:bg-cyan-500/10 transition-colors"
                >
                    <RotateCcw size={12} />
                    Reset all
                </button>
                <button
                    type="button"
                    onClick={onApply}
                    className="flex-1 inline-flex items-center justify-center gap-1.5 h-8 rounded-lg border border-cyan-400/60 bg-cyan-500/20 text-cyan-50 text-[10px] font-mono font-bold uppercase tracking-[0.14em] transition-all hover:bg-cyan-500/30 hover:border-cyan-300 shadow-[0_0_20px_-6px_rgba(34,211,238,0.7)] active:scale-[0.99]"
                >
                    <Filter size={12} />
                    Apply filters{count > 0 ? ` (${count})` : ''}
                </button>
            </div>
        </motion.div>
    );
}
