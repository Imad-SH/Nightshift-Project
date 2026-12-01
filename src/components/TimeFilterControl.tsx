import { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence, useReducedMotion } from 'framer-motion';
import { Calendar, ChevronDown, Check } from 'lucide-react';
import {
    format, startOfDay, startOfMonth, endOfMonth, isSameMonth,
    subMinutes, subHours, subDays, subWeeks, subMonths, subYears,
} from 'date-fns';
import { cn } from './DashboardLayout';
import { toLocalInput } from '../utils/timeRange';

// ---- the range the Statistics page shows --------------------------------------------------------
// timeFilter is what the charts and the server understand (TODAY, THIS_MONTH, ALL, or CUSTOM with
// customRange). A "Last N <unit>" choice is a CUSTOM range anchored when it is picked; relativeTime
// remembers it, so the field can say "Last 24 hours" instead of two dates.

export type TimeFilter = 'TODAY' | 'THIS_MONTH' | 'ALL' | 'CUSTOM';
export type TimeUnit = 'm' | 'h' | 'd' | 'w' | 'M' | 'y';
export type RelativeTime = { amount: number; unit: TimeUnit } | null;
type Range = { start: string; end: string };

const UNITS: { id: TimeUnit; short: string; one: string; many: string }[] = [
    { id: 'm', short: 'min', one: 'minute', many: 'minutes' },
    { id: 'h', short: 'hr', one: 'hour', many: 'hours' },
    { id: 'd', short: 'day', one: 'day', many: 'days' },
    { id: 'w', short: 'wk', one: 'week', many: 'weeks' },
    { id: 'M', short: 'mo', one: 'month', many: 'months' },
    { id: 'y', short: 'yr', one: 'year', many: 'years' },
];
const SUBTRACT: Record<TimeUnit, (d: Date, n: number) => Date> = {
    m: subMinutes, h: subHours, d: subDays, w: subWeeks, M: subMonths, y: subYears,
};

// "Commonly used", in the order the panel lists them (two columns)
type Choice = { kind: 'preset'; value: Exclude<TimeFilter, 'CUSTOM'> }
    | { kind: 'relative'; amount: number; unit: TimeUnit }
    | { kind: 'absolute'; start: string; end: string };
const COMMON: Choice[] = [
    { kind: 'preset', value: 'TODAY' },
    { kind: 'relative', amount: 24, unit: 'h' },
    { kind: 'preset', value: 'THIS_MONTH' },
    { kind: 'relative', amount: 7, unit: 'd' },
    { kind: 'relative', amount: 15, unit: 'm' },
    { kind: 'relative', amount: 30, unit: 'd' },
    { kind: 'relative', amount: 1, unit: 'h' },
    { kind: 'relative', amount: 90, unit: 'd' },
    { kind: 'preset', value: 'ALL' },
    { kind: 'relative', amount: 1, unit: 'y' },
];

const RECENT_KEY = 'nightshift.statsRecentRanges';
const MAX_RECENT = 5;

const relativeLabel = (amount: number, unit: TimeUnit) => {
    const u = UNITS.find((x) => x.id === unit)!;
    return amount === 1 ? `Last ${u.one}` : `Last ${amount} ${u.many}`;
};

const PRESET_LABEL: Record<Exclude<TimeFilter, 'CUSTOM'>, string> = { TODAY: 'Today', THIS_MONTH: 'This month', ALL: 'All time' };

/** A date as the field shows it: no year when it is this year. */
const shortDate = (d: Date) => format(d, d.getFullYear() === new Date().getFullYear() ? 'MMM d, HH:mm' : 'MMM d yyyy, HH:mm');

const choiceLabel = (c: Choice) => c.kind === 'preset' ? PRESET_LABEL[c.value]
    : c.kind === 'relative' ? relativeLabel(c.amount, c.unit)
    : `${shortDate(new Date(c.start))} → ${shortDate(new Date(c.end))}`;

const sameChoice = (a: Choice, b: Choice) => choiceLabel(a) === choiceLabel(b);

const loadRecent = (): Choice[] => {
    try {
        const saved = JSON.parse(localStorage.getItem(RECENT_KEY) || '[]');
        return Array.isArray(saved) ? saved.slice(0, MAX_RECENT) : [];
    } catch {
        return [];
    }
};

const saveRecent = (list: Choice[]) => {
    try { localStorage.setItem(RECENT_KEY, JSON.stringify(list)); } catch { /* private window: not remembered */ }
};

const SECTION_TITLE = 'text-[11px] font-semibold text-slate-200';
const FIELD = 'h-8 bg-slate-950/60 border border-cyan-500/25 rounded-lg px-2.5 text-[12px] text-cyan-50 outline-none focus:border-cyan-400/70 focus:shadow-[0_0_0_3px_rgba(34,211,238,0.12)] transition-all [color-scheme:dark]';
const APPLY = 'h-8 px-3.5 rounded-lg bg-cyan-400 text-slate-950 text-[11.5px] font-semibold hover:bg-cyan-300 disabled:opacity-35 disabled:cursor-not-allowed transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-200/70';

export const TimeFilterControl = ({
    timeFilter,
    setTimeFilter,
    customRange,
    setCustomRange,
    relativeTime,
    setRelativeTime,
    month,
    setMonth,
}: {
    timeFilter: TimeFilter;
    setTimeFilter: (v: TimeFilter) => void;
    customRange: Range;
    setCustomRange: (v: Range) => void;
    relativeTime: RelativeTime;
    setRelativeTime: (v: RelativeTime) => void;
    /** The month shown while timeFilter is THIS_MONTH (the page's month arrows move it). */
    month?: Date;
    setMonth?: (d: Date) => void;
}) => {
    const reduceMotion = useReducedMotion();
    const rootRef = useRef<HTMLDivElement>(null);
    const [open, setOpen] = useState(false);
    const [showDates, setShowDates] = useState(false);
    const [recent, setRecent] = useState<Choice[]>(loadRecent);

    // Quick select draft, and custom range draft: applied only with Apply
    const [amount, setAmount] = useState('24');
    const [unit, setUnit] = useState<TimeUnit>('h');
    const [draft, setDraft] = useState<Range>(customRange);

    const active: Choice = timeFilter !== 'CUSTOM' ? { kind: 'preset', value: timeFilter }
        : relativeTime ? { kind: 'relative', amount: relativeTime.amount, unit: relativeTime.unit }
        : { kind: 'absolute', start: customRange.start, end: customRange.end };

    // Fill the drafts from what is shown each time the panel opens
    useEffect(() => {
        if (!open) return;
        if (relativeTime) { setAmount(String(relativeTime.amount)); setUnit(relativeTime.unit); }
        setDraft(customRange);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [open]);

    // Close on a click outside or Escape
    useEffect(() => {
        if (!open) return;
        const onDown = (e: MouseEvent) => { if (!rootRef.current?.contains(e.target as Node)) setOpen(false); };
        const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
        document.addEventListener('mousedown', onDown);
        document.addEventListener('keydown', onKey);
        return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey); };
    }, [open]);

    const remember = (c: Choice) => {
        const next = [c, ...recent.filter((r) => !sameChoice(r, c))].slice(0, MAX_RECENT);
        setRecent(next);
        saveRecent(next);
    };

    const apply = (c: Choice) => {
        if (c.kind === 'preset') {
            if (c.value === 'THIS_MONTH') setMonth?.(new Date());
            setRelativeTime(null);
            setTimeFilter(c.value);
        } else if (c.kind === 'relative') {
            const now = new Date();
            setCustomRange({ start: toLocalInput(SUBTRACT[c.unit](now, c.amount)), end: toLocalInput(now) });
            setRelativeTime({ amount: c.amount, unit: c.unit });
            setTimeFilter('CUSTOM');
        } else {
            setCustomRange({ start: c.start, end: c.end });
            setRelativeTime(null);
            setTimeFilter('CUSTOM');
        }
        remember(c);
        setOpen(false);
    };

    // What the field says, in words or as dates
    const shownMonth = month ?? new Date();
    const words = timeFilter === 'THIS_MONTH'
        ? (isSameMonth(shownMonth, new Date()) ? 'This month' : format(shownMonth, 'MMMM yyyy'))
        : choiceLabel(active);
    const dates = (() => {
        const now = new Date();
        if (timeFilter === 'ALL') return 'Every alert';
        if (timeFilter === 'TODAY') return `${shortDate(startOfDay(now))} → now`;
        if (timeFilter === 'THIS_MONTH') {
            const end = isSameMonth(shownMonth, now) ? 'now' : shortDate(endOfMonth(shownMonth));
            return `${shortDate(startOfMonth(shownMonth))} → ${end}`;
        }
        return `${shortDate(new Date(customRange.start))} → ${shortDate(new Date(customRange.end))}`;
    })();

    // Quick select: the window it would apply, shown before Apply
    const parsedAmount = Number.parseInt(amount, 10);
    const quickValid = Number.isFinite(parsedAmount) && parsedAmount > 0 && parsedAmount <= 9999;
    const quickPreview = quickValid ? `${shortDate(SUBTRACT[unit](new Date(), parsedAmount))} → now` : 'Enter a number from 1 to 9999';

    const draftStart = draft.start ? new Date(draft.start) : null;
    const draftEnd = draft.end ? new Date(draft.end) : null;
    const customError = !draftStart || !draftEnd || isNaN(draftStart.getTime()) || isNaN(draftEnd.getTime())
        ? 'Set both a start and an end'
        : draftStart >= draftEnd ? 'The start must be before the end' : '';

    const commonButton = (c: Choice) => {
        const isActive = sameChoice(c, active);
        return (
            <button key={choiceLabel(c)} type="button" onClick={() => apply(c)} aria-current={isActive || undefined}
                className={cn('flex items-center justify-between gap-2 h-7 px-2 -mx-2 rounded-md text-left text-[12px] transition-colors focus:outline-none focus-visible:bg-cyan-500/10',
                    isActive ? 'text-white bg-cyan-500/[0.08]' : 'text-cyan-300/90 hover:text-cyan-100 hover:bg-cyan-500/[0.07]')}>
                <span className="truncate">{choiceLabel(c)}</span>
                {isActive && <Check size={12} className="text-cyan-300 flex-shrink-0" />}
            </button>
        );
    };

    return (
        <div ref={rootRef} className="relative">
            {/* The field: calendar button, the range in words (or dates), Show dates */}
            <div className={cn('flex items-center h-8 rounded-xl border bg-cyan-950/20 backdrop-blur-md shadow-inner transition-colors',
                open ? 'border-cyan-400/50' : 'border-cyan-500/20 hover:border-cyan-500/35')}>
                <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} aria-haspopup="dialog"
                    title="Choose a time range"
                    className={cn('flex items-center gap-1 h-full pl-2.5 pr-2 rounded-l-xl border-r border-cyan-500/15 transition-colors focus:outline-none focus-visible:bg-cyan-500/15',
                        open ? 'text-cyan-200 bg-cyan-500/10' : 'text-cyan-400 hover:text-cyan-200 hover:bg-cyan-500/[0.07]')}>
                    <Calendar size={13} strokeWidth={2} />
                    <ChevronDown size={11} strokeWidth={2.5} className={cn('transition-transform duration-200', open && 'rotate-180')} />
                </button>
                <button type="button" onClick={() => setOpen(true)}
                    className="h-full px-3 min-w-[112px] text-left text-[12px] text-cyan-50 whitespace-nowrap tabular-nums focus:outline-none focus-visible:text-white">
                    {showDates ? dates : words}
                </button>
                <button type="button" onClick={() => setShowDates((s) => !s)}
                    className="h-full pr-3 text-[11px] text-cyan-400/80 hover:text-cyan-200 whitespace-nowrap transition-colors focus:outline-none focus-visible:underline">
                    {showDates ? 'Hide dates' : 'Show dates'}
                </button>
            </div>

            <AnimatePresence>
                {open && (
                    <motion.div role="dialog" aria-label="Time range"
                        initial={{ opacity: 0, y: reduceMotion ? 0 : -6 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0, y: reduceMotion ? 0 : -6 }}
                        transition={{ duration: 0.16, ease: 'easeOut' }}
                        className="absolute top-full right-0 mt-2 w-[384px] max-w-[calc(100vw-24px)] z-[100] rounded-xl border border-cyan-500/30 bg-slate-900/95 backdrop-blur-2xl shadow-[0_24px_48px_rgba(0,0,0,0.55),0_0_0_1px_rgba(34,211,238,0.06)] overflow-hidden">

                        {/* Quick select */}
                        <section className="p-4">
                            <h3 className={SECTION_TITLE}>Quick select</h3>
                            <form className="mt-2.5 flex items-center gap-1.5"
                                onSubmit={(e) => { e.preventDefault(); if (quickValid) apply({ kind: 'relative', amount: parsedAmount, unit }); }}>
                                <span className="text-[12px] text-slate-400 pr-0.5">Last</span>
                                <input value={amount} onChange={(e) => setAmount(e.target.value.replace(/\D/g, '').slice(0, 4))}
                                    inputMode="numeric" aria-label="How many" className={cn(FIELD, 'w-[52px] text-center tabular-nums')} />
                                <div role="radiogroup" aria-label="Unit" className="flex h-8 rounded-lg border border-cyan-500/20 bg-slate-950/50 p-0.5">
                                    {UNITS.map((u) => (
                                        <button key={u.id} type="button" role="radio" aria-checked={unit === u.id} title={u.many}
                                            onClick={() => setUnit(u.id)}
                                            className={cn('px-[7px] rounded-md text-[11px] transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-cyan-300/60',
                                                unit === u.id ? 'bg-cyan-500/25 text-cyan-50 shadow-[inset_0_0_0_1px_rgba(103,232,249,0.35)]' : 'text-slate-400 hover:text-cyan-200')}>
                                            {u.short}
                                        </button>
                                    ))}
                                </div>
                                <button type="submit" disabled={!quickValid} className={cn(APPLY, 'ml-auto')}>Apply</button>
                            </form>
                            <p className={cn('mt-2 text-[11px] tabular-nums', quickValid ? 'text-slate-400' : 'text-amber-300/80')}>{quickPreview}</p>
                        </section>

                        {/* Commonly used */}
                        <section className="px-4 pb-3 pt-3 border-t border-white/[0.06]">
                            <h3 className={SECTION_TITLE}>Commonly used</h3>
                            <div className="mt-1.5 grid grid-cols-2 gap-x-8">
                                {COMMON.map(commonButton)}
                            </div>
                        </section>

                        {/* Recently used */}
                        {recent.length > 0 && (
                            <section className="px-4 pb-3 pt-3 border-t border-white/[0.06]">
                                <h3 className={SECTION_TITLE}>Recently used</h3>
                                <div className="mt-1.5 flex flex-col">
                                    {recent.map((c) => (
                                        <button key={choiceLabel(c)} type="button" onClick={() => apply(c)}
                                            className="flex items-center justify-between gap-3 h-7 px-2 -mx-2 rounded-md text-left text-[12px] text-cyan-300/90 hover:text-cyan-100 hover:bg-cyan-500/[0.07] transition-colors tabular-nums focus:outline-none focus-visible:bg-cyan-500/10">
                                            <span className="truncate">{choiceLabel(c)}</span>
                                            {sameChoice(c, active) && <Check size={12} className="text-cyan-300 flex-shrink-0" />}
                                        </button>
                                    ))}
                                </div>
                            </section>
                        )}

                        {/* Custom range */}
                        <section className="p-4 border-t border-white/[0.06] bg-slate-950/30">
                            <h3 className={SECTION_TITLE}>Custom range</h3>
                            <form className="mt-2.5"
                                onSubmit={(e) => { e.preventDefault(); if (!customError) apply({ kind: 'absolute', start: draft.start, end: draft.end }); }}>
                                <div className="grid grid-cols-2 gap-2">
                                    <label className="flex flex-col gap-1">
                                        <span className="text-[10.5px] text-slate-400">Start</span>
                                        <input type="datetime-local" value={draft.start} max={draft.end || undefined}
                                            onChange={(e) => setDraft({ ...draft, start: e.target.value })} className={cn(FIELD, 'w-full text-[11.5px] tabular-nums')} />
                                    </label>
                                    <label className="flex flex-col gap-1">
                                        <span className="text-[10.5px] text-slate-400">End</span>
                                        <input type="datetime-local" value={draft.end} min={draft.start || undefined}
                                            onChange={(e) => setDraft({ ...draft, end: e.target.value })} className={cn(FIELD, 'w-full text-[11.5px] tabular-nums')} />
                                    </label>
                                </div>
                                <div className="mt-2.5 flex items-center justify-between gap-3">
                                    <span className="text-[11px] text-amber-300/80">{customError}</span>
                                    <button type="submit" disabled={!!customError} className={APPLY}>Apply range</button>
                                </div>
                            </form>
                        </section>
                    </motion.div>
                )}
            </AnimatePresence>
        </div>
    );
};
