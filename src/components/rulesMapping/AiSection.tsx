import { useEffect, useRef, useState } from 'react';
import { AlertCircle, ChevronDown, Loader2, Sparkles } from 'lucide-react';
import type { AiJob, AiModel, RuleSetSummary, SuggestOptions } from '../../utils/rulesMapping';

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** What the last finished run brought, in a few words. */
const lastRun = (job: AiJob) => {
    const asked = job.scope === 'rules' && job.total === 1 ? 'the rule you picked' : plural(job.total, 'rule');
    const none = job.no_match_keys?.length ?? 0;
    if (job.suggested) return `Last run: ${plural(job.suggested, 'new suggestion')} for ${asked}${none ? `; no suggestion for ${plural(none, 'rule')}` : ''}.`;
    return job.repeated
        ? `Last run: nothing new for ${asked}; the AI only repeated mappings already there or rejected.`
        : `Last run: the AI had no suggestion for ${asked}.`;
};

/** A rule the last run brought nothing for, with the AI's reason. */
export interface NoMatch { key: string; ruleId: string; name: string; reason: string }

/** The AI's reasons for the rules its last run brought nothing for; each rule opens in the table. */
const NoMatchList = ({ items, onOpenRule }: { items: NoMatch[]; onOpenRule: (key: string) => void }) => (
    <div id="ai-no-match" className="basis-full flex flex-col gap-2 pt-3 pb-1 border-t border-cyan-500/15">
        <div className="flex flex-col gap-0.5">
            <h4 className="flex items-center gap-1.5 text-[14px] font-semibold text-slate-100">
                <Sparkles size={14} aria-hidden="true" style={{ color: '#a5c1fb' }} />
                Why the AI made no suggestion
            </h4>
            <p className="text-[13px] text-slate-400 leading-relaxed">The AI’s own explanation for each rule. Open a rule to add a technique by hand or ask the AI again.</p>
        </div>
        <ul className="max-h-[320px] overflow-y-auto overscroll-contain cyber-scrollbar divide-y divide-cyan-500/10 pr-1">
            {items.map(item => (
                <li key={item.key} className="py-2.5 flex flex-col gap-1 min-w-0">
                    <button type="button" onClick={() => onOpenRule(item.key)}
                        className="self-start text-left text-[13px] font-medium text-slate-100 hover:text-cyan-200 hover:underline underline-offset-4 decoration-cyan-400/50 rounded-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 [overflow-wrap:anywhere]">
                        {item.ruleId && <span translate="no" className="font-mono text-[12px] text-cyan-300 mr-2">{item.ruleId}</span>}
                        {item.name}
                    </button>
                    <p className="text-[13px] text-slate-300 leading-relaxed max-w-[90ch] text-pretty">{item.reason}</p>
                </li>
            ))}
        </ul>
    </div>
);

/**
 * "Get AI suggestions" for the whole set, as a menu of two scopes: the rules not mapped yet (again,
 * including those the AI already saw), or every rule, mapped ones included.
 */
const SuggestMenu = ({ notMapped, askable, busy, onSuggest }: {
    notMapped: number; askable: number; busy: boolean;
    onSuggest: (retry?: boolean, opts?: SuggestOptions) => void;
}) => {
    const [open, setOpen] = useState(false);
    const box = useRef<HTMLDivElement>(null);
    const items = useRef<(HTMLButtonElement | null)[]>([]);

    useEffect(() => {
        if (!open) return;
        items.current.find(b => b && !b.disabled)?.focus();
        const away = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
        document.addEventListener('mousedown', away);
        return () => document.removeEventListener('mousedown', away);
    }, [open]);

    const choose = (opts: SuggestOptions) => { setOpen(false); onSuggest(true, opts); };
    const options = [
        { scope: 'unmapped' as const, title: 'Rules not mapped yet', n: notMapped,
          detail: 'Rules without an ATT&CK technique, including those the AI has already seen.' },
        { scope: 'all' as const, title: 'All rules', n: askable,
          detail: 'Mapped rules too: the AI may add techniques the file missed. Rules with suggestions waiting for review are left out.' },
    ];

    return (
        <div ref={box} className="relative"
            onKeyDown={e => {
                if (e.key === 'Escape' && open) { e.stopPropagation(); setOpen(false); box.current?.querySelector<HTMLButtonElement>('[aria-haspopup]')?.focus(); }
                if (!open || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return;
                e.preventDefault();
                const live = items.current.filter((b): b is HTMLButtonElement => !!b && !b.disabled);
                const at = live.indexOf(document.activeElement as HTMLButtonElement);
                live[(at + (e.key === 'ArrowDown' ? 1 : live.length - 1)) % live.length]?.focus();
            }}>
            <button type="button" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(o => !o)} disabled={busy}
                className={`${button} border border-cyan-400/60 text-cyan-200 hover:bg-cyan-500/15 hover:text-white`}>
                <Sparkles size={14} aria-hidden="true" />
                Get AI suggestions
                <ChevronDown size={14} aria-hidden="true" className={`transition-transform duration-150 ${open ? 'rotate-180' : ''}`} />
            </button>
            {open && (
                <div role="menu" aria-label="Which rules to ask the AI about"
                    className="tip-rise absolute right-0 top-full mt-2 z-30 w-[340px] max-w-[calc(100vw-32px)] rounded-xl border border-cyan-500/25 bg-slate-950/95 p-1.5 shadow-[0_14px_36px_rgba(0,0,0,0.55)]">
                    {options.map((o, i) => (
                        <button key={o.scope} ref={el => { items.current[i] = el; }} type="button" role="menuitem"
                            disabled={o.n === 0} onClick={() => choose({ scope: o.scope })}
                            className="w-full text-left flex flex-col gap-0.5 rounded-lg px-3 py-2.5 hover:bg-cyan-500/10 focus:outline-none focus-visible:bg-cyan-500/10 focus-visible:ring-1 focus-visible:ring-cyan-300/60 disabled:opacity-45 disabled:cursor-not-allowed disabled:hover:bg-transparent">
                            <span className="flex items-baseline justify-between gap-3">
                                <span className="text-[14px] font-medium text-slate-100">{o.title}</span>
                                <span className="text-[12px] text-slate-400 tabular-nums whitespace-nowrap">{plural(o.n, 'rule')}</span>
                            </span>
                            <span className="text-[12px] text-slate-400 leading-relaxed">{o.detail}</span>
                        </button>
                    ))}
                </div>
            )}
        </div>
    );
};

const card = 'rounded-2xl border px-5 py-4';
const button = 'h-9 px-4 rounded-[10px] text-[13px] font-semibold transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50 inline-flex items-center gap-2';

/** The model's name without its provider prefix ("deepseek-ai/DeepSeek-V4-Pro" -> "DeepSeek-V4-Pro"). */
const shortName = (model: AiModel) => model.model.split('/').pop() || model.model;

/**
 * What to do about rules the export left without ATT&CK techniques: keep the tagged ones only, or ask
 * the AI for suggestions; then the AI job's progress and outcome.
 */
export const AiSection = ({ summary, job, model, mine, choiceMade, busy, ruleCount, noMatch = [], onTaggedOnly, onSuggest, onStop, onReview, onOpenRule }: {
    summary: RuleSetSummary;
    job: AiJob | null;
    model: AiModel | null;
    mine: boolean;
    choiceMade: boolean;
    busy: boolean;
    /** Rules in the set, for the "All rules" choice */
    ruleCount: number;
    /** The rules the last run brought nothing for, with the AI's reason */
    noMatch?: NoMatch[];
    onTaggedOnly: () => void;
    onSuggest: (retry?: boolean, opts?: SuggestOptions) => void;
    onStop: () => void;
    onReview: () => void;
    onOpenRule?: (key: string) => void;
}) => {
    const untagged = summary.unmapped + summary.tactic_only;
    const [whyOpen, setWhyOpen] = useState(false);

    if (job?.status === 'running') {
        const pct = job.total ? Math.round((job.done / job.total) * 100) : 0;
        return (
            <section className={`${card} border-cyan-500/25 bg-cyan-950/25`} aria-live="polite">
                <div className="flex items-center gap-4">
                    <Loader2 size={18} className="motion-safe:animate-spin text-cyan-300 shrink-0" />
                    <div className="flex-1 min-w-0">
                        <div className="text-[14px] text-slate-100">
                            Suggesting techniques for {plural(job.total, 'rule')}: {job.done} done
                        </div>
                        <div className="mt-2 h-1.5 rounded-full bg-slate-700/50 overflow-hidden">
                            <div className="h-full w-full bg-cyan-400 rounded-full origin-left transition-transform duration-500 motion-reduce:transition-none" style={{ transform: `scaleX(${pct / 100})` }} />
                        </div>
                        <div className="mt-1.5 text-[13px] text-slate-400">{job.model}{job.suggested ? `, ${plural(job.suggested, 'suggestion')} so far` : ''}</div>
                    </div>
                    {mine && (
                        <button type="button" onClick={onStop} disabled={busy}
                            className={`${button} border border-slate-500/40 text-slate-200 hover:border-slate-300/60 hover:text-white`}>
                            Stop
                        </button>
                    )}
                </div>
            </section>
        );
    }

    const stoppedText = job?.status === 'failed'
        ? `AI suggestions stopped: ${job.error || 'the model did not answer'}. Check the model in LLM settings, then try again.`
        : job?.status === 'interrupted' ? 'AI suggestions were interrupted when the server restarted.'
        : job?.status === 'cancelled' ? `AI suggestions were stopped after ${job.done} of ${job.total} rules.` : null;
    if (stoppedText) {
        return (
            <section className={`${card} border-slate-500/25 bg-slate-900/30 flex flex-wrap items-center gap-4`}>
                <p className="flex-1 min-w-[240px] text-[14px] text-slate-300 leading-relaxed">{stoppedText}</p>
                {summary.review > 0 && (
                    <button type="button" onClick={onReview}
                        className={`${button} border border-amber-400/60 text-amber-200 hover:bg-amber-500/10`}>
                        Review {plural(summary.pending_mappings, 'suggestion')}
                    </button>
                )}
                {mine && untagged > 0 && (
                    <button type="button" onClick={() => onSuggest(false)} disabled={busy}
                        className={`${button} border border-cyan-400/60 text-cyan-200 hover:bg-cyan-500/15 hover:text-white`}>
                        {job?.status === 'failed' ? 'Try again' : 'Continue'}
                    </button>
                )}
            </section>
        );
    }

    // Suggestions waiting for review are announced by the amber "to review" filter, not by a banner; once
    // the choice is made, one quiet line names the AI model and offers suggestions for unmapped rules
    if (!mine || untagged === 0 || choiceMade || job) {
        return (
            <section aria-label="AI suggestions" className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-2xl border border-cyan-500/15 bg-slate-950/25 px-5 py-2.5">
                <Sparkles size={15} className="text-amber-300 shrink-0" aria-hidden="true" />
                {model?.configured ? (
                    <>
                        <span className="text-[13px] text-slate-400">AI model</span>
                        <span className="text-[13px] font-medium text-white" translate="no">{shortName(model)}</span>
                        <span className="px-2 py-0.5 rounded-full border border-slate-500/40 text-[12px] text-slate-300">{model.local ? 'On-premises' : 'Cloud'}</span>
                    </>
                ) : (
                    <span className="text-[13px] text-slate-300">AI suggestions are not set up yet. An administrator can choose a model in LLM Settings.</span>
                )}
                {job?.status === 'done' && <span className="text-[13px] text-slate-400">{lastRun(job)}</span>}
                {job?.status === 'done' && noMatch.length > 0 && onOpenRule && (
                    <button type="button" onClick={() => setWhyOpen(o => !o)} aria-expanded={whyOpen} aria-controls={whyOpen ? 'ai-no-match' : undefined}
                        className="inline-flex items-center gap-1 text-[13px] font-medium text-cyan-300 hover:text-white rounded-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                        {whyOpen ? 'Hide why' : 'See why'}
                        <ChevronDown size={14} aria-hidden="true" className={`transition-transform duration-150 ${whyOpen ? 'rotate-180' : ''}`} />
                    </button>
                )}
                <span className="flex-1" />
                {mine && model?.configured && (
                    <SuggestMenu notMapped={untagged} askable={Math.max(0, ruleCount - summary.review)} busy={busy} onSuggest={onSuggest} />
                )}
                {whyOpen && job?.status === 'done' && noMatch.length > 0 && onOpenRule && <NoMatchList items={noMatch} onOpenRule={onOpenRule} />}
            </section>
        );
    }

    const noneTagged = summary.mapped === 0;
    return (
        <section className={`${card} border-cyan-500/25 bg-cyan-950/20`}>
            <h3 className="text-[16px] font-semibold text-white">
                {noneTagged ? 'No rule in this file came with ATT&CK techniques' : `${plural(untagged, 'rule')} came without ATT&CK techniques in the file`}
            </h3>
            <p className="mt-1 text-[14px] text-slate-400 leading-relaxed max-w-[75ch]">
                {summary.tactic_only > 0 && `${plural(summary.tactic_only, 'rule')} name${summary.tactic_only === 1 ? 's' : ''} a tactic only. `}
                Choose what to do with {untagged === 1 ? 'it' : 'them'}.
            </p>
            <div className="mt-4 grid grid-cols-1 lg:grid-cols-2 border-t border-cyan-500/20 divide-y lg:divide-y-0 lg:divide-x divide-cyan-500/20">
                <div className="pt-4 pb-1 lg:pr-6 flex flex-col gap-3">
                    <div>
                        <div className="text-[14px] font-medium text-slate-100">Use only the file’s mapping</div>
                        <p className="mt-1 text-[13px] text-slate-400 leading-relaxed">
                            {noneTagged
                                ? 'Nothing is mapped then: every rule stays not mapped, and you can still add techniques by hand.'
                                : `The ${plural(summary.mapped, 'rule')} that came with techniques stay mapped; the others stay not mapped, and you can still add techniques by hand.`}
                        </p>
                    </div>
                    <button type="button" onClick={onTaggedOnly} disabled={busy}
                        className={`${button} self-start border border-slate-400/45 text-slate-100 hover:border-slate-200/70 hover:text-white`}>
                        Use only the file’s mapping
                    </button>
                </div>
                <div className="pt-4 pb-1 lg:pl-6 flex flex-col gap-3">
                    <div>
                        <div className="text-[14px] font-medium text-slate-100">Get AI suggestions</div>
                        <p className="mt-1 text-[13px] text-slate-400 leading-relaxed">
                            The AI reads each of these rules and suggests tactics, techniques and sub-techniques. Suggestions are marked as AI and count only once you accept them.
                            {model?.configured && <> Model: <span className="text-slate-200" translate="no">{shortName(model)}</span> ({model.local ? 'on-premises' : 'cloud'}).</>}
                        </p>
                        {model && !model.configured && (
                            <p className="mt-1.5 flex items-start gap-1.5 text-[13px] text-slate-300"><AlertCircle size={14} className="mt-0.5 shrink-0 text-slate-400" />AI suggestions are not set up yet. An administrator can choose a model in LLM Settings.</p>
                        )}
                    </div>
                    <button type="button" onClick={() => onSuggest(false)} disabled={busy || (model ? !model.configured : false)}
                        className={`${button} self-start bg-cyan-500 text-slate-950 hover:bg-cyan-400`}>
                        <Sparkles size={14} />
                        Suggest techniques for {plural(untagged, 'rule')}
                    </button>
                </div>
            </div>
        </section>
    );
};
