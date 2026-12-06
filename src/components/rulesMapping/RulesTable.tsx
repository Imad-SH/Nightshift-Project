import { Fragment, useEffect, useMemo, useState } from 'react';
import { Check, ChevronDown, ChevronRight, ExternalLink, Loader2, Plus, Search, Sparkles, Trash2, X } from 'lucide-react';
import { cn } from '../DashboardLayout';
import { TechniquePicker } from './TechniquePicker';
import { SOURCE_COLOR, SOURCE_LABEL, accepted, attackUrl, mappedHereBy, pending, ruleSource } from '../../utils/rulesMapping';
import type { AiJob, AttackLookup, MappedRule, MappingOrigin, RuleField, RuleMapping, RuleSetInfo } from '../../utils/rulesMapping';
import type { SourceFilter } from './RuleSetSummary';

const PAGE = 100;

export interface TableActions {
    review: (rule: string, mapping: string, action: 'accept' | 'reject') => void;
    bulk: (action: 'accept' | 'reject', minConfidence?: number) => void;
    add: (rule: string, tactic: string, code: string, replaces?: string) => void;
    remove: (rule: string, mapping: string) => void;
    /** Ask the AI about one rule */
    suggest: (rule: string) => void;
}


const matches = (rule: MappedRule, q: string, lookup: AttackLookup) => {
    if (!q) return true;
    if (rule.name.toLowerCase().includes(q) || rule.rule_id.toLowerCase().includes(q)) return true;
    return rule.mappings.some(m => m.status !== 'rejected' && [m.technique, m.sub].some(code =>
        code && (code.toLowerCase().includes(q) || (lookup.item(code)?.name.toLowerCase().includes(q) ?? false))));
};

/** The levels of an ATT&CK mapping, named the way MITRE does. */
const levels = (m: RuleMapping, lookup: AttackLookup) => ([
    m.tactic && { label: 'Tactic', code: m.tactic, name: lookup.tacticName(m.tactic), about: lookup.tacticAbout(m.tactic) },
    m.technique && { label: 'Technique', code: m.technique, name: lookup.item(m.technique)?.name ?? m.technique, about: lookup.item(m.technique)?.about ?? '' },
    m.sub && { label: 'Sub-technique', code: m.sub, name: lookup.item(m.sub)?.name ?? m.sub, about: lookup.item(m.sub)?.about ?? '' },
].filter(Boolean) as { label: string; code: string; name: string; about: string }[]);

/** An ATT&CK ID, linked to its page on MITRE's site. */
const AttackId = ({ code }: { code: string }) => (
    <a href={attackUrl(code)} target="_blank" rel="noreferrer" translate="no"
        aria-label={`${code} on the MITRE ATT&CK site (opens in a new tab)`}
        className="inline-flex items-center gap-1 font-mono text-[12px] text-cyan-300 hover:text-white hover:underline underline-offset-2 rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
        {code}<ExternalLink size={11} aria-hidden="true" className="opacity-70" />
    </a>
);

/**
 * One mapping, level by level: the tactic (the attacker's goal), the technique (how they reach it)
 * and the sub-technique, each with MITRE's own one-line explanation.
 */
const MappingLevels = ({ m, lookup }: { m: RuleMapping; lookup: AttackLookup }) => (
    // A fixed label column, so names line up from one mapping to the next
    <dl className="grid grid-cols-[6rem_minmax(0,1fr)] items-baseline gap-x-3 gap-y-3">
        {levels(m, lookup).map(l => (
            <Fragment key={l.label}>
                <dt className="text-[13px] font-medium text-slate-300">{l.label}</dt>
                <dd className="min-w-0 flex flex-col gap-0.5">
                    <span className="flex flex-wrap items-baseline gap-x-2">
                        <span className="text-[14px] text-slate-50">{l.name}</span>
                        <AttackId code={l.code} />
                    </span>
                    {l.about && <span className="text-[13px] text-slate-400 leading-relaxed text-pretty max-w-[70ch]">{l.about}</span>}
                </dd>
            </Fragment>
        ))}
    </dl>
);

/** A mapping on one line, for the rejected ones: "Tactic Command and Control TA0011, technique …". */
const Chain = ({ m, lookup }: { m: RuleMapping; lookup: AttackLookup }) => (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-[13px]">
        {levels(m, lookup).map(l => (
            <span key={l.label} className="inline-flex items-baseline gap-1.5">
                <span className="text-slate-400">{l.label}</span>
                <span className="text-slate-200">{l.name}</span>
                <span translate="no" className="font-mono text-[12px] text-cyan-300/80">{l.code}</span>
            </span>
        ))}
    </div>
);

/** A labelled field of the rule, with where in the file it was read from. */
const Field = ({ label, from, children }: { label: string; from?: string; children: React.ReactNode }) => (
    <div className="flex flex-col gap-1 min-w-0">
        <dt className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
            <span className="text-[13px] font-medium text-slate-300">{label}</span>
            {from && <span className="text-[12px] text-slate-400">from {from}</span>}
        </dt>
        <dd className="min-w-0">{children}</dd>
    </div>
);

const Prose = ({ text }: { text: string }) => (
    <p className="text-[14px] text-slate-50 leading-relaxed text-pretty max-w-[70ch] whitespace-pre-line [overflow-wrap:anywhere]">{text}</p>
);

/** A field the file left out: said plainly, so an empty field never looks like a display bug. */
const Missing = ({ inFile }: { inFile: boolean }) => (
    <span className="text-[13px] text-slate-400">{inFile ? 'Empty for this rule' : 'Not in the file'}</span>
);

/** The rule's mapping source, in the words of the summary above the table. */
// Green for an accepted suggestion: Nightshift's success colour (emerald-500, text emerald-200)
const ACCEPTED = { color: '#10b981', ink: '#a7f3d0' };

/**
 * A two-part tag for AI suggestions: what it is, in the AI colour, then where it stands in its own
 * colour ("To review" in amber, "Accepted" in green).
 */
const AiTag = ({ color, ink, sub, subColor, subInk, icon }: {
    color: string; ink: string; sub: string; subColor?: string; subInk?: string; icon?: React.ReactNode;
}) => (
    <span className="inline-flex items-stretch text-[12px] whitespace-nowrap">
        <span className="inline-flex items-center gap-1 pl-2 pr-1.5 py-0.5 rounded-l-full border"
            style={{ borderColor: `${color}99`, color: ink }}>
            <Sparkles size={11} aria-hidden="true" />AI suggestion
        </span>
        <span className="sr-only">, </span>
        <span className="inline-flex items-center gap-1 pl-1.5 pr-2 py-0.5 rounded-r-full border border-l-0 font-medium"
            style={{ borderColor: `${subColor ?? color}99`, background: `${subColor ?? color}33`, color: subInk ?? '#fff' }}>
            {icon}{sub}
        </span>
    </span>
);

/** The rule's mapping source, in the words of the summary above the table. */
const SourceBadge = ({ rule }: { rule: MappedRule }) => {
    const base = 'inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[12px] border whitespace-nowrap';
    const source = ruleSource(rule);
    if (source === 'review') {
        const n = pending(rule).length;
        return <AiTag color={SOURCE_COLOR.review} ink="#fde68a" sub={n === 1 ? 'To review' : `${n} to review`} />;
    }
    if (source === 'file') return <span className={base} style={{ color: '#5eead4', borderColor: `${SOURCE_COLOR.file}99` }}>In the file</span>;
    if (source === 'here') {
        return mappedHereBy(rule) === 'ai'
            ? <AiTag color={SOURCE_COLOR.here} ink="#a5c1fb" sub="Accepted" subColor={ACCEPTED.color} subInk={ACCEPTED.ink}
                icon={<Check size={11} strokeWidth={3} aria-hidden="true" />} />
            : <span className={base} style={{ color: '#a5c1fb', borderColor: `${SOURCE_COLOR.here}99` }}>Added by you</span>;
    }
    return <span className={`${base} text-slate-400 border-slate-500/35`}>{accepted(rule).length ? 'Tactic only' : 'Not mapped'}</span>;
};

/** Whether the AI can be asked (a model is set up), and the set's latest AI run. */
export interface RuleAi { ready: boolean; job: AiJob | null }

const RULE_ACTION = 'self-start h-8 px-3 rounded-lg border border-cyan-500/35 text-cyan-200 text-[13px] hover:bg-cyan-500/10 hover:text-white inline-flex items-center gap-1.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50 disabled:hover:bg-transparent';

/** How each origin of a mapping is introduced in a rule's detail. */
const GROUPS: { origin: MappingOrigin; title: string }[] = [
    { origin: 'tag', title: 'From the file' },
    { origin: 'ai', title: 'AI suggestions' },
    { origin: 'manual', title: 'Added by you' },
];

const RuleDetail = ({ rule, lookup, mine, busy, actions, fields, ai }: {
    rule: MappedRule; lookup: AttackLookup; mine: boolean; busy: boolean; actions: TableActions;
    ai: RuleAi;
    /** Where the rule's file keeps each field ("the “Rule Description” column") */
    fields: Partial<Record<RuleField, string>>;
}) => {
    const [picking, setPicking] = useState<{ replaces?: string } | null>(null);
    const [showRejected, setShowRejected] = useState(false);
    // The AI and this rule: running for it, busy with others, or what its own last run brought
    const job = ai.job;
    const aiRunning = job?.status === 'running';
    const pickedHere = job?.scope === 'rules' && (job.rule_keys ?? []).includes(rule.key);
    const aiHere = aiRunning && pickedHere;
    const aiOutcome = !pickedHere || job?.status === 'running' ? null
        : job?.status === 'failed' ? `The AI could not answer: ${job.error || 'no response from the model'}.`
        : job?.status !== 'done' ? null
        : job.suggested ? `The AI added ${job.suggested === 1 ? 'a suggestion' : `${job.suggested} suggestions`} above, waiting for your review.`
        // The AI's own reason, shown above, says it better than a generic line
        : rule.ai_no_match ? null
        : job.repeated ? 'Nothing new: the AI only suggested mappings this rule already has or that were rejected.'
        : 'The AI had no suggestion for this rule.';
    const live = rule.mappings.filter(m => m.status !== 'rejected');
    const rejected = rule.mappings.filter(m => m.status === 'rejected');
    const from = (key: RuleField) => fields[key];
    const replaced = Object.entries(rule.replaced_ids ?? {});
    const tagIntro = fields.attack
        ? `Read from ${fields.attack}.`
        : `These ATT&CK tags came with the rule in ${rule.source}.`;

    return (
        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] gap-x-10 gap-y-8 px-5 py-5 bg-slate-950/30 border-t border-cyan-500/10">
            <section aria-label="About this rule" className="flex flex-col gap-4 min-w-0">
                <div className="flex flex-col gap-1">
                    <h4 className="text-[16px] font-semibold text-white">About this rule</h4>
                    <p className="text-[13px] text-slate-400 [overflow-wrap:anywhere]">
                        Read from <span className="text-slate-200">{rule.source}</span>, a {rule.format} file.
                    </p>
                </div>
                <dl className="flex flex-col gap-4">
                    <Field label="Rule name" from={from('name')}><Prose text={rule.name} /></Field>
                    <Field label="Description" from={from('description')}>
                        {rule.description ? <Prose text={rule.description} />
                            : rule.description_is_name || (from('description') && from('description') === from('name')) ? <span className="text-[13px] text-slate-400">The same as the rule name</span>
                            : <Missing inFile={!!from('description')} />}
                    </Field>
                    <Field label="Use case" from={from('use_case')}>
                        {rule.use_case ? <Prose text={rule.use_case} /> : <Missing inFile={!!from('use_case')} />}
                    </Field>
                    <Field label="Detection logic" from={from('logic')}>
                        {rule.logic
                            ? <pre translate="no" className="mt-0.5 max-h-56 overflow-auto overscroll-contain cyber-scrollbar whitespace-pre-wrap break-words font-mono text-[13px] leading-relaxed text-slate-200 bg-slate-950/50 border border-cyan-500/10 rounded-xl px-3 py-2.5">{rule.logic}</pre>
                            : <Missing inFile={!!from('logic')} />}
                    </Field>
                    <Field label="False positives" from={from('false_positives')}>
                        {rule.false_positives ? <Prose text={rule.false_positives} /> : <Missing inFile={!!from('false_positives')} />}
                    </Field>
                    <Field label="Severity" from={from('severity')}>
                        {rule.severity ? <Prose text={rule.severity} /> : <Missing inFile={!!from('severity')} />}
                    </Field>
                    {replaced.length > 0 && (
                        <Field label="Retired ATT&CK IDs">
                            <ul className="flex flex-col gap-1 text-[14px] text-slate-200">
                                {replaced.map(([old, now]) => (
                                    <li key={old}>
                                        <span translate="no" className="font-mono text-[12px] text-slate-300">{old}</span> is now{' '}
                                        <span translate="no" className="font-mono text-[12px] text-cyan-300">{now}</span> {lookup.item(now)?.name}, in the ATT&amp;CK version in use
                                    </li>
                                ))}
                            </ul>
                        </Field>
                    )}
                    {rule.unknown_ids.length > 0 && (
                        <Field label="IDs that are not in ATT&CK">
                            <span translate="no" className="font-mono text-[12px] text-slate-200">{rule.unknown_ids.join(', ')}</span>
                        </Field>
                    )}
                </dl>
            </section>

            <section aria-label="ATT&CK mapping" className="flex flex-col gap-5 min-w-0">
                <div className="flex flex-col gap-1">
                    <h4 className="text-[16px] font-semibold text-white">ATT&amp;CK mapping</h4>
                    <p className="text-[13px] text-slate-400 leading-relaxed text-pretty max-w-[70ch]">
                        What this rule detects, in MITRE ATT&amp;CK terms. The tactic is the attacker’s goal, the technique is how
                        they reach it, and a sub-technique is a more specific way of doing it. Each ID opens its page on MITRE’s site.
                    </p>
                </div>
                {live.length === 0 && (
                    <p className="text-[14px] text-slate-300 leading-relaxed max-w-[70ch]">
                        Not mapped yet: the file has no ATT&amp;CK tag for this rule{fields.attack ? <>, in {fields.attack}</> : null}.
                    </p>
                )}
                {GROUPS.map(g => ({ ...g, items: live.filter(m => m.origin === g.origin) })).filter(g => g.items.length).map(g => {
                    const waiting = g.items.some(m => m.status === 'pending');
                    const n = g.items.length;
                    return (
                    <div key={g.origin} className="flex flex-col gap-2">
                        <h5 className="flex items-center gap-1.5 text-[14px] font-semibold text-slate-100">
                            {g.origin === 'ai' && <Sparkles size={14} aria-hidden="true" style={{ color: waiting ? '#fcd34d' : '#a5c1fb' }} />}
                            {g.title}
                        </h5>
                        <p className="text-[13px] text-slate-400 leading-relaxed text-pretty max-w-[70ch]">
                            {g.origin === 'tag' ? tagIntro
                                : g.origin === 'ai' ? (waiting
                                    ? 'The AI read the rule’s name, description and detection logic, and suggests what it detects. Accept the suggestions that fit: only accepted ones count in the coverage and go into the Excel file.'
                                    : `The AI read the rule’s name, description and detection logic, and suggested what it detects. ${n === 1 ? 'The suggestion was accepted, so it counts' : 'The suggestions were accepted, so they count'} in the coverage and ${n === 1 ? 'goes' : 'go'} into the Excel file.`)
                                : 'Chosen by an analyst for this rule.'}
                        </p>
                {g.items.map(m => (
                    // Accepted mappings are plain rows; only a suggestion waiting for review gets a box
                    <div key={m.id} className={cn('flex flex-col gap-3',
                        m.status === 'pending' ? 'rounded-xl border border-amber-400/40 bg-amber-500/[0.05] px-4 py-3.5 my-1' : 'py-3 border-t border-cyan-500/10')}>
                        {/* The levels take the full width; where the mapping stands goes below, with its actions */}
                        <div className="flex items-start gap-4">
                            <div className="flex-1 min-w-0"><MappingLevels m={m} lookup={lookup} /></div>
                            {mine && m.status === 'accepted' && (
                                <button type="button" aria-label="Remove this mapping" title="Remove this mapping" disabled={busy} onClick={() => actions.remove(rule.key, m.id)}
                                    className="p-1.5 -my-1.5 rounded-md text-slate-400 hover:text-white hover:bg-white/5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                                    <Trash2 size={14} />
                                </button>
                            )}
                        </div>
                        {m.reason && (
                            <div className="flex flex-col gap-1">
                                <div className="flex flex-wrap items-baseline gap-x-2">
                                    <span className="text-[13px] font-medium text-slate-300">Why the AI suggests it</span>
                                    {m.confidence != null && <span className="text-[12px] text-slate-400">The AI is {m.confidence}% confident</span>}
                                </div>
                                <Prose text={m.reason} />
                            </div>
                        )}
                        {m.status === 'accepted' && m.origin === 'ai' && (
                            <span className="inline-flex items-center gap-1 text-[13px] font-medium" style={{ color: ACCEPTED.ink }}>
                                <Check size={13} strokeWidth={3} aria-hidden="true" />Accepted{m.reviewed_by ? ` by ${m.reviewed_by}` : ''}
                            </span>
                        )}
                        {m.status === 'accepted' && m.origin === 'manual' && m.reviewed_by && (
                            <span className="text-[13px] text-slate-400">Added by {m.reviewed_by}</span>
                        )}
                        {m.status === 'pending' && !mine && <span className="text-[13px] text-amber-200">Waiting for the owner’s review</span>}
                        {mine && m.status === 'pending' && (
                            <div className="flex flex-wrap items-center gap-2">
                                <span className="text-[13px] font-medium text-amber-200 mr-1">Waiting for your review</span>
                                <button type="button" disabled={busy} onClick={() => actions.review(rule.key, m.id, 'accept')}
                                    className="h-8 px-3 rounded-lg bg-cyan-500 text-slate-950 text-[13px] font-semibold hover:bg-cyan-400 inline-flex items-center gap-1.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/80 disabled:opacity-50">
                                    <Check size={14} /> Accept
                                </button>
                                <button type="button" disabled={busy} onClick={() => actions.review(rule.key, m.id, 'reject')}
                                    className="h-8 px-3 rounded-lg border border-slate-500/40 text-slate-200 text-[13px] hover:border-slate-300/60 hover:text-white inline-flex items-center gap-1.5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50">
                                    <X size={14} /> Reject
                                </button>
                                <button type="button" disabled={busy} onClick={() => setPicking({ replaces: m.id })}
                                    className="h-8 px-3 rounded-lg text-slate-300 text-[13px] hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                                    Choose another technique
                                </button>
                            </div>
                        )}
                    </div>
                ))}
                    </div>
                    );
                })}
                {rule.ai_no_match && (
                    <div className="flex flex-col gap-2">
                        <h5 className="flex items-center gap-1.5 text-[14px] font-semibold text-slate-100">
                            <Sparkles size={14} aria-hidden="true" style={{ color: '#a5c1fb' }} />
                            Why the AI made no suggestion
                        </h5>
                        <Prose text={rule.ai_no_match} />
                        <p className="text-[13px] text-slate-400 leading-relaxed text-pretty max-w-[70ch]">
                            The AI’s own explanation of its last answer for this rule.{mine && ' You can still add a technique by hand.'}
                        </p>
                    </div>
                )}
                {mine && (picking ? (
                    <TechniquePicker lookup={lookup} busy={busy} onCancel={() => setPicking(null)}
                        onPick={(tactic, code) => { actions.add(rule.key, tactic, code, picking.replaces); setPicking(null); }} />
                ) : (
                    <div className="flex flex-col gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                            <button type="button" onClick={() => setPicking({})} disabled={busy}
                                className={RULE_ACTION}>
                                <Plus size={14} /> Add a technique
                            </button>
                            {/* The AI for this rule alone, whatever it holds already: it adds only what is new */}
                            {ai.ready && (
                                <button type="button" onClick={() => actions.suggest(rule.key)} disabled={busy || aiRunning}
                                    title={aiRunning && !aiHere ? 'AI suggestions are already running for this rule set: wait for them to finish' : undefined}
                                    className={RULE_ACTION}>
                                    {aiHere ? <Loader2 size={14} className="motion-safe:animate-spin" aria-hidden="true" /> : <Sparkles size={14} aria-hidden="true" />}
                                    {aiHere ? 'Asking the AI…' : rule.ai_done ? 'Ask the AI again' : 'Get AI suggestions'}
                                </button>
                            )}
                        </div>
                        {aiOutcome && <p className="text-[13px] text-slate-400" role="status">{aiOutcome}</p>}
                    </div>
                ))}
                {rejected.length > 0 && (
                    <div className="pt-1">
                        <button type="button" onClick={() => setShowRejected(s => !s)} aria-expanded={showRejected}
                            className="text-[13px] text-slate-400 hover:text-slate-200 focus:outline-none focus-visible:underline">
                            {showRejected ? 'Hide' : 'Show'} {rejected.length} rejected
                        </button>
                        {showRejected && rejected.map(m => (
                            <div key={m.id} className="mt-1.5 flex items-center gap-3 opacity-70">
                                <div className="flex-1 min-w-0 line-through decoration-slate-500"><Chain m={m} lookup={lookup} /></div>
                                {mine && m.tactic && (
                                    <button type="button" disabled={busy} onClick={() => actions.add(rule.key, m.tactic!, (m.sub || m.technique) ?? '')}
                                        className="text-[13px] text-cyan-300 hover:text-white focus:outline-none focus-visible:underline">Restore</button>
                                )}
                            </div>
                        ))}
                    </div>
                )}
            </section>
        </div>
    );
};

export const RulesTable = ({ rules, sources = [], lookup, mine, busy, stateFilter, tacticFilter, onClearTactic, onClearSource, actions, focus, ai = { ready: false, job: null } }: {
    rules: MappedRule[];
    /** The rule set's files, with where each one keeps a rule's fields */
    sources?: RuleSetInfo['sources'];
    lookup: AttackLookup;
    mine: boolean;
    busy: boolean;
    stateFilter: SourceFilter;
    tacticFilter: string | null;
    onClearTactic: () => void;
    onClearSource: () => void;
    actions: TableActions;
    /** A rule to open and scroll to (from the coverage matrix); n changes on every request. */
    focus?: { key: string; n: number } | null;
    ai?: RuleAi;
}) => {
    const [query, setQuery] = useState('');
    const [opened, setOpened] = useState<{ key: string; at: number } | null>(null);
    const [shown, setShown] = useState(PAGE);

    const q = query.trim().toLowerCase();
    const visible = useMemo(() => rules.filter(r =>
        (stateFilter === 'all' || ruleSource(r) === stateFilter) &&
        (!tacticFilter || r.mappings.some(m => m.status !== 'rejected' && m.tactic === tacticFilter)) &&
        matches(r, q, lookup)), [rules, stateFilter, tacticFilter, q, lookup]);
    useEffect(() => setShown(PAGE), [stateFilter, tacticFilter, q]);
    // The open rule; once reviewed it leaves the To review list, and the next rule there opens in its place
    const open = useMemo(() => {
        if (!opened) return null;
        if (visible.some(r => r.key === opened.key)) return opened.key;
        return stateFilter === 'review' ? visible[Math.min(opened.at, visible.length - 1)]?.key ?? null : null;
    }, [opened, visible, stateFilter]);
    const toggle = (key: string) => setOpened(open === key ? null : { key, at: visible.findIndex(r => r.key === key) });
    useEffect(() => {
        if (!focus) return;
        setQuery('');
        setOpened({ key: focus.key, at: 0 });
        const at = rules.findIndex(r => r.key === focus.key);
        if (at >= PAGE) setShown(at + 1);
        requestAnimationFrame(() => document.getElementById(`rule-${focus.key}`)?.scrollIntoView({ block: 'center', behavior: 'smooth' }));
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [focus]);

    const reviewable = stateFilter === 'review' && mine;
    const confident = rules.reduce((n, r) => n + pending(r).filter(m => (m.confidence ?? 0) >= 80).length, 0);

    return (
        <div className="flex flex-col gap-3 min-h-0">
            <div className="flex flex-wrap items-center gap-2.5">
                <div className="flex items-center gap-2 h-9 px-3 w-full sm:w-[340px] rounded-[10px] border border-cyan-500/20 bg-slate-950/40 focus-within:border-cyan-400/60">
                    <Search size={14} className="text-slate-400 shrink-0" />
                    <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search rules, IDs or techniques…" aria-label="Search rules" autoComplete="off" spellCheck={false} name="rule-search"
                        className="flex-1 min-w-0 bg-transparent text-[14px] text-white placeholder:text-slate-400 focus:outline-none" />
                </div>
                {/* The active filters, each removable */}
                {stateFilter !== 'all' && (
                    <button type="button" onClick={onClearSource} aria-label={`Clear the filter: ${SOURCE_LABEL[stateFilter]}`}
                        className="h-8 pl-3 pr-2 rounded-full border text-[13px] text-white inline-flex items-center gap-1.5 hover:brightness-125 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70"
                        style={{ borderColor: stateFilter === 'unmapped' ? '#64748b' : SOURCE_COLOR[stateFilter], background: `${stateFilter === 'unmapped' ? '#64748b' : SOURCE_COLOR[stateFilter]}26` }}>
                        {SOURCE_LABEL[stateFilter]} <X size={13} />
                    </button>
                )}
                {tacticFilter && (
                    <button type="button" onClick={onClearTactic} aria-label={`Clear the tactic filter: ${lookup.tacticName(tacticFilter)}`}
                        className="h-8 pl-3 pr-2 rounded-full border border-cyan-400/45 bg-cyan-500/10 text-[13px] text-cyan-100 inline-flex items-center gap-1.5 hover:bg-cyan-500/20 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                        {lookup.tacticName(tacticFilter)} <X size={13} />
                    </button>
                )}
                <span className="text-[13px] text-slate-400 tabular-nums" aria-live="polite">{visible.length} of {rules.length} rules</span>
                {reviewable && (
                    <div className="ml-auto flex flex-wrap items-center gap-2">
                        <span className="text-[13px] text-amber-100/80 mr-1">AI suggestions count, and go into the Excel file, only once you accept them.</span>
                        {confident > 0 && (
                            <button type="button" disabled={busy} onClick={() => actions.bulk('accept', 80)}
                                className="h-9 px-3.5 rounded-[10px] bg-cyan-500 text-slate-950 text-[13px] font-semibold hover:bg-cyan-400 disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/80">
                                Accept {confident} with 80% or more
                            </button>
                        )}
                        <button type="button" disabled={busy} onClick={() => actions.bulk('accept')}
                            className="h-9 px-3.5 rounded-[10px] border border-cyan-400/50 text-cyan-200 text-[13px] font-semibold hover:bg-cyan-500/15 hover:text-white disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                            Accept all
                        </button>
                    </div>
                )}
            </div>

            <div className="rounded-xl border border-cyan-500/15 overflow-hidden">
                <table className="w-full text-[13px] table-fixed">
                    <thead className="bg-slate-900/50">
                        <tr className="text-left text-slate-400">
                            <th scope="col" className="w-[112px] font-medium px-3 py-2.5">Rule ID</th>
                            <th scope="col" className="font-medium px-3 py-2.5">Rule name</th>
                            <th scope="col" className="w-[19%] 2xl:w-[22%] font-medium px-3 py-2.5">Tactics</th>
                            <th scope="col" className="w-[19%] 2xl:w-[24%] font-medium px-3 py-2.5">Techniques</th>
                            <th scope="col" className="w-[228px] font-medium px-3 py-2.5">Mapping source</th>
                        </tr>
                    </thead>
                    <tbody>
                        {visible.slice(0, shown).map(rule => {
                            const live = rule.mappings.filter(m => m.status !== 'rejected');
                            const tactics = [...new Set(live.map(m => m.tactic).filter(Boolean))] as string[];
                            const codes = live.filter(m => m.technique);
                            const isOpen = open === rule.key;
                            return (
                                <Fragment key={rule.key}>
                                    <tr id={`rule-${rule.key}`} onClick={() => toggle(rule.key)}
                                        className={cn('border-t border-slate-500/10 align-top cursor-pointer transition-colors',
                                            isOpen ? 'bg-cyan-500/[0.07]' : 'hover:bg-cyan-500/[0.04]')}>
                                        <td translate="no" className="px-3 py-2.5 font-mono text-[12px] text-cyan-300 break-all">{rule.rule_id || '—'}</td>
                                        <td className="px-3 py-2.5">
                                            <button type="button" aria-expanded={isOpen} onClick={e => { e.stopPropagation(); toggle(rule.key); }}
                                                className="text-left flex items-start gap-1.5 text-slate-100 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 rounded">
                                                {isOpen ? <ChevronDown size={14} className="mt-0.5 shrink-0 text-cyan-400" /> : <ChevronRight size={14} className="mt-0.5 shrink-0 text-slate-500" />}
                                                <span title={rule.name} className={cn("[overflow-wrap:anywhere]", !isOpen && "line-clamp-2")}>{rule.name}</span>
                                            </button>
                                        </td>
                                        <td className="px-3 py-2.5">
                                            <div className="flex flex-wrap gap-1">
                                                {tactics.map(t => <span key={t} className="px-1.5 py-0.5 rounded-md bg-cyan-500/[0.08] border border-cyan-500/20 text-[12px] text-cyan-50 whitespace-nowrap">{lookup.tacticName(t)}</span>)}
                                            </div>
                                        </td>
                                        <td className="px-3 py-2.5">
                                            <div className="flex flex-wrap gap-1">
                                                {codes.map(m => {
                                                    const code = (m.sub || m.technique)!;
                                                    const label = `${lookup.item(code)?.name ?? code}${m.origin === 'ai' ? (m.status === 'pending' ? ', AI suggestion waiting for review' : ', AI suggestion, accepted') : m.origin === 'tag' ? ', from the file' : ', added by an analyst'}`;
                                                    return <span key={m.id} title={label} translate="no"
                                                        className={cn('inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md font-mono text-[12px] border whitespace-nowrap',
                                                            m.status === 'pending' ? 'border-dashed border-amber-400/60 text-amber-200' : 'border-cyan-500/20 bg-cyan-500/[0.08] text-cyan-50')}>
                                                        {m.origin === 'ai' && <Sparkles size={10} aria-hidden="true" className={m.status === 'pending' ? 'text-amber-300' : 'text-[#a5c1fb]'} />}
                                                        {code}
                                                    </span>;
                                                })}
                                            </div>
                                        </td>
                                        <td className="px-3 py-2.5"><SourceBadge rule={rule} /></td>
                                    </tr>
                                    {isOpen && (
                                        <tr><td colSpan={5} className="p-0"><RuleDetail rule={rule} lookup={lookup} mine={mine} busy={busy} actions={actions} ai={ai}
                                            fields={sources.filter(s => s.file === rule.source && s.format === rule.format).pop()?.fields ?? {}} /></td></tr>
                                    )}
                                </Fragment>
                            );
                        })}
                        {visible.length === 0 && (
                            <tr><td colSpan={5} className="px-4 py-10 text-center text-[14px] text-slate-400">
                                No rule matches {q ? 'this search' : 'these filters'}.
                                {(q || tacticFilter) && (
                                    <button type="button" onClick={() => { setQuery(''); onClearTactic(); }}
                                        className="ml-2 text-cyan-300 hover:text-white underline underline-offset-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 rounded">
                                        Clear {q && tacticFilter ? 'search and tactic' : q ? 'search' : 'tactic filter'}
                                    </button>
                                )}
                            </td></tr>
                        )}
                    </tbody>
                </table>
            </div>
            {visible.length > shown && (
                <button type="button" onClick={() => setShown(s => s + PAGE)}
                    className="self-center h-9 px-4 rounded-[10px] border border-cyan-500/35 text-[13px] text-cyan-200 hover:bg-cyan-500/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                    Show {Math.min(PAGE, visible.length - shown)} more
                </button>
            )}
        </div>
    );
};
