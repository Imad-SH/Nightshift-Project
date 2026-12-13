import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { Lock, Trash2, Users } from 'lucide-react';
import { cn } from '../DashboardLayout';
import { AiSection } from './AiSection';
import type { NoMatch } from './AiSection';
import { ExcelExportButton } from './ExcelExportButton';
import { RuleSetSummary } from './RuleSetSummary';
import type { SourceFilter } from './RuleSetSummary';
import { CoverageMatrixTab } from './CoverageMatrixTab';
import { RulesTable } from './RulesTable';
import type { TableActions } from './RulesTable';
import { Avatar, ShareDialog, ShareIcon } from './ShareDialog';
import type { AiModel, AttackLookup, MatrixTactic, Person, RuleSet, RuleSetAccess, ShareRole, SuggestOptions } from '../../utils/rulesMapping';

const formatDate = (iso: string | null) => iso ? new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) : '';

const ghost = 'h-9 px-3.5 rounded-[10px] border text-[13px] font-medium inline-flex items-center gap-2 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50';

/**
 * A square icon button of the header toolbar. Its short label shows right away on hover or keyboard
 * focus (a native title waits and looks foreign); screen readers hear the label and the description.
 */
const ToolbarButton = ({ label, description, onClick, danger, disabled, popup, children }: {
    label: string; description?: string; onClick: () => void; danger?: boolean; disabled?: boolean; popup?: boolean; children: ReactNode;
}) => (
    <button type="button" onClick={onClick} disabled={disabled} aria-haspopup={popup ? 'dialog' : undefined}
        aria-label={description && description !== label ? `${label}. ${description}` : label}
        className={cn('group/tb relative w-9 inline-flex items-center justify-center text-slate-300 transition-colors first:rounded-l-[9px] last:rounded-r-[9px]',
            'focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-cyan-300/70 disabled:opacity-50 disabled:cursor-not-allowed',
            danger ? 'hover:bg-rose-500/[0.12] hover:text-rose-200' : 'hover:bg-cyan-500/[0.12] hover:text-cyan-100')}>
        {children}
        <span aria-hidden="true"
            className="pointer-events-none absolute left-1/2 top-full z-20 mt-2 -translate-x-1/2 translate-y-1 whitespace-nowrap rounded-md border border-cyan-500/25 bg-slate-950/95 px-2 py-1 text-[12px] font-medium text-slate-100 opacity-0 shadow-[0_8px_20px_rgba(0,0,0,0.45)] transition duration-150 group-hover/tb:translate-y-0 group-hover/tb:opacity-100 group-focus-visible/tb:translate-y-0 group-focus-visible/tb:opacity-100 motion-reduce:transition-none">
            {label}
        </span>
    </button>
);

/** "Ahmed Mahmoud", "Ahmed Mahmoud and John Doe", "Ahmed Mahmoud and 2 others" */
const names = (people: Person[]) => people.length <= 2 ? people.map(p => p.name).join(' and ')
    : `${people[0].name} and ${people.length - 1} others`;

export const RuleSetView = ({ set, matrix, lookup, model, busy, choiceMade, me, onTaggedOnly, onSuggest, onStop,
    onRename, onSaveAccess, findPeople, onDelete, onExport, actions }: {
    set: RuleSet;
    matrix: MatrixTactic[];
    lookup: AttackLookup;
    model: AiModel | null;
    busy: boolean;
    choiceMade: boolean;
    /** The signed-in user's username */
    me?: string;
    onTaggedOnly: () => void;
    onSuggest: (retry?: boolean, opts?: SuggestOptions) => void;
    onStop: () => void;
    onRename: (name: string) => void;
    /** Saves who has access; rejects with a message to show in the share dialog */
    onSaveAccess: (access: { everyone: ShareRole | null; people: { username: string; role: ShareRole }[] }) => Promise<void>;
    findPeople: (q: string) => Promise<Person[]>;
    onDelete: () => void;
    onExport: () => Promise<boolean>;
    /** Kept so existing callers still fit: adding files to a set has no button any more */
    onAddFiles?: () => void;
    actions: TableActions;
}) => {
    const s = set.summary;
    // What the signed-in user may do; sets from before sharing by person carry only "mine"
    const isOwner = set.role ? set.role === 'owner' : set.mine;
    const canEdit = set.can_edit ?? set.mine;
    const access: RuleSetAccess = set.access ?? { everyone: set.visibility === 'shared' ? 'view' : null, people: [] };
    const accessText = !isOwner
        ? `Shared by ${set.owner_name} · You can ${set.role === 'edit' ? 'edit' : 'view'}`
        : access.everyone ? `Everyone on Nightshift can ${access.everyone === 'edit' ? 'edit' : 'view'}`
        : access.people.length ? `Shared with ${names(access.people)}` : 'Private';
    const [sharing, setSharing] = useState(false);
    const [tab, setTab] = useState<'rules' | 'matrix'>('rules');
    const [stateFilter, setStateFilter] = useState<SourceFilter>('all');
    const [tacticFilter, setTacticFilter] = useState<string | null>(null);
    const [editing, setEditing] = useState(false);
    const [name, setName] = useState(set.name);
    const [confirmDelete, setConfirmDelete] = useState(false);
    const [focus, setFocus] = useState<{ key: string; n: number } | null>(null);

    // The parent gives each rule set its own instance (key), so tabs and filters start fresh per set
    const formats = [...new Set(set.sources.map(x => x.format))].join(', ');
    const files = set.sources.length === 1 ? set.sources[0].file : `${set.sources.length} files`;
    // Distinct techniques in the ATT&CK version in use, for the coverage total
    const techniqueTotal = useMemo(() => new Set(matrix.flatMap(t => t.techniques.map(x => x.t_code))).size, [matrix]);
    const warnings = set.sources.flatMap(x => x.warnings.filter(w => !w.startsWith('Read sheet')).map(w => `${x.file}: ${w}`));
    // The rules the last AI run brought nothing for, with the AI's reason, in the set's order
    const noMatch = useMemo<NoMatch[]>(() => {
        const keys = new Set(set.ai_job?.no_match_keys ?? []);
        return set.rules.filter(r => keys.has(r.key) && r.ai_no_match)
            .map(r => ({ key: r.key, ruleId: r.rule_id, name: r.name, reason: r.ai_no_match! }));
    }, [set.ai_job, set.rules]);
    // A rule opened from elsewhere (the matrix, the AI's reasons): the table, unfiltered, scrolled to it
    const openRule = (key: string) => { setTab('rules'); setStateFilter('all'); setTacticFilter(null); setFocus(f => ({ key, n: (f?.n ?? 0) + 1 })); };

    const saveName = () => {
        setEditing(false);
        if (name.trim() && name.trim() !== set.name) onRename(name.trim());
        else setName(set.name);
    };

    return (
        // At least the panel's height; the coverage matrix sizes itself to the panel below the tabs
        <div className="flex flex-col gap-4 min-w-0 min-h-full">
            <header className="flex flex-wrap items-start gap-x-6 gap-y-3">
                <div className="flex-1 min-w-[240px]">
                    {editing ? (
                        <input autoFocus value={name} onChange={e => setName(e.target.value)} onBlur={saveName} maxLength={200}
                            onKeyDown={e => { if (e.key === 'Enter') saveName(); if (e.key === 'Escape') { setName(set.name); setEditing(false); } }}
                            aria-label="Rule set name"
                            className="w-full max-w-[640px] h-10 px-2 -mx-2 rounded-lg bg-slate-950/40 border border-cyan-400/60 text-[24px] font-semibold text-white focus:outline-none" />
                    ) : (
                        <h2 className="text-[24px] font-semibold text-white tracking-[-0.01em] leading-tight text-balance [overflow-wrap:anywhere]">
                            {canEdit ? (
                                <button type="button" onClick={() => { setName(set.name); setEditing(true); }} title="Rename"
                                    className="text-left rounded-md hover:bg-white/[0.04] focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">{set.name}</button>
                            ) : set.name}
                        </h2>
                    )}
                    <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px] text-slate-400">
                        <span className="text-slate-300">{files}</span>
                        <span>{formats}</span>
                        <span>Imported {formatDate(set.created_at)}</span>
                        {set.attack_version && <span>ATT&amp;CK v{set.attack_version}</span>}
                        {/* Who has access, in words; it opens the share dialog too */}
                        <button type="button" onClick={() => setSharing(true)} aria-haspopup="dialog"
                            className="inline-flex items-center gap-1.5 rounded-sm text-slate-300 hover:text-white hover:underline underline-offset-4 decoration-cyan-400/50 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                            {isOwner && access.people.length > 0 ? (
                                <span className="flex -space-x-1.5" aria-hidden="true">
                                    {access.people.slice(0, 3).map(p => <Avatar key={p.username} person={p} size="sm" />)}
                                </span>
                            ) : access.everyone || !isOwner ? <Users size={13} className="text-cyan-300" aria-hidden="true" /> : <Lock size={13} aria-hidden="true" />}
                            {accessText}
                        </button>
                    </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                    {confirmDelete ? (
                        <div role="alertdialog" aria-label="Delete this rule set" className="flex items-center gap-2">
                            <span className="text-[13px] text-slate-200">Delete “{set.name}” for good? It cannot be undone.</span>
                            <button type="button" onClick={onDelete} disabled={busy}
                                className={`${ghost} border-rose-400/60 text-rose-200 hover:bg-rose-500/15`}>Delete</button>
                            <button type="button" onClick={() => setConfirmDelete(false)}
                                className={`${ghost} border-slate-500/40 text-slate-200 hover:text-white`}>Keep it</button>
                        </div>
                    ) : (
                        <>
                            {/* Share and Delete as one small toolbar: square icon buttons in a shared frame */}
                            <div role="group" aria-label="Rule set actions"
                                className="inline-flex items-stretch h-9 rounded-[10px] border border-slate-500/30 bg-slate-900/50 shadow-[0_1px_2px_rgba(0,0,0,0.35)]">
                                <ToolbarButton label={isOwner ? 'Share' : 'Who has access'} description={accessText}
                                    onClick={() => setSharing(true)} popup>
                                    <ShareIcon size={16} />
                                </ToolbarButton>
                                {isOwner && (
                                    <>
                                        <span className="w-px my-2 bg-slate-500/30" aria-hidden="true" />
                                        <ToolbarButton label="Delete" description="Delete this rule set" danger disabled={busy}
                                            onClick={() => setConfirmDelete(true)}>
                                            <Trash2 size={16} strokeWidth={2} />
                                        </ToolbarButton>
                                    </>
                                )}
                            </div>
                            <ExcelExportButton onExport={onExport} />
                        </>
                    )}
                </div>
            </header>

            {sharing && (
                <ShareDialog setName={set.name} owner={set.owner} ownerName={set.owner_name} me={me} myRole={isOwner ? 'owner' : set.role}
                    access={access} findPeople={findPeople} onSave={onSaveAccess} onClose={() => setSharing(false)} />
            )}

            {warnings.length > 0 && (
                <ul className="text-[13px] text-slate-400 leading-relaxed">
                    {warnings.slice(0, 4).map(w => <li key={w}>{w}</li>)}
                </ul>
            )}

            <RuleSetSummary rules={set.rules} coverage={s.coverage ?? []} techniques={s.techniques} subtechniques={s.subtechniques}
                techniqueTotal={techniqueTotal} source={stateFilter} tactic={tacticFilter} setName={set.name}
                onSource={f => { setStateFilter(f); setTab('rules'); }}
                onTactic={t => { setTacticFilter(t); setTab('rules'); }} />

            {/* The AI, right after the summary that says how many rules are not mapped: the choice, its
                progress, or a line naming the model and offering suggestions */}
            <AiSection summary={s} job={set.ai_job} model={model} mine={canEdit} choiceMade={choiceMade} busy={busy} ruleCount={set.rules.length}
                noMatch={noMatch} onOpenRule={openRule}
                onTaggedOnly={onTaggedOnly} onSuggest={onSuggest} onStop={onStop}
                onReview={() => { setTab('rules'); setStateFilter('review'); setTacticFilter(null); }} />

            <div className="flex flex-col gap-4 flex-1">
                <div role="tablist" aria-label="Views" className="flex gap-1 border-b border-cyan-500/20">
                    {([['rules', 'Rules'], ['matrix', 'Coverage matrix']] as const).map(([id, label]) => (
                        <button key={id} role="tab" type="button" aria-selected={tab === id} tabIndex={tab === id ? 0 : -1} onClick={() => setTab(id)} id={`rules-tab-${id}`} aria-controls={`rules-panel-${id}`}
                            onKeyDown={e => { if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') { const next = tab === 'rules' ? 'matrix' : 'rules'; setTab(next); (e.currentTarget.parentElement?.querySelector(`[data-tab="${next}"]`) as HTMLElement | null)?.focus(); } }}
                            data-tab={id}
                            className={cn('px-4 py-2.5 -mb-px text-[14px] border-b-2 transition-colors focus:outline-none focus-visible:text-white focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                                tab === id ? 'text-white border-cyan-400' : 'text-slate-400 border-transparent hover:text-slate-200')}>
                            {label}
                        </button>
                    ))}
                </div>
                <div role="tabpanel" id={`rules-panel-${tab}`} aria-labelledby={`rules-tab-${tab}`}>
                {tab === 'rules' ? (
                    <RulesTable rules={set.rules} sources={set.sources} lookup={lookup} mine={canEdit} busy={busy}
                        ai={{ ready: !!model?.configured, job: set.ai_job }}
                        stateFilter={stateFilter} tacticFilter={tacticFilter} onClearTactic={() => setTacticFilter(null)} onClearSource={() => setStateFilter('all')} actions={actions} focus={focus} />
                ) : (
                    <CoverageMatrixTab matrix={matrix} rules={set.rules} setName={set.name} anchorId="rules-tab-matrix" onOpenRule={openRule} />
                )}
                </div>
            </div>
        </div>
    );
};
