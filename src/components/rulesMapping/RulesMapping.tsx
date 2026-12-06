import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Reorder } from 'framer-motion';
import { AlertCircle, ArrowLeft, GripVertical, Loader2, Lock, Search, Upload, Users } from 'lucide-react';
import { cn } from '../DashboardLayout';
import { useSocAuth } from '../../contexts/AuthContext';
import { apiBase } from '../../config';
import { ImportPanel } from './ImportPanel';
import { RuleSetView } from './RuleSetView';
import type { TableActions } from './RulesTable';
import { SOURCE_COLOR, buildLookup, rulesApi } from '../../utils/rulesMapping';
import type { AiModel, MatrixTactic, RuleSet, RuleSetInfo } from '../../utils/rulesMapping';

const glass = 'bg-gradient-to-br from-slate-800/40 via-cyan-900/10 to-slate-900/40 backdrop-blur-[12px] border border-cyan-500/30 rounded-[20px]';
const SELECTED_KEY = 'rulesMapping.selected';
const choiceKey = (id: string) => `rulesMapping.taggedOnly.${id}`;
const orderKey = (user?: string) => `rulesMapping.order.${user || 'me'}`;

const readStore = (key: string) => { try { return localStorage.getItem(key); } catch { return null; } };
const writeStore = (key: string, value: string | null) => {
    try { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value); } catch { /* storage unavailable */ }
};

const message = (e: unknown) => (e instanceof Error ? e.message : 'Something went wrong');

type Mode = 'set' | 'import' | 'add-files';

// The track of a library row's progress bar: the not-yet-mapped share, a quiet step of the same teal
const TRACK = 'bg-[#00aba5]/[0.14]';

/** A set's file formats in words: "CSV", "CSV and Wazuh XML", "CSV, Sigma and Wazuh XML". */
const formatList = (formats: string[]) => {
    const unique = [...new Set(formats.filter(f => f && f !== 'Unreadable'))];
    if (unique.length <= 1) return unique[0] ?? 'an unrecognised format';
    return `${unique.slice(0, -1).join(', ')} and ${unique[unique.length - 1]}`;
};

/**
 * Detection Coverage (its own section, open to every role): a library of imported SIEM rule sets and the
 * open one, mapped to MITRE ATT&CK. onBack shows a link back to wherever it was opened from, if anywhere.
 */
export const RulesMapping = ({ onBack }: { onBack?: () => void } = {}) => {
    const { token, user } = useSocAuth();
    const me: string | undefined = user?.preferred_username;
    const [sets, setSets] = useState<RuleSetInfo[] | null>(null);
    // The library's order as the analyst arranged it, saved for them in this browser
    const [order, setOrder] = useState<string[]>(() => {
        try { const saved = JSON.parse(readStore(orderKey(me)) || '[]'); return Array.isArray(saved) ? saved.filter((x): x is string => typeof x === 'string') : []; }
        catch { return []; }
    });
    useEffect(() => { if (order.length) writeStore(orderKey(me), JSON.stringify(order.slice(0, 500))); }, [order, me]);
    // Whether the pointer is dragging a row (so letting go is not a click), and where a keyboard move went
    const dragged = useRef(false);
    const [moved, setMoved] = useState('');
    const [selected, setSelected] = useState<string | null>(() => readStore(SELECTED_KEY));
    const [current, setCurrent] = useState<RuleSet | null>(null);
    const [matrix, setMatrix] = useState<MatrixTactic[]>([]);
    const [matrixFailed, setMatrixFailed] = useState(false);
    const [model, setModel] = useState<AiModel | null>(null);
    const [mode, setMode] = useState<Mode>('set');
    const [loadingSet, setLoadingSet] = useState(false);
    const [busy, setBusy] = useState(false);
    const [importError, setImportError] = useState<string | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [choiceTick, setChoiceTick] = useState(0);
    const [query, setQuery] = useState('');

    const lookup = useMemo(() => buildLookup(matrix), [matrix]);

    // The library, the ATT&CK matrix and the AI model, once
    useEffect(() => {
        if (!token) return;
        rulesApi.list(token).then(list => {
            setSets(list);
            if (!list.length) setMode('import');
            else setSelected(prev => (prev && list.some(s => s.id === prev) ? prev : list[0].id));
        }).catch(e => { setSets([]); setError(message(e)); });
        fetch(`${apiBase()}/api/mitre/matrix`, { headers: { Authorization: `Bearer ${token}` } })
            .then(r => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
            .then((m: MatrixTactic[]) => { setMatrix(m); setMatrixFailed(!m.length); })
            .catch(() => setMatrixFailed(true));
        rulesApi.aiModel(token).then(setModel).catch(() => setModel(null));
    }, [token]);

    // Keep the library row of a set in step with the open set (without carrying its rules)
    const remember = useCallback((info: RuleSetInfo | RuleSet) => {
        const { rules: _rules, ...entry } = info as RuleSet;
        void _rules;
        setSets(prev => {
            if (!prev) return [entry];
            return prev.some(s => s.id === entry.id) ? prev.map(s => (s.id === entry.id ? { ...s, ...entry } : s)) : [entry, ...prev];
        });
    }, []);

    // The open rule set
    useEffect(() => {
        writeStore(SELECTED_KEY, selected);
        if (!token || !selected) { setCurrent(null); return; }
        if (current?.id === selected) return;
        setLoadingSet(true);
        rulesApi.get(token, selected)
            .then(set => { setCurrent(set); setError(null); })
            .catch(e => { setCurrent(null); setError(message(e)); })
            .finally(() => setLoadingSet(false));
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [selected, token]);

    // Follow the AI job while it runs
    const running = current?.ai_job?.status === 'running';
    useEffect(() => {
        if (!running || !token || !current) return;
        const id = current.id;
        const timer = window.setInterval(() => {
            rulesApi.get(token, id).then(set => { setCurrent(prev => (prev?.id === id ? set : prev)); remember(set); }).catch(() => undefined);
        }, 3000);
        return () => window.clearInterval(timer);
    }, [running, token, current?.id, remember]); // eslint-disable-line react-hooks/exhaustive-deps

    const apply = (set: RuleSet) => { setCurrent(set); remember(set); setError(null); };

    const run = async (work: () => Promise<void>) => {
        setBusy(true);
        try { await work(); } catch (e) { setError(message(e)); } finally { setBusy(false); }
    };

    const importFiles = (files: File[], name: string) => {
        if (!token) return;
        setBusy(true);
        setImportError(null);
        const request = mode === 'add-files' && current ? rulesApi.addFiles(token, current.id, files) : rulesApi.importFiles(token, files, name);
        request.then(set => {
            apply(set);
            setSelected(set.id);
            setMode('set');
        }).catch(e => setImportError(message(e))).finally(() => setBusy(false));
    };

    const actions: TableActions = {
        review: (rule, mapping, action) => run(async () => { if (token && current) apply(await rulesApi.review(token, current.id, [{ rule, mapping, action }])); }),
        bulk: (action, minConfidence) => run(async () => { if (token && current) apply(await rulesApi.review(token, current.id, [], { action, min_confidence: minConfidence })); }),
        add: (rule, tactic, code, replaces) => run(async () => { if (token && current) apply(await rulesApi.addMapping(token, current.id, rule, { tactic, technique: code, replaces })); }),
        remove: (rule, mapping) => run(async () => { if (token && current) apply(await rulesApi.removeMapping(token, current.id, rule, mapping)); }),
        // One rule, whatever its state: the AI runs in the background like a whole-set run
        suggest: rule => run(async () => { if (token && current) updateInfo(await rulesApi.startSuggestions(token, current.id, true, { rules: [rule] })); }),
    };

    function updateInfo(info: RuleSetInfo) {
        setCurrent(prev => (prev && prev.id === info.id ? { ...prev, ...info } : prev));
        remember(info);
    }

    const deleteCurrent = () => run(async () => {
        if (!token || !current) return;
        await rulesApi.remove(token, current.id);
        writeStore(choiceKey(current.id), null);
        const rest = (sets ?? []).filter(s => s.id !== current.id);
        setSets(rest);
        setCurrent(null);
        setSelected(rest[0]?.id ?? null);
        if (!rest.length) setMode('import');
    });

    // Resolves true once the workbook is downloaded (the button then confirms it)
    const exportCurrent = async (): Promise<boolean> => {
        if (!token || !current) return false;
        try { await rulesApi.exportExcel(token, current.id, current.name); setError(null); return true; }
        catch (e) { setError(message(e)); return false; }
    };

    // The analyst's own order of the library (dragged by hand), kept per user in this browser; sets not
    // placed yet (newly imported or shared) come first, newest first, as the server lists them
    const ordered = (list: RuleSetInfo[]) => {
        const at = new Map(order.map((id, i) => [id, i]));
        return [...list].sort((a, b) => {
            const pa = at.get(a.id), pb = at.get(b.id);
            if (pa === undefined || pb === undefined) return pa === pb ? 0 : pa === undefined ? -1 : 1;
            return pa - pb;
        });
    };
    const reorder = (ids: string[]) => setOrder(prev => [...ids, ...prev.filter(id => !ids.includes(id))]);
    const mine = ordered((sets ?? []).filter(s => s.mine));
    const others = ordered((sets ?? []).filter(s => !s.mine));
    // "Keep tagged rules only" is remembered per set in this browser (choiceTick re-reads it)
    const choiceMade = !!current && choiceTick >= 0 && readStore(choiceKey(current.id)) === '1';

    const q = query.trim().toLowerCase();
    const matching = (s: RuleSetInfo) => !q || s.name.toLowerCase().includes(q);

    /**
     * One rule set in the library: its name and who sees it, what it holds, then how far its mapping
     * has come, in words beside a thin bar (mapped in teal, waiting for review in amber).
     */
    const libraryRow = (s: RuleSetInfo) => {
        const active = mode === 'set' && s.id === selected;
        const total = s.summary.rules ?? 0;
        const mapped = s.summary.mapped ?? 0;
        const review = s.summary.review ?? 0;
        const share = (n: number) => (total ? (n / total) * 100 : 0);
        return (
                // A drag that ends on the row is not a click
                <button type="button" onClick={() => { if (dragged.current) return; setSelected(s.id); setMode('set'); }} aria-current={active ? 'page' : undefined}
                    className={cn('w-full text-left rounded-xl px-3 py-3 flex flex-col gap-2 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                        active ? 'bg-cyan-500/[0.10] ring-1 ring-inset ring-cyan-400/45' : 'hover:bg-white/[0.04]')}>
                    <span className="flex items-start gap-3">
                        <span className={cn('flex-1 min-w-0 text-[14px] font-semibold leading-snug line-clamp-2 [overflow-wrap:anywhere]', active ? 'text-white' : 'text-slate-100')}>{s.name}</span>
                        <span className="shrink-0 mt-[3px] inline-flex items-center gap-1 text-[12px] text-slate-400">
                            {s.visibility === 'shared' || s.access?.people.length || !s.mine ? <Users size={12} className="text-cyan-300" aria-hidden="true" /> : <Lock size={12} aria-hidden="true" />}
                            {!s.mine ? s.owner_name
                                : s.visibility === 'shared' ? 'Everyone'
                                : s.access?.people.length ? `${s.access.people.length} ${s.access.people.length === 1 ? 'person' : 'people'}`
                                : 'Private'}
                        </span>
                    </span>
                    <span className="text-[13px] text-slate-400 truncate">
                        {total.toLocaleString()} {total === 1 ? 'rule' : 'rules'} from {formatList(s.sources.map(x => x.format))}
                    </span>
                    <span className="flex flex-col gap-1.5 pt-0.5">
                        <span className={cn('flex h-1 w-full rounded-full overflow-hidden gap-[2px]', TRACK)} aria-hidden="true">
                            {mapped > 0 && <span className="h-full rounded-full" style={{ width: `${share(mapped)}%`, background: SOURCE_COLOR.file }} />}
                            {review > 0 && <span className="h-full rounded-full" style={{ width: `${share(review)}%`, background: SOURCE_COLOR.review }} />}
                        </span>
                        <span className="flex items-center justify-between gap-2 text-[12px] tabular-nums">
                            <span className="text-slate-300">{Math.round(share(mapped))}% mapped</span>
                            {review > 0 && <span className="text-amber-200">{review.toLocaleString()} to review</span>}
                        </span>
                    </span>
                </button>
        );
    };

    /** Moves a rule set one place up or down from the keyboard, and says where it went. */
    const moveByKey = (list: RuleSetInfo[], index: number, e: React.KeyboardEvent) => {
        if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
        e.preventDefault();
        const to = index + (e.key === 'ArrowUp' ? -1 : 1);
        if (to < 0 || to >= list.length) return;
        const ids = list.map(s => s.id);
        [ids[index], ids[to]] = [ids[to], ids[index]];
        reorder(ids);
        setMoved(`${list[index].name}, position ${to + 1} of ${list.length}`);
    };

    /**
     * A group of the library. Rows can be dragged by hand to change their place (or moved with the arrow
     * keys from the grip that shows in the margin); while a search filters the list, it stays as it is.
     */
    const libraryList = (list: RuleSetInfo[]) => {
        if (q || list.length < 2) {
            return <ul className="flex flex-col gap-1">{list.filter(matching).map(s => <li key={s.id}>{libraryRow(s)}</li>)}</ul>;
        }
        return (
            <Reorder.Group as="ul" axis="y" values={list.map(s => s.id)} onReorder={reorder} className="flex flex-col gap-1">
                {list.map((s, i) => (
                    <Reorder.Item key={s.id} value={s.id} as="li" className="group/drag relative rounded-xl select-none"
                        style={{ backgroundColor: 'rgba(8, 20, 30, 0)' }}
                        whileDrag={{ scale: 1.02, zIndex: 10, backgroundColor: 'rgba(8, 20, 30, 0.96)', boxShadow: '0 12px 28px rgba(0, 0, 0, 0.45)' }}
                        onDragStart={() => { dragged.current = true; }}
                        onDragEnd={() => { window.setTimeout(() => { dragged.current = false; }, 0); }}>
                        {libraryRow(s)}
                        <button type="button" aria-label={`Move ${s.name}`} aria-describedby="rule-set-move-hint" title="Drag to reorder"
                            onKeyDown={e => moveByKey(list, i, e)}
                            className="absolute -left-2.5 top-1/2 -translate-y-1/2 w-2.5 h-8 inline-flex items-center justify-center rounded text-slate-300 opacity-0 group-hover/drag:opacity-100 focus-visible:opacity-100 hover:text-white cursor-grab active:cursor-grabbing focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                            <GripVertical size={12} aria-hidden="true" />
                        </button>
                    </Reorder.Item>
                ))}
            </Reorder.Group>
        );
    };

    return (
        <div className="h-full min-h-0 grid grid-cols-1 lg:grid-cols-[260px_minmax(0,1fr)] 2xl:grid-cols-[340px_minmax(0,1fr)] gap-4 p-5">
            <aside className={cn(glass, 'min-h-0 flex flex-col overflow-hidden')} aria-label="Rule sets">
                <div className={cn('px-4 pb-4 flex flex-col gap-3 border-b border-cyan-500/15', onBack ? 'pt-3' : 'pt-4')}>
                    {onBack && (
                        <button type="button" onClick={onBack}
                            className="self-start -ml-2 h-8 px-2 rounded-lg inline-flex items-center gap-1.5 text-[13px] text-slate-400 hover:text-white hover:bg-white/[0.05] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                            <ArrowLeft size={15} aria-hidden="true" /> ATT&amp;CK heatmap
                        </button>
                    )}
                    <div className="flex items-center justify-between gap-3">
                        <div className="flex items-center gap-2 min-w-0">
                            <h1 className="text-[18px] font-semibold text-white">Rule sets</h1>
                            {sets && sets.length > 0 && (
                                <span className="min-w-[24px] h-6 px-2 rounded-full bg-white/[0.07] text-[12px] font-semibold text-slate-200 tabular-nums inline-flex items-center justify-center">
                                    <span aria-hidden="true">{sets.length}</span>
                                    <span className="sr-only">{`${sets.length} rule ${sets.length === 1 ? 'set' : 'sets'}`}</span>
                                </span>
                            )}
                        </div>
                        <button type="button" onClick={() => { setImportError(null); setMode('import'); }} aria-pressed={mode === 'import'}
                            className={cn('h-9 px-3.5 rounded-[10px] border text-[13px] font-semibold inline-flex items-center gap-2 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70',
                                mode === 'import' ? 'border-cyan-300/70 bg-cyan-500/[0.22] text-white' : 'border-cyan-400/55 bg-cyan-500/[0.12] text-cyan-50 hover:bg-cyan-500/[0.22] hover:border-cyan-300/70')}>
                            <Upload size={14} aria-hidden="true" /> Import rules
                        </button>
                    </div>
                    {sets && sets.length > 6 && (
                        <div className="flex items-center gap-2 h-9 px-3 rounded-[10px] border border-cyan-500/20 bg-slate-950/40 focus-within:border-cyan-400/60">
                            <Search size={14} className="text-slate-400 shrink-0" aria-hidden="true" />
                            <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search rule sets…" aria-label="Search rule sets"
                                autoComplete="off" spellCheck={false} name="rule-set-search"
                                className="flex-1 min-w-0 bg-transparent text-[14px] text-white placeholder:text-slate-400 focus:outline-none" />
                        </div>
                    )}
                </div>
                <div className="flex-1 min-h-0 overflow-y-auto cyber-scrollbar px-2.5 py-3 flex flex-col">
                    {sets === null && <div className="flex justify-center py-10" role="status"><Loader2 className="motion-safe:animate-spin text-cyan-400" size={20} /><span className="sr-only">Loading rule sets…</span></div>}
                    {sets && !sets.length && (
                        <p className="px-2 py-3 text-[14px] text-slate-400 leading-relaxed">
                            Your imported rule sets appear here. Only you see them until you share one.
                        </p>
                    )}
                    {others.length > 0 && mine.length > 0 && <h2 className="px-3 pb-1.5 text-[12px] font-medium text-slate-400">Your rule sets</h2>}
                    {mine.length > 0 && libraryList(mine)}
                    {others.length > 0 && <>
                        <h2 className={cn('px-3 pb-1.5 text-[12px] font-medium text-slate-400', mine.length > 0 && 'pt-4')}>Shared with you</h2>
                        {libraryList(others)}
                    </>}
                    <span id="rule-set-move-hint" className="sr-only">Drag to change its place in the list, or use the up and down arrow keys.</span>
                    <span role="status" aria-live="polite" className="sr-only">{moved}</span>
                    {q && sets && !sets.some(matching) && (
                        <p className="px-3 py-3 text-[13px] text-slate-400">No rule set matches “{query.trim()}”.</p>
                    )}
                </div>
                {sets && sets.length > 0 && (
                    <p className="px-4 py-3 border-t border-cyan-500/10 flex items-start gap-2 text-[12px] text-slate-400 leading-relaxed">
                        <Lock size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
                        A private set is seen only by whoever imported it. Share it with chosen people, or with everyone on Nightshift.
                    </p>
                )}
            </aside>

            <section className={cn(glass, 'min-h-0 overflow-y-auto cyber-scrollbar p-6')}>
                {error && (
                    <div role="alert" className="mb-4 flex items-start gap-3 rounded-xl border border-slate-400/30 bg-slate-900/40 px-4 py-2.5">
                        <AlertCircle size={16} className="mt-0.5 shrink-0 text-slate-300" />
                        <p className="flex-1 text-[14px] text-slate-200">{error}</p>
                        <button type="button" onClick={() => setError(null)} className="text-[13px] text-slate-300 hover:text-white focus:outline-none focus-visible:underline">Dismiss</button>
                    </div>
                )}
                {mode === 'import' && (
                    <ImportPanel key="new" title="Import rules"
                        intro="Upload a rules export from your SIEM. Nightshift reads each rule’s ATT&CK tags and maps them onto the matrix; rules without tags can get AI suggestions you review."
                        askName busy={busy} error={importError} onImport={importFiles}
                        onCancel={sets && sets.length ? () => setMode('set') : undefined} />
                )}
                {mode === 'add-files' && current && (
                    <ImportPanel key="add" title={`Add files to ${current.name}`}
                        intro="The rules in these files join this rule set and are mapped the same way."
                        askName={false} busy={busy} error={importError} onImport={importFiles} onCancel={() => setMode('set')} />
                )}
                {mode === 'set' && (
                    loadingSet && !current ? (
                        <div className="h-full flex items-center justify-center"><Loader2 className="motion-safe:animate-spin text-cyan-400" size={22} /></div>
                    ) : current && matrixFailed ? (
                        <div role="alert" className="max-w-[60ch] flex items-start gap-3 rounded-xl border border-slate-400/30 bg-slate-900/40 px-4 py-3 text-[14px] text-slate-200 leading-relaxed">
                            <AlertCircle size={16} className="mt-1 shrink-0 text-slate-300" />
                            The MITRE ATT&amp;CK data could not be loaded, so this rule set cannot be shown. Reload the page; if it keeps failing, check that the backend is running.
                        </div>
                    ) : current && matrix.length > 0 ? (
                        <RuleSetView key={current.id} set={current} matrix={matrix} lookup={lookup} model={model} busy={busy}
                            choiceMade={choiceMade}
                            onTaggedOnly={() => { writeStore(choiceKey(current.id), '1'); setChoiceTick(t => t + 1); }}
                            onSuggest={(retry, opts) => run(async () => { if (token) updateInfo(await rulesApi.startSuggestions(token, current.id, retry, opts)); })}
                            onStop={() => run(async () => { if (token) updateInfo(await rulesApi.cancelSuggestions(token, current.id)); })}
                            onRename={name => run(async () => { if (token) updateInfo(await rulesApi.update(token, current.id, { name })); })}
                            me={me}
                            findPeople={q => token ? rulesApi.people(token, q) : Promise.resolve([])}
                            onSaveAccess={async body => { if (token) updateInfo(await rulesApi.setAccess(token, current.id, body)); }}
                            onDelete={deleteCurrent}
                            onExport={exportCurrent}
                            onAddFiles={() => { setImportError(null); setMode('add-files'); }}
                            actions={actions} />
                    ) : current ? (
                        <div className="h-full flex items-center justify-center"><Loader2 className="motion-safe:animate-spin text-cyan-400" size={22} /></div>
                    ) : null
                )}
            </section>
        </div>
    );
};
