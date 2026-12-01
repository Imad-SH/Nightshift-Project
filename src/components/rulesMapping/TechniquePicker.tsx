import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { AttackItem, AttackLookup } from '../../utils/rulesMapping';

/** Search ATT&CK by ID or name, then pick the tactic when the technique sits in several. */
export const TechniquePicker = ({ lookup, onPick, onCancel, busy }: {
    lookup: AttackLookup;
    onPick: (tactic: string, code: string) => void;
    onCancel: () => void;
    busy: boolean;
}) => {
    const [query, setQuery] = useState('');
    const [open, setOpen] = useState<string | null>(null);

    const results = useMemo(() => {
        const q = query.trim().toLowerCase();
        if (q.length < 2) return [] as AttackItem[];
        return lookup.items.filter(i => i.id.toLowerCase().includes(q) || i.name.toLowerCase().includes(q)).slice(0, 24);
    }, [query, lookup]);

    const choose = (item: AttackItem) => {
        if (item.tactics.length === 1) onPick(item.tactics[0], item.id);
        else setOpen(open === item.id ? null : item.id);
    };

    return (
        <div className="rounded-xl border border-cyan-500/30 bg-slate-950/40 p-3 flex flex-col gap-2"
            onKeyDown={e => { if (e.key === 'Escape') { e.stopPropagation(); onCancel(); } }}>
            <div className="flex items-center gap-2">
                <div className="flex-1 flex items-center gap-2 h-9 px-3 rounded-[10px] border border-cyan-500/25 bg-slate-950/50 focus-within:border-cyan-400/70">
                    <Search size={14} className="text-slate-400 shrink-0" />
                    <input autoFocus value={query} onChange={e => { setQuery(e.target.value); setOpen(null); }}
                        placeholder="Technique ID or name, e.g. T1110 or brute force…" aria-label="Find a technique" autoComplete="off" spellCheck={false}
                        className="flex-1 min-w-0 bg-transparent text-[14px] text-white placeholder:text-slate-400 focus:outline-none" />
                </div>
                <button type="button" onClick={onCancel}
                    className="h-9 px-3 rounded-[10px] text-[13px] text-slate-300 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                    Cancel
                </button>
            </div>
            {query.trim().length >= 2 && (
                <ul className="max-h-64 overflow-y-auto overscroll-contain cyber-scrollbar flex flex-col" role="listbox" aria-label="Techniques">
                    {results.length === 0 && <li className="px-2 py-2 text-[13px] text-slate-400">No technique matches.</li>}
                    {results.map(item => {
                        const parent = item.parent ? lookup.item(item.parent) : undefined;
                        return (
                            <li key={item.id} className="flex flex-col">
                                <button type="button" disabled={busy} onClick={() => choose(item)} role="option" aria-selected={open === item.id}
                                    className="w-full text-left px-2 py-1.5 rounded-lg hover:bg-cyan-500/10 focus:outline-none focus-visible:bg-cyan-500/15 flex items-baseline gap-2.5">
                                    <span translate="no" className="font-mono text-[12px] text-cyan-300 w-[74px] shrink-0">{item.id}</span>
                                    <span className="text-[14px] text-slate-100">
                                        {parent ? <><span className="text-slate-400">{parent.name}: </span>{item.name}</> : item.name}
                                    </span>
                                    {item.tactics.length > 1 && <span className="ml-auto text-[12px] text-slate-400 shrink-0">{item.tactics.length} tactics</span>}
                                </button>
                                {open === item.id && (
                                    <div className="flex flex-wrap gap-1.5 pl-[92px] pb-2 pt-1">
                                        {item.tactics.map(t => (
                                            <button key={t} type="button" disabled={busy} onClick={() => onPick(t, item.id)}
                                                className="h-7 px-2.5 rounded-md border border-cyan-500/35 text-[13px] text-cyan-100 hover:bg-cyan-500/15 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                                                {lookup.tacticName(t)}
                                            </button>
                                        ))}
                                    </div>
                                )}
                            </li>
                        );
                    })}
                </ul>
            )}
        </div>
    );
};
