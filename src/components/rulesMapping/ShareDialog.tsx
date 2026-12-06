import { useEffect, useRef, useState } from 'react';
import type { ComponentType } from 'react';
import { createPortal } from 'react-dom';
import { AlertCircle, Check, ChevronDown, Eye, Loader2, Lock, Pencil, UserMinus, Users, X } from 'lucide-react';
import { cn } from '../DashboardLayout';
import type { Person, RuleSetAccess, ShareRole } from '../../utils/rulesMapping';

type Icon = ComponentType<{ size?: number; className?: string; 'aria-hidden'?: boolean | 'true' }>;
interface Choice<T extends string> { value: T; label: string; icon: Icon; hint?: string; divider?: boolean }

/** What each level of access lets someone do, with its icon: an eye to look, a pen to change. */
const ROLES: Choice<ShareRole>[] = [
    { value: 'view', label: 'Can view', icon: Eye, hint: 'Open the rules and the matrix, export to Excel' },
    { value: 'edit', label: 'Can edit', icon: Pencil, hint: 'Also rename it, review AI suggestions and change mappings' },
];
const PERSON_CHOICES: Choice<ShareRole | 'remove'>[] = [...ROLES, { value: 'remove', label: 'Remove access', icon: UserMinus, divider: true }];
const GENERAL: Choice<'people' | 'everyone'>[] = [
    { value: 'people', label: 'Only people with access', icon: Lock, hint: 'Only the people listed can open it' },
    { value: 'everyone', label: 'Everyone on Nightshift', icon: Users, hint: 'Everyone who signs in can open it' },
];
const roleChoice = (role: ShareRole) => ROLES.find(r => r.value === role)!;

/**
 * A dropdown whose choices carry an icon and a short description (a native select shows neither).
 * Keyboard: arrows move, Enter picks, Escape closes without closing the dialog around it.
 */
function ChoiceMenu<T extends string>({ value, choices, onChange, label, disabled, className }: {
    value: T; choices: Choice<T>[]; onChange: (value: T) => void; label: string; disabled?: boolean; className?: string;
}) {
    const [open, setOpen] = useState(false);
    const [upward, setUpward] = useState(false);
    const box = useRef<HTMLDivElement>(null);
    const trigger = useRef<HTMLButtonElement>(null);
    const items = useRef<(HTMLButtonElement | null)[]>([]);
    const current = choices.find(c => c.value === value) ?? choices[0];
    const CurrentIcon = current.icon;

    useEffect(() => {
        if (!open) return;
        items.current[Math.max(0, choices.findIndex(c => c.value === value))]?.focus();
        const away = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
        document.addEventListener('mousedown', away);
        return () => document.removeEventListener('mousedown', away);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [open]);

    const show = () => {
        // Opens upward when the window has no room below for it
        const rect = trigger.current?.getBoundingClientRect();
        const need = choices.length * 58 + 16;
        setUpward(!!rect && rect.bottom + need > window.innerHeight && rect.top > need);
        setOpen(true);
    };
    const choose = (next: T) => { setOpen(false); trigger.current?.focus(); if (next !== value) onChange(next); };
    const onKey = (e: React.KeyboardEvent) => {
        if (!open) return;
        if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); setOpen(false); trigger.current?.focus(); }
        else if (e.key === 'Tab') setOpen(false);
        else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            const live = items.current.filter((b): b is HTMLButtonElement => !!b);
            const at = live.indexOf(document.activeElement as HTMLButtonElement);
            live[(at + (e.key === 'ArrowDown' ? 1 : live.length - 1)) % live.length]?.focus();
        }
    };

    return (
        <div ref={box} className="relative" onKeyDown={onKey}>
            <button ref={trigger} type="button" aria-haspopup="listbox" aria-expanded={open} aria-label={`${label}: ${current.label}`}
                disabled={disabled} onClick={() => (open ? setOpen(false) : show())}
                className={cn('h-9 w-full rounded-[10px] bg-slate-950/40 border border-cyan-500/25 pl-2.5 pr-2 text-[13px] text-slate-100 inline-flex items-center gap-2 transition-colors hover:border-cyan-400/50 focus:outline-none focus-visible:border-cyan-400/70 focus-visible:ring-2 focus-visible:ring-cyan-300/40 disabled:opacity-50', className)}>
                <CurrentIcon size={14} className="shrink-0 text-cyan-300" aria-hidden="true" />
                <span className="flex-1 min-w-0 text-left truncate">{current.label}</span>
                <ChevronDown size={14} aria-hidden="true" className={cn('shrink-0 text-slate-400 transition-transform duration-150', open && 'rotate-180')} />
            </button>
            {open && (
                <div role="listbox" aria-label={label}
                    className={cn('tip-rise absolute right-0 z-20 w-max min-w-full max-w-[min(320px,calc(100vw-48px))] rounded-xl border border-cyan-500/25 bg-slate-950/95 p-1 shadow-[0_14px_36px_rgba(0,0,0,0.55)]',
                        upward ? 'bottom-full mb-1.5' : 'top-full mt-1.5')}>
                    {choices.map((c, i) => {
                        const ChoiceIcon = c.icon;
                        const selected = c.value === value;
                        return (
                            <div key={c.value}>
                                {c.divider && <div className="my-1 h-px bg-cyan-500/15" aria-hidden="true" />}
                                <button ref={el => { items.current[i] = el; }} type="button" role="option" aria-selected={selected} onClick={() => choose(c.value)}
                                    className="w-full text-left flex items-start gap-2.5 rounded-lg px-2.5 py-2 hover:bg-cyan-500/10 focus:outline-none focus-visible:bg-cyan-500/10 focus-visible:ring-1 focus-visible:ring-cyan-300/60">
                                    <ChoiceIcon size={15} aria-hidden="true" className={cn('mt-0.5 shrink-0', c.value === 'remove' ? 'text-slate-300' : 'text-cyan-300')} />
                                    <span className="flex-1 min-w-0 flex flex-col gap-0.5">
                                        <span className="text-[13px] text-slate-100">{c.label}</span>
                                        {c.hint && <span className="text-[12px] text-slate-400 leading-snug">{c.hint}</span>}
                                    </span>
                                    {selected && <Check size={14} aria-hidden="true" className="mt-0.5 shrink-0 text-cyan-300" />}
                                </button>
                            </div>
                        );
                    })}
                </div>
            )}
        </div>
    );
}

/** A level of access as plain text with its icon, for those who cannot change it. */
const RoleText = ({ role }: { role: ShareRole }) => {
    const { icon: RoleIcon, label } = roleChoice(role);
    return <span className="inline-flex items-center gap-1.5 text-[13px] text-slate-300"><RoleIcon size={14} className="text-cyan-300" aria-hidden="true" />{label}</span>;
};

/** Calm tints for avatars, picked from the username so a person keeps theirs (amber stays for AI review). */
const TINTS = ['bg-cyan-500/20 text-cyan-100', 'bg-teal-500/20 text-teal-100', 'bg-sky-500/20 text-sky-100',
    'bg-indigo-500/25 text-indigo-100', 'bg-slate-500/30 text-slate-100'];
const tint = (key: string) => TINTS[[...key].reduce((n, c) => (n * 31 + c.charCodeAt(0)) >>> 0, 7) % TINTS.length];
const initials = (name: string) => name.trim().split(/[\s._-]+/).filter(Boolean).slice(0, 2).map(w => w[0]!.toUpperCase()).join('') || '?';

/** A person's initials in a circle; their full name is said by the text beside it, or by the label. */
export const Avatar = ({ person, size = 'md', label }: { person: Person; size?: 'sm' | 'md'; label?: boolean }) => (
    <span aria-hidden={label ? undefined : true} role={label ? 'img' : undefined} aria-label={label ? person.name : undefined}
        title={label ? person.name : undefined}
        className={cn('shrink-0 inline-flex items-center justify-center rounded-full font-semibold select-none', tint(person.username),
            size === 'sm' ? 'w-6 h-6 text-[10px] ring-2 ring-slate-900' : 'w-8 h-8 text-[12px]')}>
        {initials(person.name)}
    </span>
);

/** "Share": an open square with a curved arrow leaving it, drawn like the Lucide icons around it. */
export const ShareIcon = ({ size = 16 }: { size?: number }) => (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
        strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M12 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-6" />
        <path d="M9 15v-1a6 6 0 0 1 6-6h6" />
        <path d="m17 4 4 4-4 4" />
    </svg>
);

const ghost = 'h-9 px-3.5 rounded-[10px] border border-slate-500/40 text-[13px] font-medium text-slate-200 hover:border-slate-300/60 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50';
const primary = 'h-9 px-4 rounded-[10px] bg-cyan-500 text-[13px] font-semibold text-slate-950 hover:bg-cyan-400 inline-flex items-center gap-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/80 disabled:opacity-40 disabled:cursor-not-allowed';

/**
 * Who has access to a rule set, like a document's share dialog. The owner adds people (each able to
 * view or edit) and chooses whether everyone on Nightshift can open it; changes to people already in
 * the list save at once, new people once "Share" is pressed. Others see the same list, read-only.
 */
export const ShareDialog = ({ setName, owner, ownerName, me, myRole, access, findPeople, onSave, onClose }: {
    setName: string;
    owner: string;
    ownerName: string;
    /** The signed-in user's username, marked "(you)" in the list */
    me?: string;
    /** What the signed-in user may do: only the owner changes access */
    myRole: 'owner' | ShareRole | null | undefined;
    access: RuleSetAccess;
    findPeople: (q: string) => Promise<Person[]>;
    /** Saves who has access; rejects with a message to show */
    onSave: (access: { everyone: ShareRole | null; people: { username: string; role: ShareRole }[] }) => Promise<void>;
    onClose: () => void;
}) => {
    const isOwner = myRole === 'owner';
    const [query, setQuery] = useState('');
    const [results, setResults] = useState<Person[] | null>(null);
    const [searching, setSearching] = useState(false);
    const [listOpen, setListOpen] = useState(false);
    const [active, setActive] = useState(0);
    const [picked, setPicked] = useState<Person[]>([]);
    const [addRole, setAddRole] = useState<ShareRole>('view');
    const [saving, setSaving] = useState(false);
    const [status, setStatus] = useState<{ kind: 'saved' | 'error'; text: string } | null>(null);
    const [confirmDiscard, setConfirmDiscard] = useState(false);
    const input = useRef<HTMLInputElement>(null);
    const closeButton = useRef<HTMLButtonElement>(null);
    const timer = useRef<number | undefined>(undefined);
    const seq = useRef(0);

    // Focus goes in (to the people field, or Close for a read-only list) and back to the opener after
    useEffect(() => {
        const opener = document.activeElement as HTMLElement | null;
        (isOwner ? input.current : closeButton.current)?.focus();
        return () => { window.clearTimeout(timer.current); if (opener?.isConnected) opener.focus(); };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const search = (q: string) => {
        window.clearTimeout(timer.current);
        const mine = ++seq.current;
        setSearching(true);
        timer.current = window.setTimeout(() => {
            findPeople(q.trim())
                .then(found => { if (mine === seq.current) { setResults(found); setActive(0); } })
                .catch(() => { if (mine === seq.current) setResults([]); })
                .finally(() => { if (mine === seq.current) setSearching(false); });
        }, q.trim() ? 180 : 0);
    };

    const taken = new Set([owner, ...access.people.map(p => p.username), ...picked.map(p => p.username)]);
    const candidates = (results ?? []).filter(p => !taken.has(p.username));
    const listId = 'share-people-list';

    const save = async (next: RuleSetAccess) => {
        setSaving(true);
        setStatus(null);
        try {
            await onSave({ everyone: next.everyone, people: next.people.map(p => ({ username: p.username, role: p.role })) });
            setStatus({ kind: 'saved', text: 'Saved' });
            return true;
        } catch (e) {
            setStatus({ kind: 'error', text: e instanceof Error ? e.message : 'Sharing could not be saved' });
            return false;
        } finally {
            setSaving(false);
        }
    };

    const pick = (person: Person) => {
        setPicked(prev => [...prev, person]);
        setQuery('');
        setListOpen(false);
        setStatus(null);
        input.current?.focus();
    };

    const share = async () => {
        if (!picked.length) return false;
        const ok = await save({ everyone: access.everyone, people: [...access.people, ...picked.map(p => ({ ...p, role: addRole }))] });
        if (ok) { setPicked([]); setConfirmDiscard(false); }
        return ok;
    };

    const requestClose = () => { if (picked.length) setConfirmDiscard(true); else onClose(); };

    const changePerson = (username: string, value: ShareRole | 'remove') => save({
        everyone: access.everyone,
        people: value === 'remove' ? access.people.filter(p => p.username !== username)
            : access.people.map(p => p.username === username ? { ...p, role: value } : p),
    });

    const onInputKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
        if (e.key === 'ArrowDown') { e.preventDefault(); if (!listOpen) { setListOpen(true); if (!results) search(query); } else setActive(a => Math.min(a + 1, candidates.length - 1)); }
        else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(a => Math.max(a - 1, 0)); }
        else if (e.key === 'Enter') { if (listOpen && candidates[active]) { e.preventDefault(); pick(candidates[active]); } }
        else if (e.key === 'Escape' && listOpen) { e.stopPropagation(); setListOpen(false); }
        else if (e.key === 'Backspace' && !query && picked.length) setPicked(prev => prev.slice(0, -1));
    };

    // Tab stays inside the dialog; Escape closes it (after the people list, which closes first)
    const onDialogKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
        if (e.key === 'Escape') { e.preventDefault(); requestClose(); return; }
        if (e.key !== 'Tab') return;
        const focusable = [...e.currentTarget.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), select:not([disabled])')];
        if (!focusable.length) return;
        const first = focusable[0], last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };

    const youCan = myRole === 'edit' ? 'view and change it' : 'view it';

    return createPortal(
        <div className="fixed inset-0 z-[9999] bg-slate-950/80 backdrop-blur-sm overflow-y-auto overscroll-contain p-4 flex items-start sm:items-center justify-center"
            onMouseDown={e => { if (e.target === e.currentTarget) requestClose(); }}>
            <div role="dialog" aria-modal="true" aria-labelledby="share-title" aria-describedby="share-intro" onKeyDown={onDialogKey}
                className="w-full max-w-[620px] my-auto rounded-[20px] border border-cyan-500/30 bg-slate-900 bg-gradient-to-br from-slate-800/40 via-cyan-900/10 to-slate-900/40 shadow-[0_20px_50px_rgba(0,0,0,0.5)] flex flex-col">
                <header className="flex items-start gap-3 px-6 pt-5 pb-4">
                    <div className="flex-1 min-w-0">
                        <h2 id="share-title" className="text-[18px] font-semibold text-white leading-snug text-balance [overflow-wrap:anywhere]">
                            {isOwner ? <>Share “{setName}”</> : <>Who has access to “{setName}”</>}
                        </h2>
                        <p id="share-intro" className="mt-1 text-[13px] text-slate-400 leading-relaxed">
                            {isOwner ? 'Choose who can open this rule set, and whether they can change it.'
                                : `Shared by ${ownerName}. You can ${youCan}.`}
                        </p>
                    </div>
                    <button ref={closeButton} type="button" onClick={requestClose} aria-label="Close"
                        className="p-1.5 -mr-1.5 rounded-md text-slate-400 hover:text-white hover:bg-white/5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                        <X size={16} />
                    </button>
                </header>

                <div className="px-6 pb-5 flex flex-col gap-6">
                    {isOwner && (
                        <section className="flex flex-col gap-2">
                            <label htmlFor="share-people" className="text-[13px] font-medium text-slate-200">Add people</label>
                            <div className="flex flex-col sm:flex-row gap-2">
                                <div className="relative flex-1 min-w-0">
                                    <div className="min-h-9 flex flex-wrap items-center gap-1.5 rounded-[10px] bg-slate-950/40 border border-cyan-500/25 px-2 py-1 focus-within:border-cyan-400/70 focus-within:ring-2 focus-within:ring-cyan-300/40"
                                        onMouseDown={e => { if (e.target === e.currentTarget) { e.preventDefault(); input.current?.focus(); } }}>
                                        {picked.map(p => (
                                            <span key={p.username} className="inline-flex items-center gap-1.5 h-7 pl-1 pr-1 rounded-full bg-cyan-500/15 border border-cyan-400/30 text-[13px] text-slate-100">
                                                <Avatar person={p} size="sm" />
                                                <span className="max-w-[160px] truncate">{p.name}</span>
                                                <button type="button" aria-label={`Remove ${p.name}`} onClick={() => setPicked(prev => prev.filter(x => x.username !== p.username))}
                                                    className="p-0.5 rounded-full text-slate-300 hover:text-white hover:bg-white/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                                                    <X size={12} />
                                                </button>
                                            </span>
                                        ))}
                                        <input ref={input} id="share-people" type="text" role="combobox" autoComplete="off" spellCheck={false} name="share-people"
                                            aria-expanded={listOpen} aria-controls={listId} aria-autocomplete="list"
                                            aria-activedescendant={listOpen && candidates[active] ? `share-person-${candidates[active].username}` : undefined}
                                            value={query} disabled={saving}
                                            placeholder={picked.length ? 'Add more…' : 'Name or username, such as Ahmed…'}
                                            onChange={e => { setQuery(e.target.value); setListOpen(true); search(e.target.value); }}
                                            onFocus={() => { if (!results) search(query); }}
                                            onClick={() => setListOpen(true)}
                                            onBlur={() => window.setTimeout(() => setListOpen(false), 120)}
                                            onKeyDown={onInputKey}
                                            className="flex-1 min-w-[140px] h-7 bg-transparent text-[14px] text-white placeholder:text-slate-400 focus:outline-none" />
                                    </div>
                                    {listOpen && (
                                        <ul id={listId} role="listbox" aria-label="People on Nightshift"
                                            className="tip-rise absolute left-0 right-0 top-full mt-1.5 z-10 max-h-[248px] overflow-y-auto overscroll-contain cyber-scrollbar rounded-xl border border-cyan-500/25 bg-slate-950/95 p-1 shadow-[0_14px_36px_rgba(0,0,0,0.55)]">
                                            {searching && !candidates.length ? (
                                                <li className="px-3 py-2.5 text-[13px] text-slate-400 flex items-center gap-2"><Loader2 size={14} className="motion-safe:animate-spin" />Searching…</li>
                                            ) : !candidates.length ? (
                                                <li className="px-3 py-2.5 text-[13px] text-slate-400">
                                                    {query.trim() ? <>No Nightshift user matches “{query.trim()}”.</> : 'Everyone on Nightshift already has access.'}
                                                </li>
                                            ) : candidates.map((p, i) => (
                                                <li key={p.username} id={`share-person-${p.username}`} role="option" aria-selected={i === active}
                                                    onMouseDown={e => { e.preventDefault(); pick(p); }} onMouseEnter={() => setActive(i)}
                                                    className={cn('flex items-center gap-3 px-2.5 py-2 rounded-lg cursor-pointer', i === active && 'bg-cyan-500/10')}>
                                                    <Avatar person={p} />
                                                    <span className="min-w-0 flex flex-col">
                                                        <span className="text-[14px] text-slate-100 truncate">{p.name}</span>
                                                        <span className="text-[12px] text-slate-400 truncate" translate="no">{p.username}</span>
                                                    </span>
                                                </li>
                                            ))}
                                        </ul>
                                    )}
                                </div>
                                <div className="sm:w-[132px]">
                                    <ChoiceMenu label="Access for the people you add" value={addRole} choices={ROLES} onChange={setAddRole} disabled={saving} />
                                </div>
                                <button type="button" onClick={share} disabled={!picked.length || saving} className={primary}>
                                    {saving && picked.length > 0 && <Loader2 size={14} className="motion-safe:animate-spin" />}
                                    Share
                                </button>
                            </div>
                        </section>
                    )}

                    <section className="flex flex-col gap-2" aria-labelledby="share-people-title">
                        <h3 id="share-people-title" className="text-[13px] font-medium text-slate-200">People with access</h3>
                        <ul className="flex flex-col divide-y divide-cyan-500/10">
                            <li className="flex items-center gap-3 py-2.5">
                                <Avatar person={{ username: owner, name: ownerName }} />
                                <span className="flex-1 min-w-0 flex flex-col">
                                    <span className="text-[14px] text-slate-100 truncate">{ownerName}{isOwner && <span className="text-slate-400"> (you)</span>}</span>
                                    <span className="text-[12px] text-slate-400 truncate" translate="no">{owner}</span>
                                </span>
                                <span className="text-[13px] text-slate-400">Owner</span>
                            </li>
                            {access.people.map(p => (
                                <li key={p.username} className="flex items-center gap-3 py-2.5">
                                    <Avatar person={p} />
                                    <span className="flex-1 min-w-0 flex flex-col">
                                        <span className="text-[14px] text-slate-100 truncate">{p.name}{p.username === me && <span className="text-slate-400"> (you)</span>}</span>
                                        <span className="text-[12px] text-slate-400 truncate" translate="no">{p.username}</span>
                                    </span>
                                    {isOwner ? (
                                        <div className="w-[132px] shrink-0">
                                            <ChoiceMenu label={`Access for ${p.name}`} value={p.role as ShareRole | 'remove'} choices={PERSON_CHOICES}
                                                onChange={v => changePerson(p.username, v)} disabled={saving} />
                                        </div>
                                    ) : <RoleText role={p.role} />}
                                </li>
                            ))}
                        </ul>
                        {access.people.length === 0 && (
                            <p className="text-[13px] text-slate-400">{isOwner ? 'Nobody else has been added yet.' : 'Nobody has been added by name.'}</p>
                        )}
                    </section>

                    <section className="flex flex-col gap-2" aria-labelledby="share-general-title">
                        <h3 id="share-general-title" className="text-[13px] font-medium text-slate-200">General access</h3>
                        <div className="flex items-start gap-3">
                            <span className={cn('shrink-0 w-8 h-8 rounded-full flex items-center justify-center', access.everyone ? 'bg-cyan-500/15 text-cyan-200' : 'bg-slate-500/25 text-slate-200')} aria-hidden="true">
                                {access.everyone ? <Users size={15} /> : <Lock size={15} />}
                            </span>
                            <div className="flex-1 min-w-0 flex flex-col gap-1.5">
                                {isOwner ? (
                                    <div className="flex flex-wrap items-center gap-2">
                                        <div className="w-full sm:w-[250px]">
                                            <ChoiceMenu label="Who can open this rule set" value={access.everyone ? 'everyone' : 'people'} choices={GENERAL} disabled={saving}
                                                onChange={v => save({ everyone: v === 'everyone' ? 'view' : null, people: access.people })} />
                                        </div>
                                        {access.everyone && (
                                            <div className="w-[132px]">
                                                <ChoiceMenu label="What everyone on Nightshift can do" value={access.everyone} choices={ROLES} disabled={saving}
                                                    onChange={v => save({ everyone: v, people: access.people })} />
                                            </div>
                                        )}
                                    </div>
                                ) : (
                                    <span className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1.5 text-[14px] text-slate-100">
                                        {access.everyone ? <>Everyone on Nightshift <RoleText role={access.everyone} /></> : 'Only people with access'}
                                    </span>
                                )}
                                <p className="text-[13px] text-slate-400 leading-relaxed">
                                    {access.everyone
                                        ? `Everyone who signs in to Nightshift can ${access.everyone === 'edit' ? 'open and change' : 'open'} it. People listed above keep their own access when it is greater.`
                                        : 'Only the people listed above can open it.'}
                                </p>
                            </div>
                        </div>
                    </section>
                    {status?.kind === 'error' && (
                        <p role="alert" className="flex items-start gap-2 text-[13px] text-slate-200 leading-relaxed">
                            <AlertCircle size={15} className="mt-0.5 shrink-0 text-slate-300" />{status.text}
                        </p>
                    )}
                </div>

                <footer className="flex flex-col sm:flex-row sm:items-center gap-3 px-6 py-4 border-t border-cyan-500/15">
                    {confirmDiscard ? (
                        <>
                            <p className="flex-1 text-[13px] text-slate-200 leading-relaxed" role="alert">
                                You picked {picked.length === 1 ? picked[0].name : `${picked.length} people`} but did not share yet.
                            </p>
                            <div className="flex gap-2">
                                <button type="button" onClick={onClose} className={ghost}>Discard</button>
                                <button type="button" onClick={async () => { if (await share()) onClose(); }} disabled={saving} className={primary}>
                                    {saving && <Loader2 size={14} className="motion-safe:animate-spin" />}Share now
                                </button>
                            </div>
                        </>
                    ) : (
                        <>
                            <p className="flex-1 text-[12px] text-slate-400 leading-relaxed">
                                {isOwner ? 'Only you can delete this rule set or change who has access.' : `Only ${ownerName} can change who has access.`}
                            </p>
                            <div className="flex items-center gap-3 shrink-0">
                                <span aria-live="polite" className="text-[13px]">
                                    {saving && !picked.length && <span className="inline-flex items-center gap-1.5 text-slate-400"><Loader2 size={13} className="motion-safe:animate-spin" />Saving…</span>}
                                    {!saving && status?.kind === 'saved' && <span className="inline-flex items-center gap-1.5 text-cyan-200"><Check size={14} />Saved</span>}
                                </span>
                                <button type="button" onClick={requestClose} className={isOwner ? ghost : primary}>{isOwner ? 'Done' : 'Close'}</button>
                            </div>
                        </>
                    )}
                </footer>
            </div>
        </div>,
        document.body,
    );
};
