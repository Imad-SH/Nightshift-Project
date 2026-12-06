import { useRef, useState } from 'react';
import { AlertCircle, FileText, FileUp, Loader2, X } from 'lucide-react';
import { cn } from '../DashboardLayout';

/** What Nightshift reads, by source: the product, then its file types. */
const FORMATS: [string, string][] = [
    ['Wazuh', 'Rule XML'],
    ['Sigma', 'YAML rules'],
    ['Elastic', 'NDJSON export, JSON, TOML'],
    ['Microsoft Sentinel', 'ARM template JSON, YAML'],
    ['Splunk', 'savedsearches.conf, ESCU YAML'],
    ['Google SecOps', 'YARA-L rules'],
    ['Any SIEM', 'CSV or Excel rule list'],
    ['Several files', 'One zip archive'],
];

const MAX_BYTES = 50 * 1024 * 1024;

const size = (bytes: number) => bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;

/**
 * Choose or drop rule files, name the set, import. Used for a new set and to add files to one.
 * The form takes the main column; what Nightshift reads, and what happens next, sit beside it.
 */
export const ImportPanel = ({ title, intro, askName, busy, error, onImport, onCancel }: {
    title: string;
    intro: string;
    askName: boolean;
    busy: boolean;
    error: string | null;
    onImport: (files: File[], name: string) => void;
    onCancel?: () => void;
}) => {
    const [files, setFiles] = useState<File[]>([]);
    const [name, setName] = useState('');
    const [dragging, setDragging] = useState(false);
    const input = useRef<HTMLInputElement>(null);

    const add = (list: FileList | null) => {
        if (!list) return;
        setFiles(prev => {
            const next = [...prev];
            for (const f of Array.from(list)) if (!next.some(p => p.name === f.name && p.size === f.size)) next.push(f);
            return next;
        });
    };
    const total = files.reduce((n, f) => n + f.size, 0);
    const tooBig = total > MAX_BYTES;
    const placeholder = files.length === 1 ? files[0].name.replace(/\.[^.]+$/, '')
        : `Detection rules, ${new Date().toLocaleDateString('en-GB', { month: 'long', year: 'numeric' })}`;

    return (
        <div className="mx-auto w-full max-w-[1180px] flex flex-col gap-7">
            <header className="flex items-start justify-between gap-6">
                <div className="min-w-0">
                    <h2 className="text-[24px] font-semibold text-white tracking-[-0.01em] text-balance">{title}</h2>
                    <p className="mt-1.5 text-[14px] text-slate-400 leading-relaxed max-w-[68ch] text-pretty">{intro}</p>
                </div>
                {onCancel && (
                    <button type="button" onClick={onCancel} disabled={busy}
                        className="shrink-0 h-9 px-3.5 rounded-[10px] border border-slate-500/35 text-[13px] text-slate-200 hover:border-slate-300/60 hover:text-white transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50">
                        Cancel
                    </button>
                )}
            </header>

            <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_340px] gap-x-8 gap-y-7 items-start">
                {/* The form */}
                <div className="flex flex-col gap-6 min-w-0">
                    <div
                        onDragOver={e => { e.preventDefault(); setDragging(true); }}
                        onDragLeave={() => setDragging(false)}
                        onDrop={e => { e.preventDefault(); setDragging(false); add(e.dataTransfer.files); }}
                        className={cn(
                            'rounded-2xl border border-dashed px-6 py-10 flex flex-col items-center text-center gap-3 transition-colors',
                            dragging ? 'border-cyan-300 bg-cyan-500/10' : 'border-cyan-500/35 bg-cyan-950/25'
                        )}>
                        <span className="w-12 h-12 rounded-xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center" aria-hidden="true">
                            <FileUp size={22} className="text-cyan-300" strokeWidth={1.75} />
                        </span>
                        <div className="flex flex-col gap-1">
                            <div className="text-[16px] font-medium text-slate-100">Drop your rule files here</div>
                            <p className="text-[13px] text-slate-400">Several files or one zip archive, up to 50&nbsp;MB in total.</p>
                        </div>
                        <button type="button" onClick={() => input.current?.click()} disabled={busy}
                            className="mt-1 h-9 px-4 rounded-[10px] border border-cyan-400/60 text-[13px] font-semibold text-cyan-200 hover:bg-cyan-500/15 hover:text-white transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                            Choose files
                        </button>
                        <input ref={input} type="file" multiple className="hidden"
                            accept=".xml,.yml,.yaml,.json,.ndjson,.jsonl,.toml,.conf,.yaral,.csv,.tsv,.xlsx,.xlsm,.zip,.txt"
                            onChange={e => { add(e.target.files); e.target.value = ''; }} />
                    </div>

                    {files.length > 0 && (
                        <div className="flex flex-col gap-2">
                            <div className="flex items-baseline justify-between gap-3 text-[13px]">
                                <span className="font-medium text-slate-200">Files to import</span>
                                <span className="text-slate-400 tabular-nums">{files.length} {files.length === 1 ? 'file' : 'files'}, {size(total)}</span>
                            </div>
                            <ul className="flex flex-col rounded-xl border border-cyan-500/15 bg-slate-900/30 divide-y divide-cyan-500/10 max-h-[280px] overflow-y-auto cyber-scrollbar">
                                {files.map(f => (
                                    <li key={`${f.name}-${f.size}`} className="flex items-center gap-3 px-3 py-2 text-[13px]">
                                        <FileText size={15} className="shrink-0 text-slate-400" aria-hidden="true" />
                                        <span className="flex-1 min-w-0 truncate text-slate-100">{f.name}</span>
                                        <span className="text-slate-400 tabular-nums">{size(f.size)}</span>
                                        <button type="button" aria-label={`Remove ${f.name}`} disabled={busy}
                                            onClick={() => setFiles(prev => prev.filter(p => p !== f))}
                                            className="p-1.5 -mr-1 rounded-md text-slate-400 hover:text-white hover:bg-white/5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                                            <X size={14} />
                                        </button>
                                    </li>
                                ))}
                            </ul>
                        </div>
                    )}

                    {askName && (
                        <label className="flex flex-col gap-1.5 max-w-[520px]">
                            <span className="flex items-baseline gap-2">
                                <span className="text-[13px] font-medium text-slate-200">Rule set name</span>
                                <span className="text-[12px] text-slate-400">Optional</span>
                            </span>
                            <input value={name} onChange={e => setName(e.target.value)} placeholder={placeholder} maxLength={200} autoComplete="off" name="rule-set-name"
                                className="h-10 px-3 rounded-[10px] bg-slate-950/40 border border-cyan-500/25 text-[14px] text-white placeholder:text-slate-400 focus:outline-none focus:border-cyan-400/70 focus-visible:ring-2 focus-visible:ring-cyan-300/40" />
                            <span className="text-[12px] text-slate-400">Leave it empty to name the set after its file, or after today’s date for several files.</span>
                        </label>
                    )}

                    {(error || tooBig) && (
                        <p role="alert" className="flex items-start gap-2 text-[14px] text-slate-200 leading-relaxed">
                            <AlertCircle size={16} className="mt-0.5 shrink-0 text-slate-300" />
                            {tooBig ? 'These files add up to more than 50 MB: import them in smaller groups.' : error}
                        </p>
                    )}

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-1">
                        <button type="button" disabled={!files.length || busy || tooBig} onClick={() => onImport(files, name)}
                            className="h-10 px-5 rounded-[10px] bg-cyan-500 text-[14px] font-semibold text-slate-950 hover:bg-cyan-400 transition-colors disabled:opacity-40 disabled:cursor-not-allowed inline-flex items-center gap-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/80">
                            {busy && <Loader2 size={15} className="motion-safe:animate-spin" />}
                            {busy ? 'Reading the rules…' : files.length > 1 ? `Import ${files.length} files` : 'Import'}
                        </button>
                        {!files.length && <span className="text-[13px] text-slate-400">Choose at least one file to import.</span>}
                    </div>
                </div>

                {/* What Nightshift reads, and what follows the import */}
                <aside aria-label="Supported formats" className="rounded-2xl border border-cyan-500/15 bg-slate-950/25 px-5 py-5 flex flex-col gap-5">
                    <section className="flex flex-col gap-3">
                        <h3 className="text-[14px] font-semibold text-white">Formats read automatically</h3>
                        <dl className="flex flex-col divide-y divide-cyan-500/10">
                            {FORMATS.map(([product, kind]) => (
                                <div key={product} className="flex items-baseline justify-between gap-4 py-2 first:pt-0 last:pb-0">
                                    <dt className="text-[13px] text-slate-100">{product}</dt>
                                    <dd className="text-[12px] text-slate-400 text-right">{kind}</dd>
                                </div>
                            ))}
                        </dl>
                        <p className="text-[12px] text-slate-400 leading-relaxed">
                            ATT&amp;CK tactics and techniques are taken from each format’s own ATT&amp;CK fields. Other text
                            files keep only the ATT&amp;CK IDs written in them.
                        </p>
                    </section>
                    <section className="flex flex-col gap-3 pt-5 border-t border-cyan-500/15">
                        <h3 className="text-[14px] font-semibold text-white">After the import</h3>
                        <ol className="flex flex-col gap-2.5 text-[13px] text-slate-300 leading-relaxed">
                            {[
                                'Each rule is mapped with the tactics and techniques its file gives.',
                                'For rules left without a technique, keep the file’s mapping or ask the AI for suggestions you review.',
                                'Check the coverage, then export the mapping to Excel.',
                            ].map((step, i) => (
                                <li key={i} className="flex gap-3">
                                    <span className="shrink-0 w-5 h-5 mt-px rounded-full bg-cyan-500/10 border border-cyan-500/25 text-[11px] font-semibold text-cyan-200 tabular-nums flex items-center justify-center" aria-hidden="true">{i + 1}</span>
                                    <span>{step}</span>
                                </li>
                            ))}
                        </ol>
                    </section>
                </aside>
            </div>
        </div>
    );
};
