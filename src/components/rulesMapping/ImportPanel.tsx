import { useRef, useState } from 'react';
import { AlertCircle, FileUp, Loader2, X } from 'lucide-react';
import { cn } from '../DashboardLayout';

const FORMATS = [
    'Wazuh rule XML', 'Sigma YAML', 'Elastic detection rules (NDJSON, JSON, TOML)', 'Microsoft Sentinel (ARM JSON, YAML)',
    'Splunk savedsearches.conf and ESCU YAML', 'Google SecOps YARA-L', 'CSV and Excel rule lists', 'Zip archives of these',
];

const MAX_BYTES = 50 * 1024 * 1024;

const size = (bytes: number) => bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;

/** Choose or drop rule files, name the set, import. Used for a new set and to add files to one. */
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
    const placeholder = files.length === 1 ? files[0].name.replace(/\.[^.]+$/, '') : 'Client rules, November 2026';

    return (
        <div className="flex flex-col gap-5 max-w-[760px]">
            <div className="flex items-start justify-between gap-4">
                <div>
                    <h2 className="text-[24px] font-semibold text-white tracking-[-0.01em] text-balance">{title}</h2>
                    <p className="mt-1.5 text-[14px] text-slate-400 leading-relaxed max-w-[62ch]">{intro}</p>
                </div>
                {onCancel && (
                    <button type="button" onClick={onCancel} disabled={busy}
                        className="shrink-0 h-9 px-3.5 rounded-[10px] border border-slate-500/35 text-[13px] text-slate-200 hover:border-slate-300/60 hover:text-white transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70 disabled:opacity-50">
                        Cancel
                    </button>
                )}
            </div>

            <div
                onDragOver={e => { e.preventDefault(); setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={e => { e.preventDefault(); setDragging(false); add(e.dataTransfer.files); }}
                className={cn(
                    'rounded-2xl border border-dashed px-6 py-8 flex flex-col items-center text-center gap-3 transition-colors',
                    dragging ? 'border-cyan-300 bg-cyan-500/10' : 'border-cyan-500/35 bg-cyan-950/25'
                )}>
                <FileUp size={26} className="text-cyan-300" strokeWidth={1.75} />
                <div className="text-[16px] text-slate-100">Drop rule files here</div>
                <button type="button" onClick={() => input.current?.click()} disabled={busy}
                    className="h-9 px-4 rounded-[10px] border border-cyan-400/60 text-[13px] font-semibold text-cyan-200 hover:bg-cyan-500/15 hover:text-white transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                    Choose files
                </button>
                <input ref={input} type="file" multiple className="hidden"
                    accept=".xml,.yml,.yaml,.json,.ndjson,.jsonl,.toml,.conf,.yaral,.csv,.tsv,.xlsx,.xlsm,.zip,.txt"
                    onChange={e => { add(e.target.files); e.target.value = ''; }} />
                <p className="text-[13px] text-slate-400">Several files or a zip archive at once, up to 50&nbsp;MB.</p>
            </div>

            {files.length > 0 && (
                <ul className="flex flex-col gap-1.5" aria-label="Files to import">
                    {files.map(f => (
                        <li key={`${f.name}-${f.size}`} className="flex items-center gap-3 px-3 py-2 rounded-xl border border-cyan-500/15 bg-slate-900/30 text-[13px]">
                            <span className="flex-1 min-w-0 truncate text-slate-100">{f.name}</span>
                            <span className="text-slate-400 tabular-nums">{size(f.size)}</span>
                            <button type="button" aria-label={`Remove ${f.name}`} disabled={busy}
                                onClick={() => setFiles(prev => prev.filter(p => p !== f))}
                                className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-white/5 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                                <X size={14} />
                            </button>
                        </li>
                    ))}
                </ul>
            )}

            {askName && (
                <label className="flex flex-col gap-1.5 max-w-[460px]">
                    <span className="text-[13px] text-slate-300">Name</span>
                    <input value={name} onChange={e => setName(e.target.value)} placeholder={placeholder} maxLength={200} autoComplete="off" name="rule-set-name"
                        className="h-10 px-3 rounded-[10px] bg-slate-950/40 border border-cyan-500/25 text-[14px] text-white placeholder:text-slate-400 focus:outline-none focus:border-cyan-400/70 focus-visible:ring-2 focus-visible:ring-cyan-300/40" />
                </label>
            )}

            {(error || tooBig) && (
                <p role="alert" className="flex items-start gap-2 text-[14px] text-slate-200 leading-relaxed">
                    <AlertCircle size={16} className="mt-0.5 shrink-0 text-slate-300" />
                    {tooBig ? 'These files add up to more than 50 MB: import them in smaller groups.' : error}
                </p>
            )}

            <div className="flex items-center gap-3">
                <button type="button" disabled={!files.length || busy || tooBig} onClick={() => onImport(files, name)}
                    className="h-10 px-5 rounded-[10px] bg-cyan-500 text-[14px] font-semibold text-slate-950 hover:bg-cyan-400 transition-colors disabled:opacity-40 disabled:cursor-not-allowed inline-flex items-center gap-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/80">
                    {busy && <Loader2 size={15} className="motion-safe:animate-spin" />}
                    {busy ? 'Reading the rules…' : files.length > 1 ? `Import ${files.length} files` : 'Import'}
                </button>
            </div>

            <div className="pt-4 border-t border-cyan-500/15">
                <h3 className="text-[13px] font-medium text-slate-300">Read automatically</h3>
                <ul className="mt-2 grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 text-[13px] text-slate-400">
                    {FORMATS.map(f => <li key={f}>{f}</li>)}
                </ul>
                <p className="mt-3 text-[13px] text-slate-400 leading-relaxed max-w-[70ch]">
                    For any other format, the ATT&amp;CK IDs written in the file are kept. Tactics written in rule names, such as
                    LogRhythm’s <span className="font-mono text-[12px] text-slate-300">[CredAcc]</span>, are read as well.
                </p>
            </div>
        </div>
    );
};
