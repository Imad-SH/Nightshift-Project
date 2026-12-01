import { useCallback, useEffect, useMemo, useState } from 'react';
import { createPortal } from 'react-dom';
import { motion, AnimatePresence, useReducedMotion } from 'framer-motion';
import { formatDistanceToNow } from 'date-fns';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import {
    Check, Copy, Eye, EyeOff, KeyRound, Loader2, Plug, RefreshCw, Save, Send,
    ShieldAlert, Webhook, X, Briefcase, Power, Radio, Zap, ZapOff, Settings2,
} from 'lucide-react';
import { useSocAuth } from '../contexts/AuthContext';
import { useSocket } from '../hooks/useSocket';
import { apiBase } from '../config';

function cn(...inputs: (string | undefined | null | false)[]) {
    return twMerge(clsx(inputs));
}

// ---- API types (see backend app/api/endpoints/integrations.py) -------------------------

interface FieldDef {
    key: string;
    label: string;
    type: 'text' | 'url' | 'password' | 'number' | 'toggle' | 'select';
    required: boolean;
    placeholder: string;
    help: string;
    default: unknown;
    options: { value: string; label: string }[];
    secret: boolean;
}

interface ConnectorStatus { state: string; message: string; checked_at?: string | null }

interface ConnectorView {
    id: string;
    kind: 'siem' | 'soar';
    name: string;
    description: string;
    logo: string | null;
    fields: FieldDef[];
    values: Record<string, unknown>;
    configured: boolean;
    status: ConnectorStatus;
    // SIEM only
    ingest_path?: string;
    token_set?: boolean;
    last_alert_at?: string | null;
    legacy_path_open?: boolean;
    // SOAR only
    active?: boolean;
}

interface AutoEscalation {
    auto_escalation_enabled: boolean;
    auto_escalation_min_score: number;
    auto_escalation_verdicts: string;
}

interface IntegrationsData {
    siem: ConnectorView[];
    soar: ConnectorView[];
    active_soar: string;
    auto_escalation: AutoEscalation;
}

interface SetupGuide {
    steps: string[];
    snippets: { title: string; language: string; content: string }[];
}

// ---- presentation helpers --------------------------------------------------------------

const STATE_STYLE: Record<string, { label: string; cls: string; dot: string }> = {
    connected: { label: 'Connected', cls: 'bg-emerald-500/10 border-emerald-500/40 text-emerald-400', dot: 'bg-emerald-400 animate-pulse' },
    receiving: { label: 'Receiving', cls: 'bg-emerald-500/10 border-emerald-500/40 text-emerald-400', dot: 'bg-emerald-400 animate-pulse' },
    ready: { label: 'Ready', cls: 'bg-cyan-500/10 border-cyan-500/40 text-cyan-300', dot: 'bg-cyan-300' },
    configured: { label: 'Configured', cls: 'bg-cyan-500/10 border-cyan-500/40 text-cyan-300', dot: 'bg-cyan-300' },
    error: { label: 'Error', cls: 'bg-red-500/10 border-red-500/40 text-red-400', dot: 'bg-red-400' },
    not_configured: { label: 'Not set up', cls: 'bg-slate-500/10 border-slate-500/30 text-slate-400', dot: 'bg-slate-500' },
    unknown: { label: 'Checking', cls: 'bg-slate-500/10 border-slate-500/30 text-slate-400', dot: 'bg-slate-400 animate-pulse' },
};

const VERDICTS = ['Malicious', 'Suspicious', 'Already Blocked', 'False Positive'];
const SEVERITY_FLOORS = [
    { value: 4, label: 'Low and above (4+)' },
    { value: 7, label: 'Medium and above (7+)' },
    { value: 10, label: 'High and above (10+)' },
    { value: 13, label: 'Critical only (13+)' },
];

const isTrue = (v: unknown) => v === true || v === 'true' || v === 1 || v === '1';

const LABEL = 'text-[10px] font-mono font-black text-cyan-400/60 uppercase tracking-[0.25em]';
const INPUT = 'w-full bg-cyan-950/60 border border-cyan-500/30 rounded-xl px-4 py-2.5 text-[11px] font-mono font-bold text-cyan-100 placeholder:text-cyan-500/25 focus:outline-none focus:border-cyan-400 focus:shadow-[0_0_20px_rgba(6,182,212,0.15)] transition-all tracking-wider';
const BUTTON = 'py-3 px-4 rounded-xl border text-[10px] font-mono font-black uppercase tracking-[0.2em] flex items-center justify-center gap-2 transition-all duration-300 disabled:opacity-40 disabled:cursor-not-allowed';

async function copyText(text: string): Promise<boolean> {
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch {
        // Clipboard API is unavailable on plain-http pages: fall back to a hidden textarea
        const area = document.createElement('textarea');
        area.value = text;
        area.style.position = 'fixed';
        area.style.opacity = '0';
        document.body.appendChild(area);
        area.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(area);
        return ok;
    }
}

const TOOLTIP_WIDTH = 300;

/** A connector's health: a pill in the settings panel, a small soft badge (quiet) in the page's rows.
    Hovering shows what failed, the cause and when it was checked. */
const StatusPill = ({ status, quiet }: { status: ConnectorStatus; quiet?: boolean }) => {
    const style = STATE_STYLE[status.state] || STATE_STYLE.unknown;
    const reduceMotion = useReducedMotion();
    const [anchor, setAnchor] = useState<DOMRect | null>(null);
    const isError = status.state === 'error';
    // "Cannot reach the Wazuh API: All connection attempts failed" -> what failed, then the technical cause
    const sep = status.message.indexOf(': ');
    const headline = sep > 0 ? status.message.slice(0, sep) : status.message;
    const cause = sep > 0 ? status.message.slice(sep + 2) : '';
    // No tooltip when the message only repeats the label ("Not set up", "Checking...")
    const informative = !!status.message && status.message.replace(/[.\s]+$/, '').toLowerCase() !== style.label.toLowerCase();

    // The tooltip is fixed on screen: close it rather than let it drift away from the pill
    useEffect(() => {
        if (!anchor) return;
        const close = () => setAnchor(null);
        window.addEventListener('scroll', close, true);
        window.addEventListener('resize', close);
        return () => {
            window.removeEventListener('scroll', close, true);
            window.removeEventListener('resize', close);
        };
    }, [anchor]);

    const center = anchor ? anchor.left + anchor.width / 2 : 0;
    const left = Math.min(Math.max(center - TOOLTIP_WIDTH / 2, 16), window.innerWidth - TOOLTIP_WIDTH - 16);

    return (
        <>
            {quiet ? (
                <span onMouseEnter={(e) => informative && setAnchor(e.currentTarget.getBoundingClientRect())} onMouseLeave={() => setAnchor(null)}
                    className={cn('inline-flex items-center gap-1.5 h-[22px] px-2 rounded-md border text-[12px] font-medium whitespace-nowrap', informative && 'cursor-help', style.cls)}>
                    <span className={cn('w-1.5 h-1.5 rounded-full flex-shrink-0', style.dot)} />
                    {style.label}
                </span>
            ) : (
                <div onMouseEnter={(e) => informative && setAnchor(e.currentTarget.getBoundingClientRect())} onMouseLeave={() => setAnchor(null)}
                    className={cn('flex items-center gap-1.5 px-2.5 py-[3px] rounded-full border text-[9.5px] font-mono font-bold uppercase tracking-[0.14em] whitespace-nowrap', informative && 'cursor-help', style.cls)}>
                    <div className={cn('w-1.5 h-1.5 rounded-full', style.dot)} />
                    {style.label}
                </div>
            )}
            {createPortal(
                <AnimatePresence>
                    {anchor && (
                        <motion.div role="tooltip"
                            initial={{ opacity: 0, y: reduceMotion ? 0 : 6 }}
                            animate={{ opacity: 1, y: 0 }}
                            exit={{ opacity: 0, y: reduceMotion ? 0 : 6 }}
                            transition={{ duration: 0.15, ease: 'easeOut' }}
                            style={{ position: 'fixed', left, bottom: window.innerHeight - anchor.top + 12, width: TOOLTIP_WIDTH, zIndex: 999999, pointerEvents: 'none' }}>
                            <div className={cn('relative rounded-xl border bg-slate-900/95 backdrop-blur-xl px-4 py-3 shadow-[0_20px_50px_rgba(0,0,0,0.6)]',
                                isError ? 'border-red-500/40 shadow-[0_20px_50px_rgba(0,0,0,0.6),0_0_30px_rgba(239,68,68,0.12)]' : 'border-cyan-500/30')}>
                                <div className={cn('absolute inset-x-4 top-0 h-px bg-gradient-to-r from-transparent to-transparent', isError ? 'via-red-400/70' : 'via-cyan-400/50')} />
                                <div className="flex items-center justify-between gap-3 mb-2">
                                    <span className={cn('flex items-center gap-1.5 text-[9px] font-mono font-black uppercase tracking-[0.2em]', style.cls, 'bg-transparent border-0')}>
                                        <span className={cn('w-1.5 h-1.5 rounded-full', style.dot)} />
                                        {isError ? 'Connection error' : style.label}
                                    </span>
                                    {status.checked_at && (
                                        <span className="text-[9px] font-mono text-slate-500 whitespace-nowrap">
                                            checked {formatDistanceToNow(new Date(status.checked_at), { addSuffix: true })}
                                        </span>
                                    )}
                                </div>
                                <p className="text-[12px] font-semibold text-slate-100 leading-snug">{headline}</p>
                                {cause && (
                                    <p className={cn('mt-2 px-2.5 py-1.5 rounded-lg border font-mono text-[10px] leading-relaxed break-words',
                                        isError ? 'bg-red-950/40 border-red-500/20 text-red-300/90' : 'bg-cyan-950/40 border-cyan-500/20 text-cyan-300/80')}>
                                        {cause}
                                    </p>
                                )}
                                <div className={cn('absolute -bottom-[7px] w-3 h-3 rotate-45 border-r border-b bg-slate-900', isError ? 'border-red-500/40' : 'border-cyan-500/30')}
                                    style={{ left: Math.min(Math.max(center - left - 6, 12), TOOLTIP_WIDTH - 24) }} />
                            </div>
                        </motion.div>
                    )}
                </AnimatePresence>,
                document.body,
            )}
        </>
    );
};

/** The connector's own logo (webhook icon for the generic connectors), sized to its box. */
const LogoMark = ({ connector, iconSize = 20 }: { connector: ConnectorView; iconSize?: number }) => {
    const isFlowintel = connector.id === 'flowintel';
    const logo = connector.logo || (isFlowintel ? '/assets/flowintel_logo.png' : null);
    return logo ? (
        <img src={logo} alt={connector.name} className={cn('w-[80%] h-[80%] object-contain', isFlowintel && 'brightness-[2.5] contrast-[1.2]')} />
    ) : (
        <Webhook size={iconSize} className="text-cyan-300" />
    );
};

const ConnectorLogo = ({ connector, size = 'md' }: { connector: ConnectorView; size?: 'sm' | 'md' | 'lg' }) => {
    const box = size === 'lg' ? 'w-14 h-14' : 'w-12 h-12';
    // In a list row: a plain tile
    if (size === 'sm') {
        return (
            <span className="w-11 h-11 flex-shrink-0 rounded-[10px] flex items-center justify-center border border-cyan-500/20 bg-slate-950/40 overflow-hidden">
                <LogoMark connector={connector} iconSize={19} />
            </span>
        );
    }
    return (
        <div className={cn(box, 'flex-shrink-0 rounded-xl flex items-center justify-center border border-cyan-500/25 bg-gradient-to-b from-cyan-500/[0.08] to-slate-950/60 shadow-[inset_0_1px_0_rgba(255,255,255,0.05)] overflow-hidden')}>
            <LogoMark connector={connector} iconSize={size === 'lg' ? 26 : 21} />
        </div>
    );
};

const CodeBlock = ({ title, content }: { title: string; content: string }) => {
    const [copied, setCopied] = useState(false);
    return (
        <div className="rounded-xl border border-cyan-500/20 bg-slate-950/80 overflow-hidden">
            <div className="flex items-center justify-between px-3 py-1.5 border-b border-cyan-500/10 bg-cyan-500/5">
                <span className="text-[9px] font-mono font-black text-cyan-400/70 uppercase tracking-[0.2em] truncate">{title}</span>
                <button
                    onClick={async () => { if (await copyText(content)) { setCopied(true); setTimeout(() => setCopied(false), 1500); } }}
                    className="flex items-center gap-1 text-[9px] font-mono font-bold uppercase tracking-wider text-cyan-500/60 hover:text-cyan-300 transition-colors"
                >
                    {copied ? <Check size={11} /> : <Copy size={11} />}
                    {copied ? 'Copied' : 'Copy'}
                </button>
            </div>
            <pre className="p-3 text-[10px] leading-relaxed font-mono text-cyan-100/90 overflow-x-auto max-h-56 whitespace-pre">{content}</pre>
        </div>
    );
};

// ---- form field --------------------------------------------------------------------------

const FieldInput = ({ field, value, onChange }: { field: FieldDef; value: unknown; onChange: (v: unknown) => void }) => {
    const [reveal, setReveal] = useState(false);

    if (field.type === 'toggle') {
        const on = isTrue(value);
        return (
            <label className="flex items-center justify-between gap-4 py-1 cursor-pointer">
                <div>
                    <div className={LABEL}>{field.label}</div>
                    {field.help && <div className="text-[10px] text-slate-400 mt-1 leading-relaxed">{field.help}</div>}
                </div>
                <button
                    type="button"
                    role="switch"
                    aria-checked={on}
                    onClick={() => onChange(!on)}
                    className={cn('relative w-11 h-6 rounded-full border transition-all flex-shrink-0', on ? 'bg-cyan-500/40 border-cyan-400/60' : 'bg-slate-800 border-slate-600')}
                >
                    <span className={cn('absolute top-0.5 w-[18px] h-[18px] rounded-full transition-all', on ? 'left-[22px] bg-cyan-200' : 'left-0.5 bg-slate-400')} />
                </button>
            </label>
        );
    }

    return (
        <div className="space-y-2">
            <label className={cn(LABEL, 'flex items-center gap-2')}>
                {field.label}
                {field.required && <span className="text-cyan-300/80">*</span>}
            </label>
            {field.type === 'select' ? (
                <select value={String(value ?? field.default ?? '')} onChange={(e) => onChange(e.target.value)} className={cn(INPUT, 'appearance-none cursor-pointer')}>
                    {field.options.map((o) => <option key={o.value} value={o.value} className="bg-slate-900">{o.label}</option>)}
                </select>
            ) : (
                <div className="relative">
                    <input
                        type={field.secret && !reveal ? 'password' : field.type === 'number' ? 'number' : 'text'}
                        value={String(value ?? '')}
                        autoComplete={field.secret ? 'new-password' : 'off'}
                        placeholder={field.placeholder}
                        onChange={(e) => onChange(e.target.value)}
                        className={cn(INPUT, field.secret && 'pr-12')}
                    />
                    {field.secret && (
                        <button type="button" onClick={() => setReveal(!reveal)} className="absolute right-3 top-1/2 -translate-y-1/2 text-cyan-500/40 hover:text-cyan-400 transition-colors">
                            {reveal ? <EyeOff size={16} /> : <Eye size={16} />}
                        </button>
                    )}
                </div>
            )}
            {field.help && <div className="text-[10px] text-slate-400 leading-relaxed">{field.help}</div>}
        </div>
    );
};

// ---- connector row -------------------------------------------------------------------------

// Surfaces of this page: the panel is the app's glass card (as on Statistics); what sits in it is
// an inset, a shade deeper, with a hairline that turns cyan under the pointer
const PANEL = 'rounded-[20px] border border-cyan-500/30 bg-gradient-to-br from-slate-800/40 via-cyan-900/10 to-slate-900/40 backdrop-blur-[12px] shadow-[0_15px_35px_-12px_rgba(0,0,0,0.4)]';
const INSET = 'rounded-xl border border-cyan-500/15 bg-cyan-950/25';

/** What failed, without the technical cause: "Cannot reach the Wazuh API: All connection attempts failed". */
const statusHeadline = (status: ConnectorStatus) => {
    const sep = status.message.indexOf(': ');
    return sep > 0 ? status.message.slice(0, sep) : status.message;
};

/** One connector in its stage: what it is, how it is doing and, for a source, when it last sent an alert. */
const ConnectorRow = ({ connector, onOpen }: { connector: ConnectorView; onOpen: () => void }) => {
    const last = connector.last_alert_at ? formatDistanceToNow(new Date(connector.last_alert_at), { addSuffix: true }) : null;
    const inUse = connector.kind === 'soar' && connector.active;
    const problem = connector.status.state === 'error' ? statusHeadline(connector.status) : null;
    const meta = connector.kind === 'siem'
        ? (last ? `Last alert ${last}` : connector.configured ? 'No alert received yet' : null)
        : (!inUse && connector.configured ? 'Not in use' : null);
    return (
        <li>
            <div className={cn(INSET, 'w-full grid grid-cols-[44px_minmax(0,1fr)] md:grid-cols-[44px_minmax(0,1fr)_minmax(0,260px)_auto] items-center gap-x-4 gap-y-2.5 p-3.5',
                inUse && 'border-cyan-400/40 bg-cyan-500/[0.06]')}>
                <span className="row-span-2 md:row-span-1 self-start md:self-center"><ConnectorLogo connector={connector} size="sm" /></span>
                <span className="min-w-0">
                    <span className="flex items-center gap-2.5 min-w-0">
                        <h3 className="text-[15px] font-semibold text-white truncate">{connector.name}</h3>
                        {inUse && (
                            <span className="inline-flex items-center gap-1 h-5 px-1.5 rounded-md border border-cyan-400/30 bg-cyan-400/10 text-[11px] font-medium text-cyan-200 whitespace-nowrap">
                                <Check size={11} strokeWidth={2.5} /> In use
                            </span>
                        )}
                    </span>
                    <span className="mt-0.5 block text-[13px] text-slate-400 leading-snug line-clamp-2">{connector.description}</span>
                </span>
                <span className="min-w-0 col-start-2 md:col-start-auto flex flex-col items-start gap-1">
                    <StatusPill status={connector.status} quiet />
                    {problem && <span className="text-[12px] text-slate-400 leading-snug line-clamp-2">{problem}</span>}
                    {meta && <span className="text-[12px] text-slate-500 tabular-nums">{meta}</span>}
                </span>
                {/* Only this button opens the settings: filled until the connector is set up */}
                <button type="button" onClick={onOpen} title={`Open ${connector.name} settings`}
                    className={cn('col-start-2 md:col-start-auto justify-self-start md:justify-self-end inline-flex items-center gap-2 h-9 px-3.5 rounded-lg border text-[13px] font-semibold whitespace-nowrap transition-colors duration-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/60 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-900',
                        connector.configured
                            ? 'border-cyan-400/60 bg-cyan-400/[0.12] text-cyan-50 hover:bg-cyan-400 hover:border-cyan-400 hover:text-slate-950'
                            : 'border-cyan-400 bg-cyan-400 text-slate-950 hover:bg-cyan-300 hover:border-cyan-300')}>
                    {connector.configured ? <Settings2 size={15} /> : <Plug size={15} />}
                    {connector.configured ? 'Configure' : 'Set up'}
                </button>
            </div>
            {connector.legacy_path_open && (
                <p className="flex items-start gap-1.5 mt-2 px-1 text-[12px] text-amber-300/90 leading-relaxed">
                    <ShieldAlert size={13} className="flex-shrink-0 mt-[2px]" />
                    Alert intake is not protected yet. Generate a token to secure it.
                </p>
            )}
        </li>
    );
};

// ---- configuration panel ---------------------------------------------------------------------

interface PanelProps {
    connector: ConnectorView;
    activeSoar: string;
    request: (path: string, init?: RequestInit) => Promise<any>;
    onChanged: () => void;
    onClose: () => void;
    onMakeActive: (id: string) => void;
}

const ConnectorPanel = ({ connector, activeSoar, request, onChanged, onClose, onMakeActive }: PanelProps) => {
    const [values, setValues] = useState<Record<string, unknown>>(connector.values);
    const [testing, setTesting] = useState(false);
    const [saving, setSaving] = useState(false);
    const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);

    // SIEM intake
    const [baseUrl, setBaseUrl] = useState(window.location.origin);
    const [guide, setGuide] = useState<SetupGuide | null>(null);
    const [newToken, setNewToken] = useState<string | null>(null);
    const [confirmRegenerate, setConfirmRegenerate] = useState(false);
    const [busy, setBusy] = useState<'token' | 'test-alert' | null>(null);
    const isSiem = connector.kind === 'siem';

    const loadGuide = useCallback(async (base: string) => {
        if (!isSiem) return;
        try {
            const data = await request(`/siem/${connector.id}/setup`, { method: 'POST', body: JSON.stringify({ base_url: base }) });
            setGuide(data.setup);
        } catch { /* shown on demand */ }
    }, [connector.id, isSiem, request]);

    useEffect(() => { if (isSiem && !newToken) loadGuide(window.location.origin); }, [isSiem, loadGuide, newToken]);

    const setValue = (key: string, v: unknown) => { setValues((prev) => ({ ...prev, [key]: v })); setResult(null); };

    const runTest = async () => {
        setTesting(true); setResult(null);
        try {
            const data = await request(`/${connector.kind}/${connector.id}/test`, { method: 'POST', body: JSON.stringify({ values }) });
            setResult({ ok: !!data.ok, message: data.message });
        } catch (e: any) {
            setResult({ ok: false, message: e.message });
        } finally { setTesting(false); }
    };

    const save = async () => {
        setSaving(true); setResult(null);
        try {
            await request(`/${connector.kind}/${connector.id}`, { method: 'PUT', body: JSON.stringify({ values }) });
            setResult({ ok: true, message: 'Saved.' });
            onChanged();
        } catch (e: any) {
            setResult({ ok: false, message: e.message });
        } finally { setSaving(false); }
    };

    const generateToken = async () => {
        setConfirmRegenerate(false); setBusy('token');
        try {
            const data = await request(`/siem/${connector.id}/token`, { method: 'POST', body: JSON.stringify({ base_url: baseUrl }) });
            setNewToken(data.token);
            setGuide(data.setup);
            onChanged();
        } catch (e: any) {
            setResult({ ok: false, message: e.message });
        } finally { setBusy(null); }
    };

    const sendTestAlert = async () => {
        setBusy('test-alert'); setResult(null);
        try {
            const data = await request(`/siem/${connector.id}/test-alert`, { method: 'POST' });
            setResult({ ok: true, message: `Test alert ${data.alert_id} sent. It is now in Live Alerts.` });
        } catch (e: any) {
            setResult({ ok: false, message: e.message });
        } finally { setBusy(null); }
    };

    return (
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
            className="fixed inset-0 z-[9998] flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4 sm:p-6"
            onClick={onClose}>
            {/* The panel fits the window: its header stays put and its body has its own scroll bar */}
            <motion.div initial={{ scale: 0.96, y: 20 }} animate={{ scale: 1, y: 0 }} exit={{ scale: 0.96, y: 20 }}
                className="w-full max-w-3xl max-h-[calc(100vh-2rem)] sm:max-h-[calc(100vh-3rem)] flex flex-col overflow-hidden bg-gradient-to-br from-slate-900/98 via-cyan-950/40 to-slate-900/98 border-2 border-cyan-500/40 rounded-[28px] shadow-[0_40px_100px_-20px_rgba(0,0,0,1)]"
                onClick={(e) => e.stopPropagation()}>

                {/* header */}
                <div className="flex-shrink-0 flex items-start gap-4 px-7 pt-6 pb-5 border-b border-cyan-500/15">
                    <ConnectorLogo connector={connector} size="lg" />
                    <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-3 flex-wrap">
                            <h3 className="text-xl font-black text-white tracking-wider uppercase">{connector.name}</h3>
                            <StatusPill status={connector.status} />
                        </div>
                        <p className="text-[11px] text-slate-400 leading-relaxed mt-1">{connector.description}</p>
                    </div>
                    <button onClick={onClose} className="text-slate-500 hover:text-white transition-colors"><X size={20} /></button>
                </div>

                <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain custom-scrollbar px-7 py-6 space-y-7">
                    {/* settings form */}
                    {connector.fields.length > 0 && (
                        <section className="space-y-4">
                            <div className={cn(LABEL, 'text-cyan-300/80')}>Settings</div>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                {connector.fields.map((f) => (
                                    <div key={f.key} className={cn(f.type === 'toggle' && 'md:col-span-2')}>
                                        <FieldInput field={f} value={values[f.key]} onChange={(v) => setValue(f.key, v)} />
                                    </div>
                                ))}
                            </div>
                            <div className="flex gap-3 pt-1">
                                <button onClick={runTest} disabled={testing}
                                    className={cn(BUTTON, 'flex-1 bg-cyan-500/5 border-cyan-500/30 text-cyan-400/80 hover:border-cyan-400/60 hover:text-cyan-300')}>
                                    {testing ? <Loader2 size={14} className="animate-spin" /> : <Plug size={14} />}
                                    {testing ? 'Testing...' : 'Test connection'}
                                </button>
                                <button onClick={save} disabled={saving}
                                    className={cn(BUTTON, 'flex-1 bg-cyan-500/15 border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/25')}>
                                    {saving ? <Loader2 size={14} className="animate-spin" /> : <Save size={14} />}
                                    {saving ? 'Saving...' : 'Save'}
                                </button>
                            </div>
                        </section>
                    )}

                    {result && (
                        <div className={cn('flex items-start gap-2 rounded-xl border px-4 py-3 text-[11px] leading-relaxed',
                            result.ok ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-red-500/10 border-red-500/30 text-red-300')}>
                            {result.ok ? <Check size={14} className="mt-[1px] flex-shrink-0" /> : <X size={14} className="mt-[1px] flex-shrink-0" />}
                            {result.message}
                        </div>
                    )}

                    {/* SOAR: use for escalations */}
                    {!isSiem && (
                        <section className="flex items-center justify-between gap-4 rounded-2xl border border-cyan-500/20 bg-cyan-500/5 px-5 py-4">
                            <div>
                                <div className={cn(LABEL, 'text-cyan-300/80')}>Escalations</div>
                                <div className="text-[11px] text-slate-300 mt-1">
                                    {activeSoar === connector.id ? `Analysts' escalations go to ${connector.name}.` : `Send analysts' escalations to ${connector.name} instead of the current system.`}
                                </div>
                            </div>
                            {activeSoar === connector.id ? (
                                <span className="px-3 py-1.5 rounded-lg bg-cyan-400/20 border border-cyan-400/50 text-[9px] font-mono font-black text-cyan-200 uppercase tracking-[0.2em]">Active</span>
                            ) : (
                                <button onClick={() => onMakeActive(connector.id)} disabled={!connector.configured}
                                    title={connector.configured ? '' : 'Save its settings first'}
                                    className={cn(BUTTON, 'py-2 bg-cyan-500/15 border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/25')}>
                                    <Briefcase size={13} /> Use for escalations
                                </button>
                            )}
                        </section>
                    )}

                    {/* SIEM: alert intake */}
                    {isSiem && (
                        <section className="space-y-4">
                            <div className={cn(LABEL, 'text-cyan-300/80')}>Alert intake</div>

                            <div className="space-y-2">
                                <label className={LABEL}>Address your SIEM uses to reach Nightshift</label>
                                <div className="flex gap-2">
                                    <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} className={INPUT} placeholder="https://soc.example.local" />
                                    <button onClick={() => (newToken ? null : loadGuide(baseUrl))} disabled={!!newToken}
                                        title="Update the setup guide with this address"
                                        className={cn(BUTTON, 'py-2 bg-cyan-500/5 border-cyan-500/30 text-cyan-400/80 hover:text-cyan-300')}>
                                        <RefreshCw size={13} />
                                    </button>
                                </div>
                                <div className="text-[10px] text-slate-400 leading-relaxed">
                                    Intake URL: <span className="font-mono text-cyan-200/90">{baseUrl.replace(/\/+$/, '')}{connector.ingest_path}</span>
                                </div>
                            </div>

                            {newToken ? (
                                <div className="rounded-2xl border border-amber-400/40 bg-amber-500/10 p-4 space-y-2">
                                    <div className="flex items-center gap-2 text-amber-200 text-[11px] font-bold">
                                        <KeyRound size={14} /> Copy this token now: it will not be shown again.
                                    </div>
                                    <CodeBlock title="Ingest token" content={newToken} />
                                </div>
                            ) : (
                                <div className="flex items-center justify-between gap-4 rounded-2xl border border-cyan-500/20 bg-cyan-500/5 px-5 py-4">
                                    <div className="text-[11px] text-slate-300 leading-relaxed">
                                        {connector.token_set
                                            ? 'A token is set. Regenerating it disconnects the SIEM until its configuration is updated.'
                                            : 'No token yet. The SIEM authenticates with a token you generate here.'}
                                    </div>
                                    {connector.token_set && !confirmRegenerate ? (
                                        <button onClick={() => setConfirmRegenerate(true)} className={cn(BUTTON, 'py-2 whitespace-nowrap bg-transparent border-amber-500/40 text-amber-300 hover:bg-amber-500/10')}>
                                            <KeyRound size={13} /> Regenerate
                                        </button>
                                    ) : (
                                        <button onClick={generateToken} disabled={busy === 'token'}
                                            className={cn(BUTTON, 'py-2 whitespace-nowrap', confirmRegenerate ? 'bg-amber-500/20 border-amber-400/60 text-amber-200' : 'bg-cyan-500/15 border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/25')}>
                                            {busy === 'token' ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />}
                                            {confirmRegenerate ? 'Confirm regenerate' : 'Generate token'}
                                        </button>
                                    )}
                                </div>
                            )}

                            {guide && (
                                <div className="space-y-3">
                                    <div className={cn(LABEL, 'text-cyan-300/80')}>Set up {connector.name}</div>
                                    <ol className="space-y-1.5 list-decimal list-inside text-[11px] text-slate-300 leading-relaxed">
                                        {guide.steps.map((s, i) => <li key={i}>{s}</li>)}
                                    </ol>
                                    {guide.snippets.map((s) => <CodeBlock key={s.title} title={s.title} content={s.content} />)}
                                </div>
                            )}

                            <div className="flex items-center justify-between gap-4 rounded-2xl border border-cyan-500/20 bg-cyan-500/5 px-5 py-4">
                                <div className="text-[11px] text-slate-300 leading-relaxed">
                                    Send a sample {connector.name} alert through intake to check the pipeline. It is not scanned by the AI.
                                </div>
                                <button onClick={sendTestAlert} disabled={busy === 'test-alert'}
                                    className={cn(BUTTON, 'py-2 whitespace-nowrap bg-cyan-500/15 border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/25')}>
                                    {busy === 'test-alert' ? <Loader2 size={13} className="animate-spin" /> : <Send size={13} />}
                                    Send test alert
                                </button>
                            </div>
                        </section>
                    )}
                </div>
            </motion.div>
        </motion.div>
    );
};

// ---- the flow -------------------------------------------------------------------------------
// The page is one path, read top to bottom: alert sources, Nightshift's triage, the escalation rule,
// case management. The rail on the left is that path: solid cyan where alerts can travel, dashed red
// where a connection is failing, dashed grey where nothing is set up or the rule is off.

// Nightshift's hat mark, white version for the dark interface
const HAT_MARK = '/assets/Hat%20Part%20Light.png';

type RailState = 'live' | 'fault' | 'idle';

const NODE_TONE: Record<RailState, string> = {
    live: 'border-cyan-400/50 bg-cyan-500/10 text-cyan-200',
    fault: 'border-rose-400/45 bg-rose-500/10 text-rose-300',
    idle: 'border-slate-500/40 bg-slate-800/40 text-slate-400',
};

/** A stage's marker on the rail: its icon, in the colour of its state. */
const StageNode = ({ state, children }: { state: RailState; children: React.ReactNode }) => (
    <span className={cn('w-8 h-8 rounded-full border flex items-center justify-center transition-colors duration-300', NODE_TONE[state])}>
        {children}
    </span>
);

/** The stretch of path from one stage's marker down to the next one's. */
const Rail = ({ state }: { state: RailState }) => {
    const reduce = useReducedMotion();
    return (
        <span aria-hidden="true" className={cn('absolute left-[15px] top-[38px] bottom-1.5 w-0 border-l',
            state === 'live' ? 'border-cyan-400/45' : state === 'fault' ? 'border-dashed border-rose-400/45' : 'border-dashed border-slate-500/50')}>
            {state === 'live' && !reduce && (
                <motion.span className="absolute -left-[3px] w-[5px] h-[5px] rounded-full bg-cyan-300"
                    initial={{ top: '0%', opacity: 0 }}
                    animate={{ top: ['0%', '100%'], opacity: [0, 1, 1, 0] }}
                    transition={{ duration: 2.6, repeat: Infinity, ease: 'linear', times: [0, 0.12, 0.88, 1] }} />
            )}
        </span>
    );
};

/** One stage of the path: its marker on the rail, its name, a line about it, and what belongs to it. */
const Stage = ({ id, node, rail, title, note, action, children }: {
    id?: string; node: React.ReactNode; rail?: RailState; title: string; note: React.ReactNode; action?: React.ReactNode; children?: React.ReactNode;
}) => (
    <li id={id} className="relative pl-11 sm:pl-[52px] pb-8 last:pb-0 scroll-mt-6">
        <span className="absolute left-0 top-0">{node}</span>
        {rail && <Rail state={rail} />}
        <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
                <h2 className="text-[15px] font-semibold text-white leading-8">{title}</h2>
                <p className="-mt-1 text-[13px] text-slate-400 leading-snug">{note}</p>
            </div>
            {action}
        </div>
        {children}
    </li>
);

// ---- auto-escalation rule ------------------------------------------------------------------

// Verdict colours, the same ones the alert views use for what the AI decided
const VERDICT_CHIP: Record<string, { dot: string; on: string }> = {
    'Malicious': { dot: 'bg-rose-400', on: 'border-rose-400/50 bg-rose-500/15 text-rose-100' },
    'Suspicious': { dot: 'bg-amber-400', on: 'border-amber-400/50 bg-amber-500/15 text-amber-100' },
    'Already Blocked': { dot: 'bg-sky-400', on: 'border-sky-400/50 bg-sky-500/15 text-sky-100' },
    'False Positive': { dot: 'bg-slate-400', on: 'border-slate-300/40 bg-slate-500/20 text-slate-100' },
};
const SEVERITY_SHORT: Record<number, string> = { 4: 'Low', 7: 'Medium', 10: 'High', 13: 'Critical' };
const sentenceCase = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();

type AutoEscalationChange = Partial<{ auto_escalation_enabled: boolean; auto_escalation_min_score: number; auto_escalation_verdicts: string[] }>;

/** Auto-escalation, written as the rule it applies: "When the verdict is ... and the severity is at
    least ..., a case opens in <system>". It sits on the path between triage and case management. */
const EscalationRule = ({ value, activeSoar, target, rail, onSave }: {
    value: AutoEscalation; activeSoar: string; target?: ConnectorView; rail: RailState; onSave: (v: AutoEscalationChange) => void;
}) => {
    const verdicts = value.auto_escalation_verdicts.split(',').map((v) => v.trim()).filter(Boolean);
    const toggleVerdict = (v: string) => {
        const next = verdicts.includes(v) ? verdicts.filter((x) => x !== v) : [...verdicts, v];
        onSave({ auto_escalation_verdicts: next });
    };
    const disabled = activeSoar === 'none';
    const on = value.auto_escalation_enabled && !disabled;
    return (
        <Stage id="auto-escalation" rail={rail} title="Auto-escalation"
            node={<StageNode state={on ? 'live' : 'idle'}>{on ? <Zap size={15} /> : <ZapOff size={15} />}</StageNode>}
            note={disabled ? 'Choose a case-management system first.'
                : on ? 'After each AI scan, alerts that match this rule become cases without anyone stepping in.'
                : 'Off. Analysts escalate alerts themselves, from the alert view.'}
            action={
                <label className={cn('flex items-center gap-2.5 h-8 flex-shrink-0', disabled ? 'opacity-50' : 'cursor-pointer')}>
                    <span className={cn('text-[12.5px] font-medium', on ? 'text-cyan-200' : 'text-slate-400')}>{on ? 'On' : 'Off'}</span>
                    <button type="button" role="switch" aria-checked={value.auto_escalation_enabled} disabled={disabled} aria-label="Auto-escalation"
                        onClick={() => onSave({ auto_escalation_enabled: !value.auto_escalation_enabled })}
                        className={cn('relative w-10 h-[22px] rounded-full border transition-colors flex-shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/50',
                            value.auto_escalation_enabled ? 'bg-cyan-500/40 border-cyan-400/60' : 'bg-slate-800 border-slate-600')}>
                        <span className={cn('absolute top-[2px] w-4 h-4 rounded-full transition-all', value.auto_escalation_enabled ? 'left-[20px] bg-cyan-100' : 'left-[2px] bg-slate-400')} />
                    </button>
                </label>
            }>
            <AnimatePresence initial={false}>
                {on && (
                    <motion.div initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }}
                        transition={{ duration: 0.3, ease: [0.32, 0.72, 0, 1] }} className="overflow-hidden">
                        <div className={cn(INSET, 'mt-4 p-4')}>
                            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-2.5 text-[13px] text-slate-300">
                                <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-2">
                                    <span className="mr-0.5">When the verdict is</span>
                                    {VERDICTS.map((v) => {
                                        const picked = verdicts.includes(v);
                                        return (
                                            <button key={v} type="button" onClick={() => toggleVerdict(v)} aria-pressed={picked}
                                                className={cn('inline-flex items-center gap-1.5 h-7 px-2.5 rounded-md border text-[12.5px] transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-cyan-300/60',
                                                    picked ? VERDICT_CHIP[v].on : 'border-white/10 text-slate-400 hover:text-slate-200 hover:border-white/25')}>
                                                <span className={cn('w-1.5 h-1.5 rounded-full', VERDICT_CHIP[v].dot, !picked && 'opacity-50')} />
                                                {sentenceCase(v)}
                                            </button>
                                        );
                                    })}
                                </span>
                                <span className="inline-flex items-center gap-2.5 whitespace-nowrap">
                                    <span>and the severity is at least</span>
                                    <span className="inline-flex h-7 rounded-md border border-white/10 bg-slate-950/40 p-[2px]">
                                        {SEVERITY_FLOORS.map((s) => (
                                            <button key={s.value} type="button" title={s.label} onClick={() => onSave({ auto_escalation_min_score: s.value })}
                                                aria-pressed={value.auto_escalation_min_score === s.value}
                                                className={cn('px-2.5 rounded-[4px] text-[12.5px] transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-cyan-300/60',
                                                    value.auto_escalation_min_score === s.value ? 'bg-cyan-500/25 text-cyan-50' : 'text-slate-400 hover:text-slate-100')}>
                                                {SEVERITY_SHORT[s.value] || s.label}
                                            </button>
                                        ))}
                                    </span>
                                </span>
                                <span className="inline-flex items-center gap-2 whitespace-nowrap">
                                    <span>a case opens in</span>
                                    {target && (
                                        <span className="inline-flex items-center gap-1.5 font-semibold text-white">
                                            <span className="w-5 h-5 flex items-center justify-center"><LogoMark connector={target} iconSize={14} /></span>
                                            {target.name}
                                        </span>
                                    )}
                                </span>
                            </div>
                            {verdicts.length === 0 && (
                                <p className="mt-3 text-[12.5px] text-amber-300/90">Pick at least one verdict, otherwise nothing is escalated.</p>
                            )}
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>
        </Stage>
    );
};

// ---- the whole path -------------------------------------------------------------------------

// What the three agents do, in the order they run
const TRIAGE_STEPS = [
    { name: 'Extract', what: 'Pulls the IPs, domains, hashes and accounts out of the alert.' },
    { name: 'Investigate', what: 'Checks them against threat intelligence and past alerts.' },
    { name: 'Decide', what: 'Gives a verdict, with its evidence and MITRE ATT&CK mapping.' },
];

const PipelineFlow = ({ siem, soar, shownSiem, shownSoar, activeSoar, autoEscalation, onOpen, onTurnOff, onSave }: {
    siem: ConnectorView[]; soar: ConnectorView[]; shownSiem: ConnectorView[]; shownSoar: ConnectorView[];
    activeSoar: string; autoEscalation: AutoEscalation;
    onOpen: (c: ConnectorView) => void; onTurnOff: () => void; onSave: (v: AutoEscalationChange) => void;
}) => {
    const live = siem.filter((c) => ['connected', 'receiving', 'ready'].includes(c.status.state));
    const failing = siem.filter((c) => c.status.state === 'error');
    const target = soar.find((c) => c.id === activeSoar);
    const targetOk = !!target && ['connected', 'configured'].includes(target.status.state);
    const targetFailing = !!target && target.status.state === 'error';
    const auto = autoEscalation.auto_escalation_enabled && !!target;

    const intake: RailState = live.length ? 'live' : failing.length ? 'fault' : 'idle';
    const escalation: RailState = targetFailing ? 'fault' : auto && targetOk ? 'live' : 'idle';

    // One line for the whole path: how many connections in use are failing
    const issues = failing.length + (targetFailing ? 1 : 0);
    const health = issues ? { dot: 'bg-rose-400', text: `${issues} connection${issues > 1 ? 's need' : ' needs'} attention` }
        : !live.length ? { dot: 'bg-slate-400', text: 'No alert source connected' }
        : { dot: 'bg-emerald-400', text: 'All connections healthy' };

    return (
        <section className={PANEL}>
            <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 px-5 sm:px-7 py-5 border-b border-cyan-500/15">
                <div className="min-w-0">
                    <h1 className="text-[19px] font-semibold text-white tracking-tight leading-tight">Integrations</h1>
                    <p className="mt-1 text-[13px] text-slate-400 leading-snug">Connect your SIEM and your case-management system, and choose which alerts become cases.</p>
                </div>
                <span role="status" className="inline-flex items-center gap-2 h-8 px-3 rounded-full border border-white/10 bg-white/[0.04] text-[12.5px] text-slate-200 whitespace-nowrap">
                    <span className={cn('w-1.5 h-1.5 rounded-full', health.dot)} />
                    {health.text}
                </span>
            </header>

            <ol className="px-5 sm:px-7 py-7">
                <Stage node={<StageNode state={intake}><Radio size={15} /></StageNode>} rail={intake}
                    title="Alert sources" note="SIEMs that send their alerts to Nightshift.">
                    <ul className="mt-4 space-y-2.5">
                        {shownSiem.map((c) => <ConnectorRow key={c.id} connector={c} onOpen={() => onOpen(c)} />)}
                    </ul>
                </Stage>

                <Stage rail={live.length ? 'live' : 'idle'} title="AI triage"
                    node={<StageNode state="live"><img src={HAT_MARK} alt="" className="w-[62%] h-[62%] object-contain" /></StageNode>}
                    note="Three AI agents work on each alert in the severity range set under LLM settings.">
                    <ol className={cn(INSET, 'mt-4 grid sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-cyan-500/15')}>
                        {TRIAGE_STEPS.map((step) => (
                            <li key={step.name} className="px-4 py-3.5">
                                <span className="block text-[13.5px] font-semibold text-white">{step.name}</span>
                                <span className="mt-0.5 block text-[12.5px] text-slate-400 leading-snug">{step.what}</span>
                            </li>
                        ))}
                    </ol>
                </Stage>

                <EscalationRule value={autoEscalation} activeSoar={activeSoar} target={target} rail={escalation} onSave={onSave} />

                <Stage node={<StageNode state={targetFailing ? 'fault' : targetOk ? 'live' : 'idle'}><Briefcase size={15} /></StageNode>}
                    title="Case management" note="Where escalated alerts become cases. One system is in use at a time."
                    action={activeSoar !== 'none' && (
                        <button type="button" onClick={onTurnOff} title="Stop sending escalations to a case-management system"
                            className="inline-flex items-center gap-1.5 h-8 px-3 flex-shrink-0 rounded-lg border border-white/10 text-[12.5px] text-slate-300 hover:text-rose-200 hover:border-rose-400/40 hover:bg-rose-500/[0.07] transition-colors whitespace-nowrap focus:outline-none focus-visible:border-rose-300/60">
                            <Power size={13} />
                            Turn escalation off
                        </button>
                    )}>
                    <ul className="mt-4 space-y-2.5">
                        {shownSoar.map((c) => <ConnectorRow key={c.id} connector={c} onOpen={() => onOpen(c)} />)}
                    </ul>
                </Stage>
            </ol>
        </section>
    );
};

// ---- page ---------------------------------------------------------------------------------

export const IntegrationSettings: React.FC<{ onSubTabChange?: (tab: string | null) => void }> = ({ onSubTabChange }) => {
    const { token } = useSocAuth();
    const { serviceStatus } = useSocket();
    const [data, setData] = useState<IntegrationsData | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [openId, setOpenId] = useState<{ kind: 'siem' | 'soar'; id: string } | null>(null);
    const [switchTo, setSwitchTo] = useState<string | null>(null);

    useEffect(() => { onSubTabChange?.(null); }, [onSubTabChange]);

    const request = useCallback(async (path: string, init: RequestInit = {}) => {
        const res = await fetch(`${apiBase()}/api/integrations${path}`, {
            ...init,
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}`, ...(init.headers || {}) },
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.detail || `Request failed (HTTP ${res.status})`);
        return body;
    }, [token]);

    const load = useCallback(async () => {
        if (!token) return;
        try {
            setData(await request('/'));
            setError(null);
        } catch (e: any) {
            setError(e.message);
        }
    }, [request, token]);

    useEffect(() => { load(); }, [load]);

    // Live health from the socket overrides the status fetched with the page
    const withLiveStatus = useCallback((c: ConnectorView): ConnectorView => {
        const live = serviceStatus.connectors?.[c.kind]?.[c.id];
        return live ? { ...c, status: live, active: c.kind === 'soar' ? serviceStatus.active_soar === c.id : c.active } : c;
    }, [serviceStatus]);

    const siem = useMemo(() => (data?.siem || []).map(withLiveStatus), [data, withLiveStatus]);
    const soar = useMemo(() => (data?.soar || []).map(withLiveStatus), [data, withLiveStatus]);
    const activeSoar = serviceStatus.active_soar || data?.active_soar || 'none';
    const open = openId ? [...siem, ...soar].find((c) => c.kind === openId.kind && c.id === openId.id) : null;

    const makeActive = async (id: string) => {
        setSwitchTo(null);
        try {
            await request('/soar-active', { method: 'PUT', body: JSON.stringify({ connector: id }) });
            await load();
        } catch (e: any) { setError(e.message); }
    };

    const saveAutoEscalation = async (v: object) => {
        try {
            const updated = await request('/auto-escalation', { method: 'PUT', body: JSON.stringify(v) });
            setData((prev) => (prev ? { ...prev, auto_escalation: updated } : prev));
        } catch (e: any) { setError(e.message); }
    };

    const switchTarget = soar.find((c) => c.id === switchTo);
    // The generic webhook connectors are not offered here; one already in use (a source with a token,
    // or the active case management) stays listed so it can still be managed or turned off
    const listed = (c: ConnectorView) => c.id !== 'webhook' || (c.kind === 'siem' ? !!c.token_set : !!c.active);

    return (
        <div className="h-full w-full flex flex-col p-3 sm:p-6 overflow-y-auto custom-scrollbar relative">
            <div className="absolute inset-0 micro-grid-bg opacity-[0.03] pointer-events-none" />

            <div className="max-w-5xl w-full mx-auto sm:px-4 space-y-5 relative">
                {error && (
                    <div className="flex items-center gap-2 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-[13px] text-red-300">
                        <X size={14} className="flex-shrink-0" /> {error}
                    </div>
                )}

                {!data ? (
                    <div className="flex items-center justify-center py-24 text-cyan-500/60"><Loader2 className="animate-spin" /></div>
                ) : (
                    <PipelineFlow siem={siem} soar={soar} shownSiem={siem.filter(listed)} shownSoar={soar.filter(listed)}
                        activeSoar={activeSoar} autoEscalation={data.auto_escalation}
                        onOpen={(c) => setOpenId({ kind: c.kind, id: c.id })}
                        onTurnOff={() => setSwitchTo('none')} onSave={saveAutoEscalation} />
                )}
            </div>

            {typeof document !== 'undefined' && createPortal(
                <AnimatePresence>
                    {open && (
                        <ConnectorPanel
                            key={`${open.kind}-${open.id}`}
                            connector={open}
                            activeSoar={activeSoar}
                            request={request}
                            onChanged={load}
                            onClose={() => setOpenId(null)}
                            onMakeActive={(id) => setSwitchTo(id)}
                        />
                    )}
                    {switchTo && (
                        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
                            className="fixed inset-0 z-[9999] flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
                            onClick={() => setSwitchTo(null)}>
                            <motion.div initial={{ scale: 0.9, y: 20 }} animate={{ scale: 1, y: 0 }} exit={{ scale: 0.9, y: 20 }}
                                className="max-w-md w-full bg-slate-900/90 border border-white/10 rounded-3xl p-8 shadow-[0_20px_50px_rgba(0,0,0,0.5)]"
                                onClick={(e) => e.stopPropagation()}>
                                <div className="text-center space-y-3">
                                    <h3 className="text-xl font-black text-white tracking-wider uppercase">
                                        {switchTo === 'none' ? 'Turn escalation off?' : 'Change case management?'}
                                    </h3>
                                    <p className="text-sm text-slate-400 leading-relaxed">
                                        {switchTo === 'none'
                                            ? 'Analysts will not be able to escalate alerts, and auto-escalation stops.'
                                            : <>Escalations will go to <span className="font-bold text-cyan-300">{switchTarget?.name}</span> from now on. Existing cases stay where they are.</>}
                                    </p>
                                </div>
                                <div className="flex gap-4 pt-6">
                                    <button onClick={() => setSwitchTo(null)} className="flex-1 px-6 py-3 rounded-xl border border-white/5 bg-white/5 text-xs font-mono font-black text-white/40 hover:text-white/60 hover:bg-white/10 transition-all uppercase tracking-widest">
                                        Cancel
                                    </button>
                                    <button onClick={() => makeActive(switchTo)} className="flex-1 px-6 py-3 rounded-xl text-xs font-mono font-black text-slate-950 bg-cyan-400 hover:bg-cyan-300 transition-all uppercase tracking-widest">
                                        Confirm
                                    </button>
                                </div>
                            </motion.div>
                        </motion.div>
                    )}
                </AnimatePresence>,
                document.body
            )}
        </div>
    );
};
