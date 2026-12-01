import { useEffect, useRef, useState } from 'react';
import { Check, Download, Loader2 } from 'lucide-react';

// Excel green: the button's body, the icon tab and their hover shades (white text on #107c41 is 5.2:1)
const BODY = 'bg-[#107c41] group-hover:bg-[#0e6b38]';
const TAB = 'bg-[#0b5e31] group-hover:bg-[#094f29]';

/** A spreadsheet sheet with a folded corner, drawn in white (a generic file icon, not Microsoft's logo). */
const SheetIcon = () => (
    <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeLinejoin="round">
        <path d="M6 2h9l5 5v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z" strokeWidth="1.6" />
        <path d="M15 2v5h5" strokeWidth="1.6" />
        <path d="M8 11h8M8 14h8M8 17h8M11 11v6" strokeWidth="1.4" />
    </svg>
);

type State = 'idle' | 'busy' | 'done';

/**
 * "Export to Excel" as a file download: Excel green, the sheet icon in a darker tab, a download arrow.
 * While the workbook is prepared it says so, then confirms the download for two seconds; its width
 * never changes, so nothing around it moves.
 */
export const ExcelExportButton = ({ onExport }: { onExport: () => Promise<boolean> }) => {
    const [state, setState] = useState<State>('idle');
    const timer = useRef<number | undefined>(undefined);
    useEffect(() => () => window.clearTimeout(timer.current), []);

    const run = async () => {
        if (state === 'busy') return;
        setState('busy');
        const ok = await onExport();
        setState(ok ? 'done' : 'idle');
        if (ok) timer.current = window.setTimeout(() => setState('idle'), 2000);
    };

    return (
        <button type="button" onClick={run} aria-busy={state === 'busy'} disabled={state === 'busy'}
            className="group h-9 inline-flex items-stretch rounded-[10px] overflow-hidden text-white text-[14px] font-semibold shadow-[0_1px_2px_rgba(0,0,0,0.35)] focus:outline-none focus-visible:ring-2 focus-visible:ring-white/85 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-900 disabled:cursor-progress">
            <span className={`flex items-center px-2.5 transition-colors ${TAB}`}>
                {state === 'busy' ? <Loader2 size={18} className="motion-safe:animate-spin" aria-hidden="true" />
                    : state === 'done' ? <Check size={18} strokeWidth={2.6} aria-hidden="true" /> : <SheetIcon />}
            </span>
            <span className={`flex items-center justify-center min-w-[156px] px-3.5 transition-colors ${BODY}`} aria-live="polite">
                {state === 'busy' ? 'Preparing workbook…' : state === 'done' ? 'Downloaded' : 'Export to Excel'}
            </span>
            <span className={`flex items-center px-2.5 border-l border-white/20 transition-colors ${BODY}`}>
                <Download size={16} strokeWidth={2.2} aria-hidden="true" className={state === 'idle' ? '' : 'opacity-40'} />
            </span>
        </button>
    );
};
