import { useEffect, useRef, useState } from 'react';
import { Info } from 'lucide-react';
import type { AppTab } from '../types';

/** What a section is for and how to use it, for the info icon beside its name in the header. */
interface Help { title: string; intro: string; stepsTitle: string; steps: string[]; note?: string }

const HELP: Partial<Record<AppTab, Help>> = {
    'DETECTION COVERAGE': {
        title: 'Detection Coverage',
        intro: 'See which MITRE ATT&CK techniques your SIEM detection rules cover, and where the gaps are.',
        stepsTitle: 'How to use it',
        steps: [
            'Import a rules export from your SIEM: Wazuh, Sigma, Elastic, Microsoft Sentinel, Splunk, Google SecOps, or a CSV or Excel list.',
            'Rules that come with ATT&CK tags are mapped automatically. For the others, ask the AI for suggestions, then accept or reject each one.',
            'Review the coverage by tactic and in the matrix, then export the mapping to Excel for your reports.',
        ],
        note: 'Rule sets are private to you until you share them with colleagues or with everyone on Nightshift.',
    },
};

/**
 * An info icon beside a section's name: hovering, focusing or clicking it explains the section.
 * Renders nothing for sections without an explanation.
 */
export const SectionHelp = ({ tab }: { tab: AppTab }) => {
    const help = HELP[tab];
    const [open, setOpen] = useState(false);
    const closeTimer = useRef<number | undefined>(undefined);
    const button = useRef<HTMLButtonElement>(null);

    const keepOpen = () => { window.clearTimeout(closeTimer.current); setOpen(true); };
    // A short delay, so the pointer can travel from the icon to the panel
    const closeSoon = () => { window.clearTimeout(closeTimer.current); closeTimer.current = window.setTimeout(() => setOpen(false), 160); };

    useEffect(() => () => window.clearTimeout(closeTimer.current), []);
    useEffect(() => {
        if (!open) return;
        const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); button.current?.focus(); } };
        document.addEventListener('keydown', onKey);
        return () => document.removeEventListener('keydown', onKey);
    }, [open]);

    if (!help) return null;
    const id = 'section-help';

    return (
        <span className="relative inline-flex" onMouseEnter={keepOpen} onMouseLeave={closeSoon}>
            <button ref={button} type="button" aria-label={`About ${help.title}`} aria-expanded={open} aria-controls={id}
                onClick={() => (open ? setOpen(false) : keepOpen())} onFocus={keepOpen} onBlur={closeSoon}
                className="w-6 h-6 -my-1 rounded-full inline-flex items-center justify-center text-cyan-400/70 hover:text-cyan-200 hover:bg-cyan-500/10 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                <Info size={15} strokeWidth={2.2} aria-hidden="true" />
            </button>
            {open && (
                <div id={id} role="region" aria-label={`About ${help.title}`}
                    className="tip-rise absolute left-0 top-full mt-3 w-[400px] max-w-[calc(100vw-48px)] rounded-xl border border-cyan-500/30 bg-slate-950/95 backdrop-blur-xl p-4 shadow-[0_20px_50px_rgba(0,0,0,0.55)] font-sans tracking-normal normal-case text-left cursor-default z-[1001]">
                    <div className="text-[15px] font-semibold text-white">{help.title}</div>
                    <p className="mt-1 text-[13px] text-slate-300 leading-relaxed">{help.intro}</p>
                    <div className="mt-3.5 text-[13px] font-medium text-slate-100">{help.stepsTitle}</div>
                    <ol className="mt-2 flex flex-col gap-2.5">
                        {help.steps.map((step, i) => (
                            <li key={i} className="flex gap-2.5 text-[13px] text-slate-300 leading-relaxed">
                                <span aria-hidden="true" className="shrink-0 w-5 h-5 mt-px rounded-full bg-cyan-500/10 border border-cyan-500/25 text-[11px] font-semibold text-cyan-200 tabular-nums inline-flex items-center justify-center">{i + 1}</span>
                                <span>{step}</span>
                            </li>
                        ))}
                    </ol>
                    {help.note && <p className="mt-3.5 pt-3 border-t border-cyan-500/15 text-[12px] text-slate-400 leading-relaxed">{help.note}</p>}
                </div>
            )}
        </span>
    );
};
