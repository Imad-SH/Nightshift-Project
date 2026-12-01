import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { DARK, layout, plural } from './tacticChartLayout';
import type { ChartTheme, Layout, Options, TacticPoint } from './tacticChartLayout';

/** The chart itself: plain SVG, so it renders the same on the page and in the exported image. */
export const ChartSvg = ({ points, width, l, o, theme, heading, active, hover, focus, interactive }: {
    points: TacticPoint[]; width: number; l: Layout; o: Options; theme: ChartTheme;
    heading?: { title: string; subtitle: string };
    active?: string | null; hover?: number | null; focus?: number | null;
    interactive?: {
        cursor: number;
        refs: React.MutableRefObject<(SVGRectElement | null)[]>;
        onHover: (i: number | null) => void; onFocus: (i: number | null) => void;
        onSelect: (i: number) => void; onKey: (e: React.KeyboardEvent, i: number) => void;
    };
}) => {
    const path = points.map((p, i) => `${i ? 'L' : 'M'}${l.x(i).toFixed(1)},${l.y(p.rules).toFixed(1)}`).join(' ');
    const fs = o.fontSize;
    return (
        <svg xmlns="http://www.w3.org/2000/svg" width={width} height={l.height} viewBox={`0 0 ${width} ${l.height}`}
            fontFamily={theme.font} style={{ display: 'block', overflow: 'visible' }}
            role={interactive ? 'group' : undefined} aria-label={interactive ? 'Rules per tactic' : undefined}>
            {heading && <>
                <rect width={width} height={l.height} fill={theme.surface} />
                <text x={l.left - 40} y={42} fontSize={fs + 9} fontWeight={700} fill={theme.title}>{heading.title}</text>
                <text x={l.left - 40} y={72} fontSize={fs} fill={theme.muted}>{heading.subtitle}</text>
            </>}

            {/* Hover and focus: a wash over the tactic's column, and a ring for the keyboard */}
            {hover != null && <rect x={l.left + l.band * hover} y={o.top - 18} width={l.band} height={l.plotBottom - o.top + 18 + 12 + l.labelBlock} rx={6} fill={theme.band} />}
            {focus != null && <rect x={l.left + l.band * focus + 1} y={o.top - 17} width={l.band - 2} height={l.plotBottom - o.top + 16 + 12 + l.labelBlock} rx={6} fill="none" stroke={theme.focus} strokeWidth={2} />}

            {/* Recessive grid and axis: hairlines, whole numbers */}
            {l.ticks.map(t => (
                <g key={t}>
                    <line x1={l.left} x2={width - l.right} y1={l.y(t)} y2={l.y(t)} stroke={t === 0 ? theme.axis : theme.grid} strokeWidth={1} shapeRendering="crispEdges" />
                    <text x={l.left - 10} y={l.y(t) + fs * 0.35} textAnchor="end" fontSize={fs - 1} fill={theme.muted} style={{ fontVariantNumeric: 'tabular-nums' }}>{t}</text>
                </g>
            ))}
            <text transform={`translate(${l.left - 44},${o.top + o.plotHeight / 2}) rotate(-90)`} textAnchor="middle" fontSize={fs - 1} fill={theme.muted}>{o.yTitle}</text>

            {/* The series: a 2px line, 8px markers ringed in the surface colour, the value above each */}
            <path d={path} fill="none" stroke={theme.line} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
            {points.map((p, i) => {
                const on = active === p.id;
                return (
                    <g key={p.id}>
                        <circle cx={l.x(i)} cy={l.y(p.rules)} r={on || hover === i ? 6 : 4} fill={theme.line} stroke={theme.surface} strokeWidth={2} />
                        {/* A halo in the surface colour keeps the figure clear where the line passes behind it */}
                        <text x={l.x(i)} y={l.y(p.rules) - 12} textAnchor="middle" fontSize={fs} fontWeight={on ? 700 : 600} fill={on ? theme.title : theme.value}
                            stroke={theme.surface} strokeWidth={4} strokeLinejoin="round" paintOrder="stroke">{p.rules}</text>
                    </g>
                );
            })}

            {/* Tactic names, whole */}
            {points.map((p, i) => {
                const on = active === p.id;
                const props = { fontSize: fs, fill: on ? theme.title : theme.muted, fontWeight: on ? 600 : 400 };
                return l.upright ? (
                    <text key={p.id} x={l.x(i)} y={l.plotBottom + 12 + fs} textAnchor="middle" {...props}>
                        {l.wrapped[i].map((line, k) => <tspan key={k} x={l.x(i)} dy={k ? l.lineH : 0}>{line}</tspan>)}
                    </text>
                ) : (
                    <text key={p.id} x={l.x(i)} y={l.plotBottom + 12 + fs * 0.6} textAnchor="end"
                        transform={`rotate(-${l.angle} ${l.x(i)} ${l.plotBottom + 12 + fs * 0.6})`} {...props}>{p.name}</text>
                );
            })}
            {o.xTitle && <text x={l.left + (width - l.left - l.right) / 2} y={l.height - 10} textAnchor="middle" fontSize={fs} fill={theme.muted}>{o.xTitle}</text>}

            {/* One hit area per tactic, bigger than its mark: the whole column, its name included.
                A single tab stop; the arrow keys move between tactics. */}
            {interactive && points.map((p, i) => (
                <rect key={p.id} ref={el => { interactive.refs.current[i] = el; }}
                    x={l.left + l.band * i} y={o.top - 18} width={l.band} height={l.plotBottom - o.top + 18 + 12 + l.labelBlock}
                    fill="transparent" role="button" tabIndex={i === interactive.cursor ? 0 : -1} aria-pressed={active === p.id}
                    aria-label={`${p.name}: ${plural(p.rules, 'rule')}, ${p.covered} of ${p.total} techniques covered. Select to list its rules.`}
                    style={{ cursor: 'pointer', outline: 'none' }}
                    onMouseEnter={() => interactive.onHover(i)} onMouseLeave={() => interactive.onHover(null)}
                    onFocus={() => interactive.onFocus(i)} onBlur={() => interactive.onFocus(null)}
                    onClick={() => interactive.onSelect(i)} onKeyDown={e => interactive.onKey(e, i)} />
            ))}
        </svg>
    );
};

const SCREEN: Omit<Options, 'plotHeight'> = { fontSize: 12, top: 26, yTitle: 'Rules' };

/**
 * Rules per tactic as a line across the ATT&CK matrix, in MITRE's order. Hovering or focusing a
 * tactic shows its figures; selecting it filters the rules, like the list view.
 */
export const TacticChart = ({ points, active, onSelect }: {
    points: TacticPoint[];
    active: string | null;
    onSelect: (id: string | null) => void;
}) => {
    const box = useRef<HTMLDivElement>(null);
    const refs = useRef<(SVGRectElement | null)[]>([]);
    const [width, setWidth] = useState(0);
    const [hover, setHover] = useState<number | null>(null);
    const [focus, setFocus] = useState<number | null>(null);
    const [cursor, setCursor] = useState(0);

    useLayoutEffect(() => {
        const el = box.current;
        if (!el) return;
        const measure = () => setWidth(Math.floor(el.clientWidth));
        measure();
        const observer = new ResizeObserver(measure);
        observer.observe(el);
        return () => observer.disconnect();
    }, []);
    const o = { ...SCREEN, plotHeight: 190 };
    const l = useMemo(() => (width ? layout(points, width, o) : null), [points, width]); // eslint-disable-line react-hooks/exhaustive-deps
    const shown = hover ?? focus;
    const tip = l && shown != null ? points[shown] : null;

    const onKey = (e: React.KeyboardEvent, i: number) => {
        const move = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : e.key === 'Home' ? -i : e.key === 'End' ? points.length - 1 - i : 0;
        if (move) {
            e.preventDefault();
            const next = Math.min(points.length - 1, Math.max(0, i + move));
            setCursor(next);
            refs.current[next]?.focus();
            return;
        }
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(active === points[i].id ? null : points[i].id); }
    };

    return (
        <div ref={box} className="relative w-full min-w-0" style={{ minHeight: 260 }}>
            {l && (
                <ChartSvg points={points} width={width} l={l} o={o} theme={DARK} active={active} hover={hover} focus={focus}
                    interactive={{
                        cursor, refs, onHover: setHover, onKey,
                        onFocus: i => { setFocus(i); if (i != null) setCursor(i); },
                        onSelect: i => onSelect(active === points[i].id ? null : points[i].id),
                    }} />
            )}
            {/* The figures of the tactic under the pointer or the keyboard: value first */}
            {l && tip && shown != null && (
                <div role="presentation" className="pointer-events-none absolute z-10 w-[200px] rounded-lg border border-cyan-500/30 bg-slate-950/95 px-3 py-2 shadow-[0_8px_24px_rgba(0,0,0,0.45)]"
                    style={{ left: Math.min(Math.max(0, l.x(shown) - 100), width - 200),
                        top: l.y(tip.rules) - 96 >= 0 ? l.y(tip.rules) - 96 : l.y(tip.rules) + 16 }}>
                    <div className="text-[15px] font-semibold text-white tabular-nums">{plural(tip.rules, 'rule')}</div>
                    <div className="text-[13px] text-slate-200">{tip.name}</div>
                    <div className="text-[12px] text-slate-400">{tip.covered} of {tip.total} techniques covered</div>
                </div>
            )}
        </div>
    );
};
