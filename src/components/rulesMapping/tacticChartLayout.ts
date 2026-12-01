// The rules-per-tactic chart's geometry and looks, shared by the page and the PNG export.

/** One tactic of the chart: the rules mapped to it, and its techniques covered (for the tooltip). */
export interface TacticPoint { id: string; name: string; rules: number; covered: number; total: number }

/**
 * The two looks of the chart: the page's (dark, Geist) and the report's (white, a system face, so
 * the PNG draws the same on any machine). Line colours validated with the dataviz palette checks
 * against each surface.
 */
export interface ChartTheme {
    surface: string; line: string; value: string; muted: string; grid: string; axis: string;
    font: string; title: string; band: string; focus: string;
}
export const DARK: ChartTheme = {
    surface: '#0c1c27', line: '#00aba5', value: '#e2e8f0', muted: '#94a3b8', grid: 'rgba(148,163,184,0.14)',
    axis: 'rgba(148,163,184,0.4)', font: 'inherit', title: '#ffffff', band: 'rgba(0,171,165,0.08)', focus: '#67e8f9',
};
export const LIGHT: ChartTheme = {
    surface: '#ffffff', line: '#00938e', value: '#0f172a', muted: '#475569', grid: '#e2e8f0',
    axis: '#94a3b8', font: "'Segoe UI', Calibri, Arial, sans-serif", title: '#0f172a', band: 'transparent', focus: 'transparent',
};

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** Round axis steps (1, 2, 5 × 10ⁿ), whole numbers only. */
const niceScale = (max: number) => {
    if (max <= 0) return { top: 4, step: 1 };
    const rough = max / 5;
    const mag = 10 ** Math.floor(Math.log10(rough));
    const step = Math.max(1, [1, 2, 5, 10].map(f => f * mag).find(s => s >= rough) ?? mag * 10);
    return { top: Math.ceil(max / step) * step, step };
};

/** A tactic name on as few lines as fit the width, breaking between words only. */
const wrap = (name: string, maxChars: number) => {
    const lines: string[] = [];
    let line = '';
    for (const word of name.split(' ')) {
        if (line && `${line} ${word}`.length > maxChars) { lines.push(line); line = word; } else line = line ? `${line} ${word}` : word;
    }
    if (line) lines.push(line);
    return lines;
};

export interface Options { fontSize: number; plotHeight: number; top: number; yTitle: string; xTitle?: string }

/**
 * Where everything goes. Tactic names stay whole: they wrap onto two lines when each tactic has the
 * room, and are set at an angle when it does not.
 */
export const layout = (points: TacticPoint[], width: number, o: Options) => {
    const charW = o.fontSize * 0.56;
    const left = 58, right = 16;
    const band = (width - left - right) / Math.max(1, points.length);
    const maxChars = Math.max(4, Math.floor((band - 6) / charW));
    const wrapped = points.map(p => wrap(p.name, maxChars));
    const upright = wrapped.every(lines => lines.length <= 2 && lines.every(l => l.length * charW <= band - 2));
    const lineH = o.fontSize + 3;
    const longest = Math.max(...points.map(p => p.name.length), 1);
    // Set at an angle, neighbouring names stay apart by band × sin(angle): steeper when tactics are close
    const angle = band >= 56 ? 36 : 52;
    const labelBlock = upright ? Math.max(...wrapped.map(l => l.length), 1) * lineH + 6
        : Math.ceil(longest * charW * 0.88 * Math.sin((angle * Math.PI) / 180)) + o.fontSize + 4;
    const plotBottom = o.top + o.plotHeight;
    const height = plotBottom + 12 + labelBlock + (o.xTitle ? o.fontSize + 22 : 6);
    const { top: yTop, step } = niceScale(Math.max(0, ...points.map(p => p.rules)));
    const ticks = Array.from({ length: yTop / step + 1 }, (_, i) => i * step);
    const x = (i: number) => left + band * (i + 0.5);
    const y = (v: number) => plotBottom - (v / yTop) * o.plotHeight;
    return { left, right, band, wrapped, upright, angle, lineH, labelBlock, plotBottom, height, ticks, x, y };
};

export type Layout = ReturnType<typeof layout>;
