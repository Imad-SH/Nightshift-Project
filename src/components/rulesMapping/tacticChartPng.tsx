import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import { ChartSvg } from './TacticChart';
import { LIGHT, layout } from './tacticChartLayout';
import type { TacticPoint } from './tacticChartLayout';

// Sized for a report page: pasted at the page's width, the 15px text reads at about 6pt; drawn at
// twice the size, so it stays sharp
const EXPORT = { width: 1200, scale: 2, options: { fontSize: 15, plotHeight: 300, top: 116, yTitle: 'Rules', xTitle: 'MITRE ATT&CK tactics' } };

/**
 * The chart as a PNG on a white background, for reports: drawn as SVG off screen, then painted on a
 * canvas at twice the size so it stays sharp when pasted into a document.
 */
export const chartPng = async (points: TacticPoint[], heading: { title: string; subtitle: string }): Promise<Blob> => {
    const l = layout(points, EXPORT.width, EXPORT.options);
    const host = document.createElement('div');
    const root = createRoot(host);
    flushSync(() => root.render(<ChartSvg points={points} width={EXPORT.width} l={l} o={EXPORT.options} theme={LIGHT} heading={heading} />));
    const markup = host.innerHTML;
    root.unmount();

    const image = new Image();
    await new Promise<void>((resolve, reject) => {
        image.onload = () => resolve();
        image.onerror = () => reject(new Error('The chart could not be drawn as an image.'));
        image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(markup)}`;
    });
    const canvas = document.createElement('canvas');
    canvas.width = EXPORT.width * EXPORT.scale;
    canvas.height = l.height * EXPORT.scale;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('This browser cannot draw the image.');
    ctx.fillStyle = LIGHT.surface;
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.scale(EXPORT.scale, EXPORT.scale);
    ctx.drawImage(image, 0, 0, EXPORT.width, l.height);
    return new Promise((resolve, reject) => canvas.toBlob(b => (b ? resolve(b) : reject(new Error('The image could not be created.'))), 'image/png'));
};

/** Copying an image needs the async clipboard, which browsers only give a secure page (https or localhost). */
export const canCopyImage = () =>
    typeof window !== 'undefined' && window.isSecureContext && typeof ClipboardItem !== 'undefined' && !!navigator.clipboard?.write;
