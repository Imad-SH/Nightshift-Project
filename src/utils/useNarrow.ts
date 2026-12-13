import { useCallback, useRef, useState } from 'react';

/**
 * Whether an element is narrower than `px`: its own width, not the window's (the alert panel can be narrow on
 * a wide screen). Returns a ref to put on the element, and the answer.
 */
export const useNarrow = (px: number) => {
    const [narrow, setNarrow] = useState(false);
    const observer = useRef<ResizeObserver | null>(null);
    const ref = useCallback((el: HTMLElement | null) => {
        observer.current?.disconnect();
        observer.current = null;
        if (!el) return;
        const measure = () => setNarrow(el.getBoundingClientRect().width < px);
        measure();
        observer.current = new ResizeObserver(measure);
        observer.current.observe(el);
    }, [px]);
    return [ref, narrow] as const;
};
