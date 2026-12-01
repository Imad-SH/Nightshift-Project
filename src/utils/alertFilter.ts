/** The Live Alerts filter: what can be filtered on, and how many groups of it are in use. (The keyword
 *  search is separate: the search bar in the Live Alerts header, see utils/alertSearch.ts.) */

export interface FilterState {
    severities: number[];
    showOnlyAnalyzed: boolean;
    selectedVerdicts: string[];
    startDate?: string;
    endDate?: string;
    relativeDays?: string;
    relativeHours?: string;
    relativeMinutes?: string;
}

export const defaultFilter: FilterState = {
    severities: [],
    showOnlyAnalyzed: false,
    selectedVerdicts: [],
    startDate: '',
    endDate: '',
    relativeDays: '',
    relativeHours: '',
    relativeMinutes: ''
};

/** How many kinds of filter are set: time, severity, AI analysis (the "N active" count) */
export function activeFilterCount(f: FilterState): number {
    const time = !!(f.startDate || f.endDate || f.relativeDays || f.relativeHours || f.relativeMinutes);
    return [time, f.severities.length > 0, f.showOnlyAnalyzed].filter(Boolean).length;
}
