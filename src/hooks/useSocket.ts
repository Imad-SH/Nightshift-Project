import { useEffect, useState, useCallback, useSyncExternalStore } from 'react';
import { io, Socket } from 'socket.io-client';
import type { Alert, SocketEvent, PresenceUser, PresenceStatus, ScanRun, AlertVisibility, CaseStatus } from '../types';
import { apiBase } from '../config';
import { useSocAuth } from '../contexts/AuthContext';

// GLOBAL SINGLETON STATE
let globalSocket: Socket | null = null;
let globalAlerts: Alert[] = [];
let globalEventsState: Record<string, SocketEvent> = {};
let globalIsConnected = false;

// The signed-in account, for the live events that depend on whose alert it is
let globalUsername: string | undefined;

/** Take a deleted alert out of the list (from the server's alert_deleted, or right after deleting it
 *  here); App clears the selection when it was the open alert ('alert-deleted' window event). Also
 *  used when a colleague makes one of their imports private again: it is gone for this analyst too. */
function dropAlert(id: string) {
    if (!globalAlerts.some(a => a.id === id)) return;
    globalAlerts = globalAlerts.filter(a => a.id !== id);
    delete globalEventsState[id];
    notifyListeners(true);
    window.dispatchEvent(new CustomEvent('alert-deleted', { detail: { alert_id: id } }));
}

/** Change fields of one alert as a new object (the memoised cards re-render), and of its live event,
 *  which the inspector reads on top of the alert */
function patchAlert(id: string, fields: Partial<Alert>) {
    if (!globalAlerts.some(a => a.id === id)) return;
    globalAlerts = globalAlerts.map(a => (a.id === id ? { ...a, ...fields } : a));
    if (globalEventsState[id]) globalEventsState[id] = { ...globalEventsState[id], ...fields } as SocketEvent;
}

/** An alert as the server sends it with the history (and when a colleague shares one) */
function alertFromServer(rawAlert: any) {
    return {
        id: rawAlert.id || `${rawAlert.title}-${rawAlert.timestamp}`,
        title: rawAlert.title,
        timestamp: rawAlert.timestamp,
        status: rawAlert.status || 'waiting',
        pipeline_status: rawAlert.status || 'waiting',
        level: rawAlert.rule_level || 0,
        agent: rawAlert.source || 'Win-Agent-01',
        rawData: rawAlert.raw_data || rawAlert,
        verdict: rawAlert.verdict,
        graph_state: rawAlert.graph_state,
        alert_status: rawAlert.alert_status,
        thehive_id: rawAlert.thehive_id || null,
        thehive_url: rawAlert.thehive_url || null,
        flowintel_id: rawAlert.flowintel_id || null,
        flowintel_url: rawAlert.flowintel_url || null,
        case_url: rawAlert.case_url || null,
        case_system: rawAlert.case_system || null,
        case_id: rawAlert.case_id || null,
        source_system: rawAlert.source_system || 'wazuh',
        visibility: (rawAlert.visibility || 'public') as AlertVisibility,
        owner: rawAlert.owner || null,
        case_status: rawAlert.case_status || null,
        escalated_by: rawAlert.escalated_by || null,
        escalated_by_user: rawAlert.escalated_by_user || null,
        escalated_at: rawAlert.escalated_at || null,
        siem_url: rawAlert.siem_url || null,
    };
}

/** The AI analysis saved with an alert (history), so it shows without scanning again */
function hydrateEvent(rawAlert: any) {
    const id = rawAlert.id || `${rawAlert.title}-${rawAlert.timestamp}`;

    // Prioritize backend-provided AI results for persistence
    const aiResults = rawAlert.ai_analysis_results || {};
    const hasResults = Object.keys(aiResults).length > 0;

    const isActivePhase = ['running', 'extracting', 'investigating', 'judging'].includes(rawAlert.status);
    const isCompleted = rawAlert.status === 'completed';

    const soarFields = {
        thehive_id: rawAlert.thehive_id || null,
        thehive_url: rawAlert.thehive_url || null,
        flowintel_id: rawAlert.flowintel_id || null,
        flowintel_url: rawAlert.flowintel_url || null,
        case_url: rawAlert.case_url || null,
        case_system: rawAlert.case_system || null,
        case_id: rawAlert.case_id || null,
        case_status: rawAlert.case_status || null,
        escalated_by: rawAlert.escalated_by || null,
        escalated_by_user: rawAlert.escalated_by_user || null,
        escalated_at: rawAlert.escalated_at || null,
    };

    if (rawAlert.updates && rawAlert.updates.length > 0) {
        globalEventsState[id] = {
            alert_id: id,
            pipeline_status: rawAlert.status || 'completed',
            current_node: rawAlert.updates[rawAlert.updates.length - 1]?.node || 'completed',
            log_monologue: rawAlert.updates.map((u: any) => u.log).filter(Boolean),
            updates: rawAlert.updates,
            node_results: aiResults,
            verdict: rawAlert.verdict,
            graph_state: rawAlert.graph_state,
            report_path: rawAlert.report_path,
            ...soarFields,
        };
    } else if (hasResults || isCompleted || isActivePhase) {
        let node = 'completed';
        if (rawAlert.status === 'extracting') node = 'agent_screener';
        if (rawAlert.status === 'investigating') node = 'agent_investigator';
        if (rawAlert.status === 'judging') node = 'agent_judge';

        globalEventsState[id] = {
            alert_id: id,
            pipeline_status: rawAlert.status || 'completed',
            current_node: node,
            log_monologue: ['[REHYDRATED] Analysis history loaded.'],
            updates: [],
            node_results: aiResults,
            verdict: rawAlert.verdict,
            graph_state: rawAlert.graph_state,
            report_path: rawAlert.report_path,
            ...soarFields,
        };
    }
}

/** Set who sees some of this analyst's imports, here at once (the server confirms it to every tab) */
export function applyVisibility(ids: string[], visibility: AlertVisibility) {
    ids.forEach(id => patchAlert(id, { visibility }));
    notifyListeners(true);
}

/** Ask the server to check the SOAR for closed cases now (the Open cases list was opened) */
export const requestCaseStatusRefresh = () => { globalSocket?.emit('refresh_case_status'); };
export interface ConnectorStatus { state: string; message: string; checked_at?: string | null }
export interface ServiceStatus {
    wazuh: string;
    thehive: string;
    flowintel: string;
    active_soar: string;
    /** Overall alert intake status (any SIEM): ONLINE / OFFLINE */
    system?: string;
    /** Per-connector health, by kind then connector id (a SIEM and a SOAR may share an id) */
    connectors?: { siem?: Record<string, ConnectorStatus>; soar?: Record<string, ConnectorStatus> };
}
let globalServiceStatus: ServiceStatus = { wazuh: 'DISCONNECTED', thehive: 'DISCONNECTED', flowintel: 'DISCONNECTED', active_soar: 'thehive' };

const listeners = new Set<(state: { 
    alerts: Alert[]; 
    events: Record<string, SocketEvent>; 
    isConnected: boolean;
    serviceStatus: ServiceStatus;
}) => void>();

let notificationTimeout: ReturnType<typeof setTimeout> | null = null;
const notifyListeners = (immediate = false) => {
    const trigger = () => {
        const state = { 
            alerts: [...globalAlerts], 
            events: { ...globalEventsState },
            isConnected: globalIsConnected,
            serviceStatus: { ...globalServiceStatus }
        };
        listeners.forEach(l => l(state));
    };

    if (immediate) {
        if (notificationTimeout) {
            clearTimeout(notificationTimeout);
            notificationTimeout = null; // CRITICAL: Reset to null so throttled path isn't permanently blocked
        }
        trigger();
        return;
    }

    if (!notificationTimeout) {
        notificationTimeout = setTimeout(() => {
            trigger();
            notificationTimeout = null;
        }, 100); // 100ms throttle
    }
};

// Access token sent in the Socket.IO handshake. Read on every (re)connect, so a
// reconnection after token refresh presents the current token.
let socketToken: string | null = null;

// SHARED SESSIONS: who is connected and which alert each analyst has open. Kept apart from the
// alert state so a colleague opening an alert only re-renders the components that show presence.
let globalPresence: PresenceUser[] = [];
const presenceListeners = new Set<() => void>();
// What this tab last reported, sent again after every (re)connect
let reportedPresence: { viewing: string | null; idle: boolean } = { viewing: null, idle: false };

export const reportPresence = (update: { viewing?: string | null; idle?: boolean }) => {
    const next = { ...reportedPresence, ...update };
    if (next.viewing === reportedPresence.viewing && next.idle === reportedPresence.idle) return;
    reportedPresence = next;
    if (globalSocket?.connected) globalSocket.emit('presence_update', reportedPresence);
};

// The status this analyst chose, kept in the browser too: after a server restart, the first
// connection gives it back (the server keeps statuses in memory only)
const STATUS_KEY = 'nightshift.presenceStatus';
export const savedStatus = (): { status: PresenceStatus; message: string } | null => {
    try {
        const saved = JSON.parse(localStorage.getItem(STATUS_KEY) || 'null');
        return saved && typeof saved.status === 'string' ? { status: saved.status, message: String(saved.message || '') } : null;
    } catch {
        return null;
    }
};
export const saveStatus = (status: PresenceStatus, message: string) => {
    try { localStorage.setItem(STATUS_KEY, JSON.stringify({ status, message })); } catch { /* storage unavailable */ }
};

/** Change this analyst's status and message, for every colleague to see */
export const setMyStatus = (status: PresenceStatus, message: string) => {
    saveStatus(status, message);
    globalSocket?.emit('presence_update', { status, message });
};

// Away after this long without mouse or keyboard input, or this long after the tab is hidden
const IDLE_AFTER_MS = 5 * 60 * 1000;
const HIDDEN_IDLE_AFTER_MS = 60 * 1000;

/** Tells colleagues which alert this tab has open (null for none), and when its user is away. */
export const usePresenceReporter = (viewing: string | null) => {
    useEffect(() => { reportPresence({ viewing }); }, [viewing]);

    useEffect(() => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        let lastActivity = 0;
        const awayIn = (ms: number) => {
            clearTimeout(timer);
            timer = setTimeout(() => reportPresence({ idle: true }), ms);
        };
        const onActivity = () => {
            const now = Date.now();
            if (now - lastActivity < 1000) return; // pointer moves fire constantly
            lastActivity = now;
            if (document.visibilityState !== 'visible') return;
            reportPresence({ idle: false });
            awayIn(IDLE_AFTER_MS);
        };
        const onVisibility = () => {
            if (document.visibilityState === 'visible') {
                reportPresence({ idle: false });
                awayIn(IDLE_AFTER_MS);
            } else {
                awayIn(HIDDEN_IDLE_AFTER_MS);
            }
        };
        const inputs = ['pointermove', 'pointerdown', 'keydown', 'wheel'] as const;
        inputs.forEach(e => window.addEventListener(e, onActivity, { passive: true }));
        document.addEventListener('visibilitychange', onVisibility);
        onVisibility();
        return () => {
            clearTimeout(timer);
            inputs.forEach(e => window.removeEventListener(e, onActivity));
            document.removeEventListener('visibilitychange', onVisibility);
        };
    }, []);
};

const subscribePresence = (onChange: () => void) => {
    presenceListeners.add(onChange);
    return () => { presenceListeners.delete(onChange); };
};
const presenceSnapshot = () => globalPresence;

export const usePresence = () => useSyncExternalStore(subscribePresence, presenceSnapshot);

export const useSocket = () => {
    const [alerts, setAlerts] = useState<Alert[]>(globalAlerts);
    const [events, setEvents] = useState<Record<string, SocketEvent>>(globalEventsState);
    const [isConnected, setIsConnected] = useState(globalSocket?.connected || globalIsConnected);
    const [serviceStatus, setServiceStatus] = useState(globalServiceStatus);
    const { token, user } = useSocAuth();
    if (token) socketToken = token;
    const username: string | undefined = (user as any)?.preferred_username;
    useEffect(() => { if (username) globalUsername = username; }, [username]);

    // Track component unmount
    useEffect(() => {
        let isMounted = true;
        const listener = (state: { 
            alerts: Alert[]; 
            events: Record<string, SocketEvent>; 
            isConnected: boolean;
            serviceStatus: ServiceStatus;
        }) => {
            if (isMounted) {
                setAlerts(state.alerts);
                setEvents(state.events);
                setIsConnected(state.isConnected);
                setServiceStatus(state.serviceStatus);
            }
        };
        listeners.add(listener);

        if (!globalSocket) {
            // Same origin as the page unless the runtime config points elsewhere
            const socketUrl = apiBase() || window.location.origin;
            console.log(`🔌 [Socket] Initializing connection to ${socketUrl}`);
            globalSocket = io(socketUrl, {
                auth: (cb) => cb({ token: socketToken }),
                reconnection: true,
                reconnectionAttempts: 20,
                reconnectionDelay: 1000,
                transports: ['websocket', 'polling']
            });

            globalSocket.on('connect', () => {
                console.log('🔌 [Socket] Established NEW connection');
                globalIsConnected = true;
                notifyListeners(true);
                // A new connection starts unknown to the server: say again what this tab has open,
                // with the status saved here in case the server lost it
                const saved = savedStatus();
                globalSocket?.emit('presence_update', saved ? { ...reportedPresence, saved } : reportedPresence);
            });

            globalSocket.on('disconnect', () => {
                console.log('🔌 [Socket] Connection lost');
                globalIsConnected = false;
                notifyListeners(true);
                // Offline, the list would only go stale
                globalPresence = [];
                presenceListeners.forEach(l => l());
            });

            globalSocket.on('presence', (payload: { users?: PresenceUser[] }) => {
                globalPresence = Array.isArray(payload?.users) ? payload.users : [];
                presenceListeners.forEach(l => l());
            });

            globalSocket.on('alert_history', (payload: { alerts: any[], is_append?: boolean }) => {
                const history = payload.alerts || [];
                const isAppend = payload.is_append || false;
                
                console.log(`📜 [Socket] Syncing history (${history.length} records, append=${isAppend})`);

                const newAlerts = history.map(alertFromServer);

                if (isAppend) {
                    // Filter out any duplicates that might have been ingested in real-time
                    const existingIds = new Set(globalAlerts.map(a => a.id));
                    const uniqueNewAlerts = newAlerts.filter(a => !existingIds.has(a.id));
                    globalAlerts = [...globalAlerts, ...uniqueNewAlerts];
                } else {
                    globalAlerts = newAlerts;
                }

                history.forEach(hydrateEvent);
                notifyListeners(true);
            });

            globalSocket.on('new_alert', (newAlert: any) => {
                const derivedId = newAlert.id || `${newAlert.title}-${newAlert.timestamp}`;
                const alert: Alert = {
                    id: derivedId, title: newAlert.title, timestamp: newAlert.timestamp,
                    status: newAlert.status || 'waiting', level: newAlert.rule_level || 0,
                    agent: newAlert.source || 'Win-Agent-01', rawData: newAlert.raw_data || newAlert,
                    visibility: newAlert.visibility || 'public', owner: newAlert.owner || null,
                    siem_url: newAlert.siem_url || null,
                };

                if (globalAlerts.some(a => a.id === alert.id)) return;
                globalAlerts = [alert, ...globalAlerts];
                globalEventsState[alert.id] = {
                    alert_id: alert.id, pipeline_status: 'waiting', current_node: 'listener',
                    log_monologue: [`[INIT] Alert Ingested: ${alert.title}`],
                    evidence: { source_ip: '0.0.0.0', cti_score: 0, internal_frequency: 0 },
                    updates: [], node_results: {}
                };
                notifyListeners(true); // Immediate: new alerts must appear instantly
            });

            // An analyst deleted an alert they had added: it leaves every list
            globalSocket.on('alert_deleted', (data: { alert_id?: string }) => {
                if (data?.alert_id) dropAlert(data.alert_id);
            });

            // An import was shared with everyone (colleagues get it, in date order), or made private
            // again (it leaves everyone's list but its owner's)
            globalSocket.on('alert_visibility', (data: { alert_id?: string; visibility?: AlertVisibility; owner?: string | null; alert?: any }) => {
                const id = data?.alert_id;
                if (!id || !data.visibility) return;
                const known = globalAlerts.some(a => a.id === id);
                if (data.visibility === 'public') {
                    if (known) {
                        patchAlert(id, { visibility: 'public' });
                    } else if (data.alert) {
                        const shared = alertFromServer(data.alert);
                        const time = new Date(shared.timestamp).getTime();
                        const at = globalAlerts.findIndex(a => new Date(a.timestamp).getTime() < time);
                        globalAlerts = at === -1 ? [...globalAlerts, shared] : [...globalAlerts.slice(0, at), shared, ...globalAlerts.slice(at)];
                        hydrateEvent(data.alert);
                    }
                    notifyListeners(true);
                } else if (data.owner && data.owner === globalUsername) {
                    patchAlert(id, { visibility: 'private' });
                    notifyListeners(true);
                } else {
                    dropAlert(id);
                }
            });

            // The SOAR closed (or reopened) the case of an escalated alert
            globalSocket.on('case_status', (data: { alert_id?: string; case_status?: CaseStatus | null }) => {
                if (!data?.alert_id) return;
                patchAlert(data.alert_id, { case_status: data.case_status ?? null });
                notifyListeners(true);
            });

            globalSocket.on('service_status', (status: any) => {
                console.log('🛰️ [Socket] Service Health Update:', status);
                globalServiceStatus = { 
                    wazuh: status.wazuh, 
                    thehive: status.thehive,
                    flowintel: status.flowintel || 'DISCONNECTED',
                    active_soar: status.active_soar || 'thehive',
                    system: status.system,
                    connectors: status.connectors,
                };
                notifyListeners(true); // Immediate: health status changes must reflect instantly
            });

            globalSocket.on('agent_update', (update: any) => {
                // An escalation: who did it and its open case, even on an alert with no live state yet
                if (update.escalated_by || update.case_status) {
                    patchAlert(update.alert_id, {
                        ...(update.escalated_by ? { escalated_by: update.escalated_by, escalated_by_user: update.escalated_by_user || null, escalated_at: update.escalated_at || new Date().toISOString() } : {}),
                        ...(update.case_status ? { case_status: update.case_status } : {}),
                        ...(update.case_id ? { case_id: update.case_id, case_system: update.case_system || null, case_url: update.case_url || null } : {}),
                    });
                    notifyListeners();
                }

                // A scan starting: handled even for an alert this tab has no state for yet, so an
                // analysis a colleague (or the automatic analysis) starts shows up live everywhere
                if (update.node === 'reset') {
                    // CLEAR GLOBAL ALERT DATA TO PREVENT UI GHOSTS
                    const alertToReset = globalAlerts.find(a => a.id === update.alert_id);
                    if (alertToReset) {
                        alertToReset.verdict = undefined;
                        alertToReset.status = 'running';
                        alertToReset.graph_state = undefined;
                        if (alertToReset.rawData) {
                            alertToReset.rawData.graph_layout = undefined;
                            alertToReset.rawData.ai_analysis_results = {};
                            if (update.run) alertToReset.rawData.ai_run = update.run;
                        }
                    }

                    globalEventsState[update.alert_id] = {
                        alert_id: update.alert_id,
                        pipeline_status: 'running',
                        current_node: 'reset',
                        log_monologue: ['♻️ Starting fresh investigation sequence...'],
                        updates: [],
                        node_results: {},
                        run: update.run || globalEventsState[update.alert_id]?.run,
                    };
                    notifyListeners(true);
                    return;
                }

                const existingEvt = globalEventsState[update.alert_id];
                if (existingEvt) {
                    // Create a new updated event object
                    const updatedEvt = { ...existingEvt };
                    updatedEvt.current_node = update.node;

                    // Who stopped the scan
                    if (update.run) {
                        updatedEvt.run = update.run;
                        const globalAlert = globalAlerts.find(a => a.id === update.alert_id);
                        if (globalAlert?.rawData) globalAlert.rawData.ai_run = update.run;
                    }
                    
                    if (update.log) {
                        updatedEvt.log_monologue = [...existingEvt.log_monologue, update.log];
                    }
                    
                    if (update.data) {
                        updatedEvt.node_results = { 
                            ...existingEvt.node_results, 
                            [update.node]: { ...(existingEvt.node_results?.[update.node] || {}), ...update.data } 
                        };
                    }
                    
                    updatedEvt.updates = [...(existingEvt.updates || []), update];

                    if (update.pipeline_status) {
                        updatedEvt.pipeline_status = update.pipeline_status;
                        const globalAlert = globalAlerts.find(a => a.id === update.alert_id);
                        if (globalAlert) {
                            globalAlert.status = update.pipeline_status;
                            if (update.verdict) globalAlert.verdict = update.verdict;
                            if (update.pipeline_status === 'completed' || update.pipeline_status === 'failed') {
                                globalAlert.rawData = {
                                    ...globalAlert.rawData,
                                    ai_analysis_results: updatedEvt.node_results,
                                    pipeline_status: update.pipeline_status
                                };
                            }
                        }
                    }

                    if (update.thehive_id || update.flowintel_id || update.case_url || update.case_id) {
                        const globalAlert = globalAlerts.find(a => a.id === update.alert_id);
                        if (globalAlert) {
                            if (update.thehive_id) (globalAlert as any).thehive_id = update.thehive_id;
                            if (update.thehive_url) (globalAlert as any).thehive_url = update.thehive_url;
                            if (update.flowintel_id) (globalAlert as any).flowintel_id = update.flowintel_id;
                            if (update.flowintel_url) (globalAlert as any).flowintel_url = update.flowintel_url;
                            if (update.case_url) (globalAlert as any).case_url = update.case_url;
                            if (update.case_id) (globalAlert as any).case_id = update.case_id;
                            if (update.case_system) (globalAlert as any).case_system = update.case_system;
                        }
                        if (update.thehive_id) (updatedEvt as any).thehive_id = update.thehive_id;
                        if (update.thehive_url) (updatedEvt as any).thehive_url = update.thehive_url;
                        if (update.flowintel_id) (updatedEvt as any).flowintel_id = update.flowintel_id;
                        if (update.flowintel_url) (updatedEvt as any).flowintel_url = update.flowintel_url;
                        if (update.case_url) (updatedEvt as any).case_url = update.case_url;
                        if (update.case_id) (updatedEvt as any).case_id = update.case_id;
                        if (update.case_system) (updatedEvt as any).case_system = update.case_system;
                    }

                    globalEventsState[update.alert_id] = updatedEvt;
                    notifyListeners();
                }
            });
        } else {
            // Check connected state on re-mount to ensure UI sync
            if (globalSocket.connected) {
                globalIsConnected = true;
                notifyListeners(true);
            }
        }

        const handleLocalAgentUpdate = (e: any) => {
            const update = e.detail;
            const existingEvt = globalEventsState[update.alert_id];
            if (existingEvt) {
                // Immutable update to ensure React components detect the change
                const updatedEvt = { 
                    ...existingEvt,
                    log_monologue: update.log ? [...existingEvt.log_monologue, update.log] : existingEvt.log_monologue
                };

                if (update.pipeline_status) {
                    updatedEvt.pipeline_status = update.pipeline_status;
                    const globalAlert = globalAlerts.find(a => a.id === update.alert_id);
                    if (globalAlert) {
                        globalAlert.status = update.pipeline_status;
                    }
                }

                globalEventsState[update.alert_id] = updatedEvt;
                notifyListeners();
            }
        };
        window.addEventListener('agent_update', handleLocalAgentUpdate);

        return () => { 
            isMounted = false;
            listeners.delete(listener); 
            window.removeEventListener('agent_update', handleLocalAgentUpdate);
        };
    }, []);

    const getEventById = useCallback((id: string | undefined): SocketEvent | null => {
        if (!id) return null;
        return globalEventsState[id] || null;
    }, []);

    const injectAlert = useCallback((rawEmittable: any) => {
        const id = rawEmittable.id || `${rawEmittable.title}-${rawEmittable.timestamp}`;
        if (globalAlerts.some(a => a.id === id)) return;
        const alert: Alert = {
            id,
            title: rawEmittable.title,
            timestamp: rawEmittable.timestamp,
            status: rawEmittable.status || 'waiting',
            level: rawEmittable.rule_level || 0,
            agent: rawEmittable.source || 'Win-Agent-01',
            rawData: rawEmittable.raw_data || rawEmittable,
            visibility: rawEmittable.visibility || 'public',
            owner: rawEmittable.owner || null,
            siem_url: rawEmittable.siem_url || null,
        };
        globalAlerts = [alert, ...globalAlerts];
        globalEventsState[id] = {
            alert_id: id, pipeline_status: 'waiting', current_node: 'listener',
            log_monologue: [`[INIT] Alert Ingested: ${alert.title}`],
            evidence: { source_ip: '0.0.0.0', cti_score: 0, internal_frequency: 0 },
            updates: [], node_results: {}
        };
        notifyListeners(true);
    }, []);

    const resetEvent = (id: string, run?: ScanRun) => {
        if (!id) return;

        // CLEAR GLOBAL ALERT DATA TO PREVENT UI GHOSTS
        const alertToReset = globalAlerts.find(a => a.id === id);
        if (alertToReset) {
            alertToReset.verdict = undefined;
            alertToReset.status = 'running';
            if (run && alertToReset.rawData) alertToReset.rawData.ai_run = run;
        }

        globalEventsState[id] = {
            alert_id: id, pipeline_status: 'running', current_node: 'reset',
            log_monologue: [`[RESET] Investigation restarted`],
            evidence: { source_ip: '0.0.0.0', cti_score: 0, internal_frequency: 0 },
            node_results: {}, updates: [],
            run: run || globalEventsState[id]?.run,
        };
        globalSocket?.emit('start_investigation', { alert_id: id });
        notifyListeners(true);
    };

    const loadMoreHistory = (currentCount: number, loadAll: boolean = false) => {
        if (globalSocket?.connected) {
            console.log(`📡 [Socket] Requesting ${loadAll ? 'FULL' : 'partial'} history (skip=${currentCount})`);
            globalSocket.emit('get_alerts_history', { 
                hours: -1, 
                skip: loadAll ? 0 : currentCount, 
                limit: loadAll ? 20000 : 200, 
                is_append: true 
            });
        }
    };



    const saveGraphState = (alert_id: string, nodes: any[], edges: any[]) => {
        if (globalSocket?.connected) {
            globalSocket.emit('save_graph_state', { alert_id, nodes, edges });
            
            // CRITICAL: Update local events state so rehydration is instant
            if (globalEventsState[alert_id]) {
                globalEventsState[alert_id] = {
                    ...globalEventsState[alert_id],
                    graph_state: { nodes, edges, last_updated: new Date().toISOString() }
                };
            }

            const alert = globalAlerts.find(a => a.id === alert_id);
            if (alert) alert.rawData = { ...alert.rawData, graph_layout: { nodes, edges, last_updated: new Date().toISOString() } };
            
            // No need to notify listeners for background saves to avoid re-render loops
            // notifyListeners(); 
        }
    };

    const loadAlertsByDateRange = (startDate: string, endDate: string) => {
        if (globalSocket?.connected && startDate && endDate) {
            console.log(`📡 [Socket] Requesting historical alerts between ${startDate} and ${endDate}`);
            globalSocket.emit('get_alerts_history', { 
                start_time: startDate,
                end_time: endDate,
                limit: 2000,
                is_append: false 
            });
        }
    };

    return {
        socket: globalSocket,
        alerts,
        events,
        isConnected,
        serviceStatus,
        getEventById,
        injectAlert,
        removeAlert: dropAlert,
        resetEvent,
        saveGraphState,
        loadMoreHistory,
        loadAlertsByDateRange
    };
};
