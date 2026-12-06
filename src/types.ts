/** The dashboard's top-level screens (sidebar entries). */
export type AppTab = 'MONITORING' | 'USERS MANAGEMENT' | 'LLM SETTINGS' | 'STATISTICS' | 'DETECTION COVERAGE' | 'LOGIN ACTIVITY' | 'INTEGRATIONS' | 'CTI CONFIGURATION';

export type AlertStatus = 'running' | 'extracting' | 'investigating' | 'judging' | 'benign' | 'malicious' | 'waiting' | 'completed' | 'failed';

export interface Alert {
    id: string;
    title: string;
    timestamp: string;
    status: AlertStatus;
    level: number;
    agent?: string;
    rawData?: any;
    pipeline_status?: PipelineStatus;
    verdict?: string;
    graph_state?: {
        nodes: any[];
        edges: any[];
        last_updated: string;
    };
    alert_status?: string;
    /** Manual imports: "private" (only `owner` sees it) or "public"; SIEM alerts are public */
    visibility?: AlertVisibility;
    /** The account that imported it by hand */
    owner?: string | null;
    /** Case created by escalation, and whether it is still open in the SOAR (null: not known yet) */
    case_system?: string | null;
    case_id?: string | null;
    case_url?: string | null;
    case_status?: CaseStatus | null;
    /** Who escalated it: an analyst's name (and account), or "System" for automatic escalation */
    escalated_by?: string | null;
    escalated_by_user?: string | null;
    escalated_at?: string | null;
    /** The alert in its SIEM's own interface (the Wazuh dashboard), when its address is set */
    siem_url?: string | null;
}

export type AlertVisibility = 'public' | 'private';
export type CaseStatus = 'open' | 'closed';

export type PipelineStatus = 'running' | 'extracting' | 'investigating' | 'judging' | 'completed' | 'paused' | 'waiting_approval' | 'failed' | 'idle' | 'waiting';

export interface Evidence {
    source_ip: string;
    cti_score: number;
    internal_frequency: number;
    geo_location?: string;
}

export interface SocketEvent {
    alert_id: string;
    pipeline_status: PipelineStatus;
    current_node: string;
    log_monologue: string[];
    node_results?: Record<string, any>; // Persistent data for each agent node
    updates?: any[]; // Raw history of socket payloads for re-hydration
    evidence?: Evidence;
    verdict?: string;
    graph_state?: {
        nodes: any[];
        edges: any[];
        last_updated: string;
    };
    report_path?: string;
    /** Who started the current analysis (also kept in the alert's raw data as ai_run) */
    run?: ScanRun;
}

/** Who started an AI analysis and when; by is null for an automatic analysis */
export interface ScanRun {
    by: string | null;
    name: string | null;
    at: string;
    auto: boolean;
    stopped_by?: string;
    stopped_by_user?: string;
    stopped_at?: string;
}

/** The status an analyst chooses ("away" is shown, never chosen: an idle available analyst) */
export type PresenceStatus = 'available' | 'incident' | 'break' | 'off_shift';

/** A connected analyst and the alerts open in their tabs */
export interface PresenceUser {
    username: string;
    name: string;
    viewing: string[];
    idle: boolean;
    since?: string;
    status?: PresenceStatus;
    message?: string;
}

export interface GraphNodeStatus {
    id: string;
    state: 'idle' | 'active' | 'success' | 'failure';
}
