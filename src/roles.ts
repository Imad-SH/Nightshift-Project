/**
 * Nightshift's roles: the names the interface shows and the Keycloak realm roles behind them.
 * Only Administrator opens the administrative functions (settings, integrations, users, login
 * activity); SOC Manager, Developer and the L1-L3 analysts have the analyst functions.
 * The server applies the same rule (backend/app/core/security.py).
 */

/** Keycloak roles of an administrator (the Administrator role and its older names) */
export const ADMIN_ROLES = ['soc_admin', 'admin', 'administrator'];

/** The role names offered when adding or editing a user, most privileged first */
export const ROLE_LABELS = ['Administrator', 'SOC Manager', 'Developer', 'L3 SOC Analyst', 'L2 SOC Analyst', 'L1 SOC Analyst'];

/** What a role may do, shown under it when choosing one: only where the name alone could mislead
 *  (Administrator has everything; SOC Manager and Developer do not, whatever their name suggests) */
export const ROLE_HINTS: Record<string, string> = {
    'Administrator': 'Every feature, including settings, integrations and users',
    'SOC Manager': 'Analyst features only: no settings or users',
    'Developer': 'Analyst features only: no settings or users',
};

/** The role name for a user's Keycloak roles; null when none of them is a Nightshift role */
export function roleLabelOf(roleList: string[]): string | null {
    const roles = roleList.map(r => r.toLowerCase());
    if (roles.some(r => ADMIN_ROLES.includes(r))) return 'Administrator';
    if (roles.includes('soc_manager')) return 'SOC Manager';
    if (roles.includes('soc_developer')) return 'Developer';
    if (roles.includes('soc_analyst_l3')) return 'L3 SOC Analyst';
    if (roles.includes('soc_analyst_l2')) return 'L2 SOC Analyst';
    if (roles.includes('soc_analyst_l1') || roles.includes('soc_analyst')) return 'L1 SOC Analyst';
    return null;
}
