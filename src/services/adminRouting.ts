import type { RoleId } from '../types/sinse';

export type WorkspaceMode = 'operational' | 'admin';

/**
 * Pure fail-closed gate for entering the administrative console view.
 * Always derived from the backend-verified session state (GET /api/auth/session).
 * Never reads or writes localStorage.
 */
export function canAccessAdminConsole(authenticated: boolean, role?: RoleId | null): boolean {
  return authenticated === true && role === 'administrator';
}

/**
 * Resolves the active shell mode.
 * `preferredAdmin` is strictly a transient UI destination hint from the login checkbox
 * and NEVER grants authorization unless the backend confirms `role === 'administrator'`.
 */
export function resolveWorkspaceMode(params: {
  authenticated: boolean;
  role?: RoleId | null;
  preferredAdmin: boolean;
}): WorkspaceMode {
  if (params.preferredAdmin && canAccessAdminConsole(params.authenticated, params.role)) {
    return 'admin';
  }
  return 'operational';
}
