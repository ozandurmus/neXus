import { createContext, useContext } from "react";

/**
 * Pure React context primitives for presentation-only gate suffixes and session plane display.
 * Zero auth, API, routing, or module imports (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 8.3).
 */
export interface SessionInfo {
  readonly displayName: string;
  readonly roleTokens: readonly string[];
  readonly canReadAdministration?: boolean;
  /** The business modules the server derived for this session (`entitled_modules`); never computed from a role token. */
  readonly entitledModules?: readonly string[];
  /** Shell capability flag: the session may open Reports. */
  readonly canReadReports?: boolean;
  /** Shell capability flag: the engineering surfaces are for this session. */
  readonly canViewEngineeringSurfaces?: boolean;
  readonly permissions: readonly string[];
  readonly onSignOut: () => void;
}

export const SessionContext = createContext<SessionInfo | null>(null);

export function useSession(): SessionInfo | null {
  return useContext(SessionContext);
}

export const PLANE_ADMIN = "Admin";
export const PLANE_OPERATIONS = "Operations";
export const PLANE_ENGINEERING = "Engineering";

export function engineeringGranted(
  permissions: readonly string[] | undefined,
  canViewEngineeringSurfaces?: boolean,
): boolean {
  if (typeof canViewEngineeringSurfaces === "boolean") return canViewEngineeringSurfaces;
  return Boolean(permissions && permissions.includes(PLANE_ENGINEERING));
}

export function useEngineeringSurfaces(): boolean {
  const session = useSession();
  return engineeringGranted(session?.permissions, session?.canViewEngineeringSurfaces);
}

export const ROLE_REFUSAL = "Your role does not allow this action.";
export const ROLE_LOCK_LABEL = "Role: not permitted";
export const PLANE_COLLECT: readonly string[] = [PLANE_ADMIN, PLANE_OPERATIONS];

export function planeGranted(permissions: readonly string[] | undefined, plane: string | readonly string[]): boolean {
  if (!permissions || permissions.length === 0) return true;
  return typeof plane === "string" ? permissions.includes(plane) : plane.some((p) => permissions.includes(p));
}

export function useRoleAllows(plane: string | readonly string[] | undefined): boolean {
  const session = useSession();
  return !plane || planeGranted(session?.permissions, plane);
}

export const PLANES_RECONCILE: readonly string[] = [PLANE_ADMIN, PLANE_OPERATIONS];

export function planesAllGranted(permissions: readonly string[] | undefined, planes: readonly string[]): boolean {
  return planes.every((plane) => planeGranted(permissions, plane));
}

export function useCanReconcileJobs(): boolean {
  const session = useSession();
  return planesAllGranted(session?.permissions, PLANES_RECONCILE);
}

export interface WindowView {
  open: boolean;
  label: string | null;
  adminBypass?: boolean;
}

export const JobWindowContext = createContext<WindowView>({ open: true, label: null });

export function useJobWindow(): WindowView {
  return useContext(JobWindowContext);
}

export function jobWindowUsable(view: WindowView): boolean {
  return view.open || view.adminBypass === true;
}

export interface Gate {
  readonly locked: boolean;
  readonly suffix: string | null;
}

export function useGate(
  plane?: string | readonly string[],
  options: { readonly deviceJob?: boolean; readonly lockedReason?: string } = {},
): Gate {
  const jobWindow = useJobWindow();
  const roleAllowed = useRoleAllows(plane);
  if (options.lockedReason) return { locked: true, suffix: options.lockedReason };
  if (!roleAllowed) return { locked: true, suffix: ROLE_LOCK_LABEL };
  if (options.deviceJob && !jobWindowUsable(jobWindow)) return { locked: true, suffix: jobWindow.label };
  return { locked: false, suffix: null };
}

export function withGateSuffix(label: string, gate: Gate): string {
  return gate.suffix ? `${label} · ${gate.suffix}` : label;
}
