import { useSession } from "../ui-kit/gateContext";
import { parseEntitledModules, type EntitleableModuleId } from "../contracts/modules";

/**
 * The signed-in identity's own display facts. Role tokens are carried purely as opaque strings to render --
 * nothing in this module or any consumer branches on a specific token value
 * (NoRoleConditionalRenderingInFrontendTest, AG-J3).
 */
export { SessionContext, useSession, type SessionInfo } from "../ui-kit/gateContext";

/** The modules the server entitled this session to; empty outside an {@code AuthGate} (nothing is entitled without a session). */
export function useEntitledModules(): readonly EntitleableModuleId[] {
  return parseEntitledModules(useSession()?.entitledModules);
}
