/**
 * The signed-in identity's own display facts. Role tokens are carried purely as opaque strings to render --
 * nothing in this module or any consumer branches on a specific token value
 * (NoRoleConditionalRenderingInFrontendTest, AG-J3).
 */
export { SessionContext, useSession, type SessionInfo } from "../ui-kit/gateContext";
