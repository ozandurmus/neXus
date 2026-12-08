import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import Box from "@mui/material/Box";
import CssBaseline from "@mui/material/CssBaseline";
import { ThemeProvider } from "@mui/material/styles";

import { parseEntitledModules, type EntitleableModuleId } from "../contracts/modules";
import { m3Theme } from "../theme/m3Theme";
import { LoginScreen } from "./LoginScreen";
import { PasswordChangeScreen } from "./PasswordChangeScreen";
import { SessionContext } from "./SessionContext";
import { getSessionStatus, isSamlLoginOffered, logoutSession, resetSharedApiCache } from "./adminApi";

type AuthState = "checking" | "authenticated" | "must-change-password" | "unauthenticated";

interface SessionStatus {
  readonly authenticated: boolean;
  readonly displayName: string | null;
  readonly roleTokens: readonly string[];
  readonly canReadAdministration: boolean;
  readonly entitledModules: readonly EntitleableModuleId[];
  readonly canReadReports: boolean;
  readonly canViewEngineeringSurfaces: boolean;
  readonly permissions: readonly string[];
  readonly mustChangePassword: boolean;
}

const UNAUTHENTICATED_STATUS: SessionStatus = {
  authenticated: false,
  displayName: null,
  roleTokens: [],
  permissions: [],
  canReadAdministration: false,
  entitledModules: [],
  canReadReports: false,
  canViewEngineeringSurfaces: false,
  mustChangePassword: false,
};

async function checkSession(force = false): Promise<SessionStatus> {
  try {
    const body = await getSessionStatus({ force });
    if (!body) return UNAUTHENTICATED_STATUS;
    return {
      authenticated: true,
      displayName: typeof body.display_name === "string" ? body.display_name : null,
      roleTokens: Array.isArray(body.role_tokens) ? body.role_tokens : [],
      canReadAdministration: body.can_read_administration === true,
      entitledModules: parseEntitledModules(body.entitled_modules),
      canReadReports: body.can_read_reports === true,
      canViewEngineeringSurfaces: body.can_view_engineering_surfaces === true,
      permissions: Array.isArray(body.permissions) ? body.permissions : [],
      mustChangePassword: body.must_change_password === true,
    };
  } catch {
    return UNAUTHENTICATED_STATUS;
  }
}

async function signOut(): Promise<void> {
  // Every shared read cache belongs to this session: the next sign-in in this tab (possibly another user with
  // another masking view) must never be served the previous user's devices, notifications or status.
  resetSharedApiCache();
  try {
    await logoutSession();
  } catch {
    // The cookie is cleared client-visibly regardless (best-effort network call);
    // the caller always returns to the login screen either way.
  }
}

/**
 * Gates every product screen behind a real session (this movement's own
 * stated goal: "the product cannot be used without logging in, even on
 * localhost"; C3A contract §2's flow). Nothing this build ships renders as
 * a child of this component until {@code GET /session/status} confirms an
 * ACTIVE session; until then, the login screen is the only thing on the
 * page.
 */
export function AuthGate({ children }: { readonly children: ReactNode }) {
  const [state, setState] = useState<AuthState>("checking");
  const [session, setSession] = useState<SessionStatus>(UNAUTHENTICATED_STATUS);
  const [samlEnabled, setSamlEnabled] = useState(false);

  function applyStatus(status: SessionStatus) {
    setSession(status);
    // Single sign-on is offered only while the server says it is on (the signed-out status answer carries saml_enabled).
    setSamlEnabled(!status.authenticated && isSamlLoginOffered());
    if (!status.authenticated) {
      setState("unauthenticated");
    } else if (status.mustChangePassword) {
      setState("must-change-password");
    } else {
      setState("authenticated");
    }
  }

  useEffect(() => {
    let cancelled = false;
    checkSession().then((status) => {
      if (!cancelled) {
        applyStatus(status);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleSignOut() {
    await signOut();
    applyStatus(UNAUTHENTICATED_STATUS);
  }

  if (state === "authenticated") {
    return (
      <SessionContext.Provider
        value={{
          displayName: session.displayName ?? "",
          roleTokens: session.roleTokens,
          permissions: session.permissions,
          canReadAdministration: session.canReadAdministration,
          entitledModules: session.entitledModules,
          canReadReports: session.canReadReports,
          canViewEngineeringSurfaces: session.canViewEngineeringSurfaces,
          onSignOut: handleSignOut,
        }}
      >
        {children}
      </SessionContext.Provider>
    );
  }

  return (
    <ThemeProvider theme={m3Theme}>
      <CssBaseline />
      {state === "unauthenticated" ? (
        <LoginScreen samlEnabled={samlEnabled} onAuthenticated={() => { resetSharedApiCache(); return checkSession(true).then(applyStatus); }} />
      ) : state === "must-change-password" ? (
        <PasswordChangeScreen
          username={session.displayName ?? ""}
          onChanged={() => { resetSharedApiCache(); return checkSession(true).then(applyStatus); }}
          onSignOut={handleSignOut}
        />
      ) : (
        <Box sx={{ minHeight: "100vh" }} data-testid="auth-gate-checking" />
      )}
    </ThemeProvider>
  );
}
