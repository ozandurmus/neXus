import { apiCall } from "./apiClient";

/**
 * The Splunk integration settings (`/api/v2/config/splunk`, security_admin only). No answer holds the token or a credential
 * reference; the token only travels from this browser to the server.
 */
export type SplunkState = "NOT_SET_UP" | "OFF" | "NOT_TESTED" | "WORKING" | "FAILING";

export type SplunkTestResult =
  | "WORKING" | "LOGIN_REFUSED" | "NO_PERMISSION" | "UNREACHABLE" | "TLS_REFUSED" | "UNEXPECTED_ANSWER"
  | "CERTIFICATE_NOT_ACCEPTED" | "CERTIFICATE_CHANGED";

export interface SplunkCertificate {
  readonly certificateId: string;
  readonly subject: string;
  readonly issuer: string;
  readonly notAfter: string;
  readonly fingerprintSha256: string;
}

export interface SplunkOutcome {
  readonly result: SplunkTestResult;
  /** For a working connection: whether the token's own user is the user name entered; otherwise null. */
  readonly userMatches: boolean | null;
}

export interface SplunkSettings {
  readonly url: string;
  readonly enabled: boolean;
  readonly userName: string;
  /** The index and source type of the Check Point logs. */
  readonly index: string;
  readonly sourceType: string;
  /** When the stored token was last set; null while no token is stored. */
  readonly tokenSetAt: string | null;
  readonly state: SplunkState;
  /** Null when never tested, or when the address, token, user or certificate changed since. */
  readonly lastTest: (SplunkOutcome & { readonly at: string }) | null;
  /** Several when the address is a load balancer: each server behind it shows a certificate of its own. */
  readonly acceptedCertificates: readonly SplunkCertificate[];
  readonly pendingCertificates: readonly SplunkCertificate[];
  /** Only on the answer of a test. `sent: false`: a refused token was not sent again, or no request left. */
  readonly test?: SplunkOutcome & { readonly sent: boolean };
}

export interface SplunkSettingsSave {
  readonly url: string;
  readonly userName: string;
  /** Empty: the stored token is kept. */
  readonly token: string;
  readonly index: string;
  readonly sourceType: string;
  readonly enabled: boolean;
}

const BASE = "/api/v2/config/splunk";

export const getSplunkSettings = () => apiCall<SplunkSettings>(BASE, "GET");
export const saveSplunkSettings = (change: SplunkSettingsSave) => apiCall<SplunkSettings>(BASE, "PUT", change);
export const testSplunkConnection = () => apiCall<SplunkSettings>(`${BASE}/test`, "POST");
export const acceptSplunkCertificate = (certificateId: string) =>
  apiCall<SplunkSettings>(`${BASE}/certificate`, "POST", { certificateId });
