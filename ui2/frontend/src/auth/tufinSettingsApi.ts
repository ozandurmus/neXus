import { apiCall } from "./apiClient";

/**
 * The Tufin integration settings (`/api/v2/access-path-reports/settings`, security_admin only). No answer holds the user
 * name, the password or a credential reference; the password only travels from this browser to the server.
 */
export type TufinState = "NOT_SET_UP" | "OFF" | "NOT_TESTED" | "WORKING" | "FAILING";

export type TufinTestResult =
  | "WORKING" | "LOGIN_REFUSED" | "NO_PERMISSION" | "UNREACHABLE" | "TLS_REFUSED" | "UNEXPECTED_ANSWER"
  | "CERTIFICATE_NOT_ACCEPTED" | "CERTIFICATE_CHANGED";

export interface TufinCertificate {
  readonly certificateId: string;
  readonly subject: string;
  readonly issuer: string;
  readonly notAfter: string;
  readonly fingerprintSha256: string;
}

export interface TufinSettings {
  readonly url: string;
  readonly enabled: boolean;
  /** When the stored password was last set; null while no login is stored. */
  readonly passwordSetAt: string | null;
  readonly state: TufinState;
  /** Null when never tested, or when the address, login or certificate changed since. */
  readonly lastTest: { readonly result: TufinTestResult; readonly at: string } | null;
  readonly acceptedCertificate: TufinCertificate | null;
  readonly pendingCertificate: TufinCertificate | null;
  /** Only on the answer of a test. `sent: false`: a refused login was not sent again. */
  readonly test?: { readonly result: TufinTestResult; readonly devices: number | null; readonly sent: boolean };
}

export interface TufinSettingsSave {
  readonly url: string;
  /** Empty together with `password`: the stored login is kept. */
  readonly username: string;
  readonly password: string;
  readonly enabled: boolean;
}

const BASE = "/api/v2/access-path-reports/settings";

export const getTufinSettings = () => apiCall<TufinSettings>(BASE, "GET");
export const saveTufinSettings = (change: TufinSettingsSave) => apiCall<TufinSettings>(BASE, "PUT", change);
export const testTufinConnection = () => apiCall<TufinSettings>(`${BASE}/test`, "POST");
export const acceptTufinCertificate = (certificateId: string) =>
  apiCall<TufinSettings>(`${BASE}/certificate`, "POST", { certificateId });
