import { useCallback, useEffect, useRef, useState } from "react";

import { listGenericDevices, type GenericDevicesAnswer } from "../../../auth/adminApi";
import { describeApiError } from "../../../ui-kit/apiErrorText";

interface Loaded {
  readonly data: GenericDevicesAnswer | null;
  readonly error: string | null;
  readonly rawError: unknown;
}

/**
 * The list, with a `reload` that can be awaited (a bulk run judges its jobs from the answer asked after its requests). The
 * rows stay on screen while a reload runs, and an older answer never replaces a newer one.
 */
export function useGenericDevices() {
  const [loaded, setLoaded] = useState<Loaded>({ data: null, error: null, rawError: null });
  const newest = useRef(0);
  const reload = useCallback(async (): Promise<GenericDevicesAnswer> => {
    const turn = ++newest.current;
    try {
      const data = await listGenericDevices();
      if (turn === newest.current) setLoaded({ data, error: null, rawError: null });
      return data;
    } catch (err) {
      if (turn === newest.current) setLoaded((before) => ({ ...before, error: describeApiError(err), rawError: err }));
      throw err;
    }
  }, []);
  // The failure is in the state above.
  const refresh = useCallback(() => { reload().catch(() => undefined); }, [reload]);
  useEffect(() => { refresh(); }, [refresh]);
  return { ...loaded, reload, refresh };
}
