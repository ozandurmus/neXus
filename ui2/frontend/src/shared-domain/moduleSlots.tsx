import { Suspense, useSyncExternalStore, type ComponentType } from "react";
import Typography from "@mui/material/Typography";
import type { CpFailoverSummary } from "../auth/adminApi";

export interface ClusterFailoverSlotProps {
  readonly memberDeviceId: string;
  readonly vendor?: "check_point" | "palo_alto" | "cisco_asa" | "fortinet";
  readonly initialUnitId?: string | null;
  readonly summaryRows?: readonly CpFailoverSummary[];
  readonly onSummaryStale?: () => void;
}

let registeredComponent: ComponentType<ClusterFailoverSlotProps> | null = null;
const listeners = new Set<() => void>();

export function registerClusterFailoverPanel(component: ComponentType<ClusterFailoverSlotProps>): void {
  registeredComponent = component;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function getSnapshot(): ComponentType<ClusterFailoverSlotProps> | null {
  return registeredComponent;
}

/**
 * Composition-root slot allowing Inventory's cluster workspace to render Operations' failover readiness panel
 * without any `product-modules/inventory -> product-modules/operations` import edge.
 */
export function ClusterFailoverSlot(props: ClusterFailoverSlotProps) {
  const Component = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
  if (!Component) {
    return <Typography variant="body2">Loading failover readiness…</Typography>;
  }
  return (
    <Suspense fallback={<Typography variant="body2">Loading failover readiness…</Typography>}>
      <Component {...props} />
    </Suspense>
  );
}
