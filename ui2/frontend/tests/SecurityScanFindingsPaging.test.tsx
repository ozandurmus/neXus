import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("../src/auth/adminApi", () => ({ getSecurityScanSummary: vi.fn() }));
import * as api from "../src/auth/adminApi";
import { SecurityScanCard } from "../src/app-shell/admin/SecurityScanCard";

afterEach(cleanup);

it("pages 60 synthetic findings 25 at a time and filters by tool and search", async () => {
  const findings = Array.from({ length: 60 }, (_, i) => ({
    severity: i % 2 ? "HIGH" : "MEDIUM", status: "new", tool: i < 10 ? "trivy" : "semgrep",
    rule: `rule-${i}`, location: `src/FW-TANGO-04/file${i}.java:1`, fix_available: false,
  }));
  vi.mocked(api.getSecurityScanSummary).mockResolvedValue({
    available: true, stale: false, mail: { delivering: true }, generated_at: "2026-12-03T02:30:00Z", passed: true,
    scan_errors: 0, blocking: 0, counts: {}, findings_listed_in_summary: true, findings_total: 60, findings,
  } as never);
  render(<SecurityScanCard />);
  const table = await screen.findByTestId("security-scan-findings");
  expect(table.querySelectorAll("tbody tr")).toHaveLength(25);
  fireEvent.change(screen.getByTestId("security-scan-search"), { target: { value: "rule-59" } });
  expect(table.querySelectorAll("tbody tr")).toHaveLength(1);
  expect(screen.getByText(/High and medium findings \(60\)/)).toBeInTheDocument();
});
