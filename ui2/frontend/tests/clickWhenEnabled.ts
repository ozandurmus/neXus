import { expect } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";

/**
 * Clicks a button only once it is enabled (ship failure class 13, 2026-12-02).
 *
 * A button can be in the document before the state that enables it has settled (the Zone Matrix "Evaluate policy"
 * button renders as soon as the stored-policy catalogue is read, but stays disabled until the selected policy and
 * version effects have run). `findByRole` resolves on the first match, and a click on a disabled button is dropped by
 * React without any error, so on a loaded machine the test then waited for a result nobody had requested. Waiting for
 * `toBeEnabled()` removes the race; it never loosens what the test asserts afterwards.
 */
export async function clickWhenEnabled(name: string | RegExp): Promise<void> {
  await waitFor(() => expect(screen.getByRole("button", { name })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name }));
}
