import { cloneElement, createContext, useContext, useEffect, useRef, useState, type ReactElement, type ReactNode, type Ref, type SyntheticEvent } from "react";
import Tooltip, { type TooltipProps } from "@mui/material/Tooltip";

const NativeTitleContext = createContext(false);

/**
 * Hints below this provider are the browser's own `title`, not a MUI Tooltip: for a dense scrolling list (the device
 * list, PO 2026-12-23). The browser shows at most one, drops it when the pointer leaves or the list scrolls, and it
 * never stays open over the neighbouring rows. A title that is not a string keeps the MUI Tooltip.
 */
export function NativeTitles({ children }: { readonly children: ReactNode }) {
  return <NativeTitleContext.Provider value={true}>{children}</NativeTitleContext.Provider>;
}

/** The child with the string hint as its `title` (and, unless it names itself, its `aria-label`, as MUI does). */
function withNativeTitle(child: ReactElement<Record<string, unknown>>, title: string): ReactElement {
  if (!title) return child;
  return cloneElement(child, {
    ...(child.props.title === undefined ? { title } : {}),
    ...(child.props["aria-label"] === undefined ? { "aria-label": title } : {}),
  });
}

/** A plain MUI Tooltip that becomes the native `title` inside {@link NativeTitles}; for a child that stays mounted. */
export function HintTooltip(props: TooltipProps) {
  const native = useContext(NativeTitleContext);
  if (native && typeof props.title === "string") return withNativeTitle(props.children as ReactElement<Record<string, unknown>>, props.title);
  return <Tooltip {...props} />;
}

/**
 * A MUI Tooltip that is built on first pointer contact.
 *
 * A closed MUI Tooltip is not free: it is a dozen hooks, four slot lookups and a styled Popper that renders nothing. A
 * table row that carries three of them (the vendor badge, the validation chip, the deviation chip) made a 50-row page
 * most of a second of render time. Here a row carries a plain element until somebody points at it.
 *
 * Until then the child keeps what MUI would have given it (the string title as its `aria-label`, unless it names itself)
 * and listens for the first `mouseover` or `touchstart`. That event builds the real Tooltip around the child and replays
 * the event on it once built, so the real Tooltip's own delay and hover rules apply from the first touch on; nothing about
 * the tooltip is reimplemented here. The child element is built again at that moment (its DOM node is replaced), which
 * matters to a child that holds state or keyboard focus: give this component static, non-focusable children (a link or a
 * button inside keeps the plain Tooltip).
 *
 * `describeChild` changes what MUI puts on the child, so it falls back to the plain Tooltip.
 */
type Contact = "mouseover" | "touchstart";

export function LazyTooltip(props: TooltipProps) {
  const { title, children, describeChild } = props;
  const native = useContext(NativeTitleContext);
  const [armed, setArmed] = useState<Contact | null>(null);
  const node = useRef<HTMLElement | null>(null);
  const child = children as ReactElement<Record<string, unknown> & { ref?: Ref<HTMLElement> }>;
  const childRef = (child as unknown as { ref?: Ref<HTMLElement> }).ref;

  // True while the contact that built the Tooltip is replayed: the child's own handler already ran for the real event.
  const replaying = useRef(false);

  // Once the real Tooltip is mounted, deliver the contact that built it, exactly once.
  useEffect(() => {
    if (!armed || !node.current) return;
    const target = node.current;
    replaying.current = true;
    try {
      target.dispatchEvent(armed === "mouseover" ? new MouseEvent("mouseover", { bubbles: true }) : new Event("touchstart", { bubbles: true }));
    } finally {
      replaying.current = false;
    }
  }, [armed]);

  const setRef = (value: HTMLElement | null) => {
    node.current = value;
    if (typeof childRef === "function") childRef(value);
    else if (childRef && typeof childRef === "object") (childRef as { current: HTMLElement | null }).current = value;
  };

  if (native && typeof title === "string") return withNativeTitle(child, title);
  if (describeChild) return <Tooltip {...props} />;
  const own = child.props;
  const once = (handler: unknown) => (typeof handler === "function" ? (event: SyntheticEvent) => { if (!replaying.current) handler(event); } : undefined);
  if (armed) {
    return <Tooltip {...props}>{cloneElement(child, { ref: setRef, ...(own.onMouseOver ? { onMouseOver: once(own.onMouseOver) } : {}), ...(own.onTouchStart ? { onTouchStart: once(own.onTouchStart) } : {}) })}</Tooltip>;
  }

  const arm = (contact: Contact) => (event: SyntheticEvent) => {
    const handler = own[contact === "mouseover" ? "onMouseOver" : "onTouchStart"];
    if (typeof handler === "function") handler(event);
    setArmed(contact);
  };
  return cloneElement(child, {
    ...(typeof title === "string" && own["aria-label"] === undefined ? { "aria-label": title } : {}),
    onMouseOver: arm("mouseover"), onTouchStart: arm("touchstart"),
    ref: setRef,
  });
}
