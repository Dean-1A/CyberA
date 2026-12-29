/** Zoom step of one mouse-wheel notch; the same as the 放大 / 缩小 buttons. */
export const ZOOM_STEP = 1.2;
const MAC_NOTCH = 4.000244140625;

type Wheel = Pick<WheelEvent, "deltaY" | "deltaMode" | "ctrlKey"> & {
  /** Non-standard, but Chrome and Safari set it on every wheel event. */
  wheelDeltaY?: number;
};

/** How many wheel notches an event stands for, or 0 for a smooth device
 * (trackpad scroll or pinch) whose deltas are continuous. */
export function wheelNotches(event: Wheel): number {
  if (event.ctrlKey) return 0; // a trackpad pinch
  if (event.deltaMode === 1) return Math.abs(event.deltaY) / 3; // lines: 3 a notch
  if (event.deltaMode === 2) return 1; // pages
  // Chrome on macOS scales a mouse notch to this odd pixel delta.
  const macNotches = Math.abs(event.deltaY) / MAC_NOTCH;
  if (macNotches >= 1 && Math.abs(macNotches - Math.round(macNotches)) < 1e-6)
    return Math.round(macNotches);
  const legacy = event.wheelDeltaY;
  if (!legacy) return 0;
  // A trackpad's legacy delta is exactly -3 × deltaY; a mouse wheel reports
  // ±120 a notch whatever deltaY the platform scaled it to.
  if (Math.abs(legacy + 3 * event.deltaY) < 3) return 0;
  return Math.abs(legacy) / 120;
}

/** The factor one wheel event multiplies the zoom by. A notch zooms as much as
 * a button click; a smooth device keeps Cytoscape's continuous scaling at the
 * sensitivity this graph used before (10^(-deltaY / 250 × 0.2)). */
export function wheelZoomFactor(event: Wheel): number {
  if (!event.deltaY) return 1;
  const notches = wheelNotches(event);
  if (notches)
    return ZOOM_STEP ** (-Math.sign(event.deltaY) * Math.min(3, Math.max(1, notches)));
  return 10 ** ((-event.deltaY / 250) * 0.2);
}
