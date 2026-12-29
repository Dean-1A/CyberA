import { describe, expect, it } from "vitest";
import { wheelZoomFactor, ZOOM_STEP } from "../src/graph/wheel-zoom";

const wheel = (deltaY: number, extra: { deltaMode?: number; wheelDeltaY?: number; ctrlKey?: boolean } = {}) =>
  wheelZoomFactor({ deltaY, deltaMode: 0, ctrlKey: false, ...extra });

describe("wheel zoom", () => {
  it("zooms one button step per mouse notch on every platform", () => {
    // Windows / Linux Chrome: 100 px a notch, legacy 120.
    expect(wheel(-100, { wheelDeltaY: 120 })).toBeCloseTo(ZOOM_STEP);
    expect(wheel(100, { wheelDeltaY: -120 })).toBeCloseTo(1 / ZOOM_STEP);
    // Chrome on macOS: 4.000244140625 px a notch.
    expect(wheel(-4.000244140625, { wheelDeltaY: 12 })).toBeCloseTo(ZOOM_STEP);
    // Firefox: 3 lines a notch.
    expect(wheel(-3, { deltaMode: 1 })).toBeCloseTo(ZOOM_STEP);
  });

  it("caps a fast spin at three notches an event", () => {
    expect(wheel(-1000, { wheelDeltaY: 1200 })).toBeCloseTo(ZOOM_STEP ** 3);
  });

  it("keeps trackpad scrolling and pinching continuous", () => {
    expect(wheel(-10, { wheelDeltaY: 30 })).toBeCloseTo(10 ** (0.2 * 10 / 250));
    expect(wheel(-2.5, { wheelDeltaY: 7, ctrlKey: true })).toBeCloseTo(10 ** (0.2 * 2.5 / 250));
    expect(wheel(0, { wheelDeltaY: 0 })).toBe(1);
  });
});
