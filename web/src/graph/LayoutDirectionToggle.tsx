import { Tooltip } from "antd";

function HorizontalLayoutIcon() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
    >
      <rect
        x="1.5"
        y="6"
        width="3.5"
        height="4"
        rx="1"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <rect
        x="11"
        y="2"
        width="3.5"
        height="4"
        rx="1"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <rect
        x="11"
        y="10"
        width="3.5"
        height="4"
        rx="1"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <path
        d="M5 8h3M8 4v8M8 4h3M8 12h3"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function VerticalLayoutIcon() {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
    >
      <rect
        x="6"
        y="1.5"
        width="4"
        height="3.5"
        rx="1"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <rect
        x="2"
        y="11"
        width="4"
        height="3.5"
        rx="1"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <rect
        x="10"
        y="11"
        width="4"
        height="3.5"
        rx="1"
        stroke="currentColor"
        strokeWidth="1.4"
      />
      <path
        d="M8 5v3M4 8h8M4 8v3M12 8v3"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export default function LayoutDirectionToggle({
  direction,
  onChange,
  ariaLabel = "布局方向",
}: {
  direction: "RIGHT" | "DOWN";
  onChange: (direction: "RIGHT" | "DOWN") => void;
  ariaLabel?: string;
}) {
  return (
    <div
      className="scope-chips layout-direction-chips"
      role="group"
      aria-label={ariaLabel}
    >
      <Tooltip title="横向布局">
        <button
          type="button"
          className={direction === "RIGHT" ? "is-active" : ""}
          aria-label="横向布局"
          aria-pressed={direction === "RIGHT"}
          onClick={() => onChange("RIGHT")}
        >
          <HorizontalLayoutIcon />
        </button>
      </Tooltip>
      <Tooltip title="纵向布局">
        <button
          type="button"
          className={direction === "DOWN" ? "is-active" : ""}
          aria-label="纵向布局"
          aria-pressed={direction === "DOWN"}
          onClick={() => onChange("DOWN")}
        >
          <VerticalLayoutIcon />
        </button>
      </Tooltip>
    </div>
  );
}
