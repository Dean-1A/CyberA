import type { ReactNode } from "react";
import { Button, Pagination, Space } from "antd";
import "./pager.css";

export interface PagerStep {
  label?: ReactNode;
  disabled?: boolean;
  onClick: () => void;
}

/**
 * Footer of a cursor-paged list: a summary on the left, a back and a forward
 * step on the right. Offset-paged lists with a known total use NumberedPager.
 */
export function Pager({
  summary,
  back,
  forward,
}: {
  summary?: ReactNode;
  back: PagerStep;
  forward: PagerStep;
}) {
  return (
    <footer className="list-pager">
      <span>{summary}</span>
      <Space size={6}>
        <Button size="small" disabled={back.disabled} onClick={back.onClick}>
          {back.label ?? "上一页"}
        </Button>
        <Button
          size="small"
          disabled={forward.disabled}
          onClick={forward.onClick}
        >
          {forward.label ?? "下一页"}
        </Button>
      </Space>
    </footer>
  );
}

/** Footer of an offset-paged list with a known total: range and page numbers. */
export function NumberedPager({
  summary,
  offset,
  pageSize,
  total,
  onOffset,
}: {
  summary?: ReactNode;
  offset: number;
  pageSize: number;
  total?: number;
  onOffset: (offset: number) => void;
}) {
  return (
    <footer className="list-pager">
      <span>
        {!!total && `${offset + 1}–${Math.min(offset + pageSize, total)} / 共 ${total} 条`}
        {!!total && summary && " · "}
        {summary}
      </span>
      {total !== undefined && (
        <Pagination
          size="small"
          current={Math.floor(offset / pageSize) + 1}
          pageSize={pageSize}
          total={total}
          showSizeChanger={false}
          showQuickJumper={total > pageSize * 10}
          hideOnSinglePage
          onChange={(page) => onOffset((page - 1) * pageSize)}
        />
      )}
    </footer>
  );
}
