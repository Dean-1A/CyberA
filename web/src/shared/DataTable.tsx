import { Table, type TableProps } from "antd";
import "./data-table.css";

/**
 * Every row list in the workbench: small antd Table, one type scale, rows
 * selectable through `selectedKey`. Paging stays outside (see Pager).
 */
export function DataTable<T extends object>({
  selectedKey,
  rowKey,
  ...props
}: Omit<TableProps<T>, "rowKey" | "size" | "pagination"> & {
  rowKey: keyof T & string;
  selectedKey?: string | number | null;
}) {
  return (
    <div className="data-table">
      <Table<T>
        size="small"
        pagination={false}
        rowKey={rowKey}
        rowClassName={(row) =>
          selectedKey != null && String(row[rowKey]) === String(selectedKey)
            ? "is-selected"
            : ""
        }
        {...props}
      />
    </div>
  );
}
