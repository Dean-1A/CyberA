import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { NumberedPager } from "../src/shared/Pager";

const render = (offset: number, total?: number) =>
  renderToStaticMarkup(
    <NumberedPager
      summary="报告上报后即持久化"
      offset={offset}
      pageSize={25}
      total={total}
      onOffset={() => {}}
    />,
  );

describe("NumberedPager", () => {
  it("shows the range, the total and the current page", () => {
    const html = render(25, 60);
    expect(html).toContain("26–50 / 共 60 条 · 报告上报后即持久化");
    expect(html).toContain('title="2"');
    expect(html).toContain("ant-pagination-item-active");
  });

  it("offers a page jump only past ten pages", () => {
    expect(render(0, 250)).not.toContain("ant-pagination-options-quick-jumper");
    expect(render(0, 251)).toContain("ant-pagination-options-quick-jumper");
  });

  it("keeps only the summary while the total is unknown or a single page", () => {
    expect(render(0)).not.toContain("ant-pagination");
    expect(render(0)).toContain("<span>报告上报后即持久化</span>");
    expect(render(0, 10)).toContain("1–10 / 共 10 条");
    expect(render(0, 10)).not.toContain("ant-pagination-item");
  });
});
