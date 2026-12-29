import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ReportActivityDock } from "../src/investigation/products/ReportActivityDock";

it("keeps the process panel collapsed by default without taking document width", () => {
  const html = renderToStaticMarkup(<ReportActivityDock execution={null}><p>tools</p></ReportActivityDock>);
  expect(html).toContain('aria-expanded="false"');
  expect(html).toContain('hidden=""');
  expect(html).toContain("生成过程");
  expect(html).not.toContain("is-open");
});

it("keeps separate dock controls associated with their own content", () => {
  const html = renderToStaticMarkup(<>
    <ReportActivityDock execution={null}><p>first</p></ReportActivityDock>
    <ReportActivityDock execution={null}><p>second</p></ReportActivityDock>
  </>);
  const controls = [...html.matchAll(/aria-controls="([^"]+)"/g)].map(match => match[1]);
  expect(controls).toHaveLength(2);
  expect(new Set(controls).size).toBe(2);
  controls.forEach(id => expect(html).toContain(`id="${id}"`));
});

it("distinguishes streamed document output from reading tools", () => {
  const html = renderToStaticMarkup(<ReportActivityDock execution={{projectId:"p",modelId:"m",phase:"writing",elapsed:4,events:[]}}><p>tools</p></ReportActivityDock>);
  expect(html).toContain("正在写入正文");
  expect(html).not.toContain("模型开始");
});
