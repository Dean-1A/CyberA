import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { App, readDocument } from "../src/App";
import { ReportMarkdown } from "../src/ReportMarkdown";

describe("local reader", () => {
  it("starts with a file picker and no report data", () => {
    const html = renderToStaticMarkup(<App />);
    expect(html).toContain('type="file"');
    expect(html).toContain("仅本机读取");
    expect(html).toContain("<table");
  });

  it("preserves text and normalizes CRLF and UTF-8 BOM", async () => {
    const file = new File(["\ufeff# 说明\r\n文本\r\n"], "notes.MD");
    expect(await readDocument(file)).toEqual({ name: "notes.MD", text: "# 说明\n文本\n" });
  });

  it("rejects invalid or empty inputs before rendering", async () => {
    await expect(readDocument(new File([" "], "empty.md"))).rejects.toThrow("文件为空");
    await expect(readDocument(new File(["abc"], "archive.zip"))).rejects.toThrow("Markdown");
    await expect(readDocument(new File([new Uint8Array([255])], "bad.md"))).rejects.toThrow();
    const large = { name: "big.txt", size: 13 * 1024 * 1024, arrayBuffer: async () => new ArrayBuffer(0) };
    await expect(readDocument(large)).rejects.toThrow("超过");
  });

  it("keeps embedded HTML inert and does not fetch external images", () => {
    const html = renderToStaticMarkup(<ReportMarkdown text={'<b>tag</b> ![icon](image.png)'} />);
    expect(html).toContain("&lt;b&gt;tag&lt;/b&gt;");
    expect(html).not.toContain("<img");
  });

  it("links only standalone references outside fenced text", () => {
    const text = ["**Finding #8** and `f003`", "~~~", "Finding #2", "~~~", "`f003 + f002`"].join("\n");
    const html = renderToStaticMarkup(<ReportMarkdown text={text} onRef={() => {}} />);
    expect(html.match(/class="report-ref"/g)).toHaveLength(2);
    expect(html).toContain('<pre class="report-evidence">Finding #2</pre>');
    expect(html).toContain('<code class="report-inline-code">f003 + f002</code>');
  });
});
