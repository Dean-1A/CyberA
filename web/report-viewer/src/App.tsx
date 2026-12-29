import { useRef, useState, type ChangeEvent } from "react";
import { ReportMarkdown } from "./ReportMarkdown";

const guide = {
  name: "阅读指南",
  text: [
    "# 在本机阅读报告",
    "点击右上角的**打开文件**，选择一份 Markdown 报告。已下载的归档可以先解压，再打开其中的 `report.md`。",
    "> 文件只在当前页面读取。刷新或关闭页面即可清除预览。",
    "## 支持的内容",
    "| 内容 | 显示方式 |",
    "| --- | --- |",
    "| 章节与摘要 | 标题、段落、引用和加粗 |",
    "| 结构化记录 | 表格、有序列表和无序列表 |",
    "| 原文片段 | 行内代码和独立代码块 |",
  ].join("\n"),
};

export async function readDocument(file: Pick<File, "size" | "name" | "arrayBuffer">) {
  if (file.size > 12 * 1024 * 1024) throw new Error("文件超过 12 MiB，请选择较小的报告。");
  if (!/\.(md|markdown|txt)$/i.test(file.name)) throw new Error("请选择 Markdown 或 TXT 文件。");
  const bytes = await file.arrayBuffer();
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes).replace(/\r\n?/g, "\n");
  if (!text.trim()) throw new Error("文件为空，请重新选择。");
  return { name: file.name, text };
}

export function App() {
  const [doc, setDoc] = useState(guide);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const picker = useRef<HTMLInputElement>(null);
  const sequence = useRef(0);

  async function open(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    event.target.value = "";
    const id = ++sequence.current;
    setError("");
    setLoading(true);
    try {
      const next = await readDocument(file);
      if (sequence.current === id) setDoc(next);
    } catch (e) {
      if (sequence.current === id) {
        setError(e instanceof Error && !(e instanceof TypeError)
          ? e.message : "无法读取文件，请确认文件采用 UTF-8 编码。");
      }
    } finally {
      if (sequence.current === id) setLoading(false);
    }
  }

  return (
    <>
      <header className="toolbar">
        <strong>
          <img src={`${import.meta.env.BASE_URL}favicon.svg`} width={24} height={24} alt="" />
          CyberA
        </strong>
        <span>报告阅读器</span>
        <div className="controls">
          {doc !== guide && (
            <button type="button" onClick={() => {
              ++sequence.current;
              setDoc(guide);
              setLoading(false);
              setError("");
            }}>关闭文件</button>
          )}
          <button type="button" className="primary" onClick={() => picker.current?.click()}>
            打开文件
          </button>
          <input hidden ref={picker} type="file" accept=".md,.markdown,.txt" onChange={open} />
        </div>
      </header>
      <main className="report-reader">
        <div className="metadata" role="status">
          <span title={doc.name}>{loading ? "正在读取…" : doc.name}</span>
          <span>仅本机读取</span>
        </div>
        {error && <p role="alert">{error}</p>}
        <ReportMarkdown text={doc.text} />
      </main>
    </>
  );
}
