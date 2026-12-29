import type { ReactNode } from "react";

/** Minimal Markdown rendering for the consolidated report: the generator emits
 * headings, blockquotes, lists, fenced evidence, tables and inline emphasis. */

function inline(
  text: string,
  keyPrefix: string,
  onRef?: (kind: "fact" | "finding", id: string) => void,
): ReactNode[] {
  const nodes: ReactNode[] = [];
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`|\bFinding #\d+\b|\bf\d{3,}\b)/g;
  let last = 0;
  let match: RegExpExecArray | null;
  let index = 0;
  while ((match = pattern.exec(text))) {
    if (match.index > last) nodes.push(text.slice(last, match.index));
    const token = match[0];
    if (token.startsWith("**"))
      nodes.push(
        <b key={`${keyPrefix}-${index}`}>
          {inline(token.slice(2, -2), `${keyPrefix}-${index}`, onRef)}
        </b>,
      );
    else if (token.startsWith("`")) {
      const code = token.slice(1, -1);
      // Only a standalone citation is a link. Keep code expressions literal.
      nodes.push(
        <code key={`${keyPrefix}-${index}`} className="report-inline-code">
          {/^(?:Finding #\d+|f\d{3,})$/.test(code)
            ? inline(code, `${keyPrefix}-${index}`, onRef)
            : code}
        </code>,
      );
    } else if (onRef) {
      const kind = token.startsWith("Finding") ? "finding" : "fact";
      const id = token.startsWith("Finding") ? token.slice("Finding #".length) : token;
      nodes.push(
        <button
          key={`${keyPrefix}-${index}`}
          type="button"
          className="report-ref"
          onClick={() => onRef(kind, id)}
        >
          {token}
        </button>,
      );
    } else nodes.push(token);
    last = match.index + token.length;
    index += 1;
  }
  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

export function ReportMarkdown({ text, onRef }: { text: string; onRef?: (kind: "fact" | "finding", id: string) => void }) {
  const lines = text.split("\n");
  const blocks: ReactNode[] = [];
  let index = 0;
  while (index < lines.length) {
    const line = lines[index];
    const key = `b${index}`;
    const fence = /^ {0,3}(`{3,}|~{3,})/.exec(line)?.[1];
    if (fence) {
      const closingFence = new RegExp(`^ {0,3}${fence[0]}{${fence.length},}\\s*$`);
      const body = [];
      index += 1;
      while (index < lines.length && !closingFence.test(lines[index])) {
        body.push(lines[index]);
        index += 1;
      }
      index += 1;
      blocks.push(
        <pre key={key} className="report-evidence">
          {body.join("\n")}
        </pre>,
      );
      continue;
    }
    const heading = /^(#{1,4}) (.*)$/.exec(line);
    if (heading) {
      const level = heading[1].length;
      const content = inline(heading[2], key, onRef);
      blocks.push(
        level <= 1 ? (
          <h1 key={key}>{content}</h1>
        ) : level === 2 ? (
          <h2 key={key}>{content}</h2>
        ) : level === 3 ? (
          <h3 key={key}>{content}</h3>
        ) : (
          <h4 key={key}>{content}</h4>
        ),
      );
      index += 1;
      continue;
    }
    if (line.startsWith("> ")) {
      blocks.push(
        <blockquote key={key}>{inline(line.slice(2), key, onRef)}</blockquote>,
      );
      index += 1;
      continue;
    }
    if (
      /^\|.+\|$/.test(line.trim()) &&
      index + 1 < lines.length &&
      /^\|(\s*:?-{1,}:?\s*\|)+$/.test(lines[index + 1].trim())
    ) {
      const header = line
        .trim()
        .split("|")
        .slice(1, -1)
        .map((cell) => cell.trim());
      index += 2;
      const rows = [];
      while (index < lines.length && lines[index].trim().startsWith("|")) {
        rows.push(
          lines[index]
            .trim()
            .split("|")
            .slice(1, -1)
            .map((cell) => cell.trim()),
        );
        index += 1;
      }
      blocks.push(
        <table key={key} className="report-table">
          <thead>
            <tr>
              {header.map((cell, idx) => (
                <th key={`${idx}-${cell}`}>
                  {inline(cell, `${key}-h-${idx}`, onRef)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row, r) => (
              <tr key={r}>
                {row.map((cell, c) => (
                  <td key={c}>{inline(cell, `${key}-${r}-${c}`, onRef)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>,
      );
      continue;
    }
    if (/^- /.test(line)) {
      const items = [];
      while (index < lines.length && lines[index].startsWith("- ")) {
        items.push(lines[index].slice(2));
        index += 1;
      }
      blocks.push(
        <ul key={key}>
          {items.map((item, i) => (
            <li key={i}>{inline(item, `${key}-${i}`, onRef)}</li>
          ))}
        </ul>,
      );
      continue;
    }
    if (/^\d+\. /.test(line)) {
      const items = [];
      while (index < lines.length && /^\d+\. /.test(lines[index])) {
        items.push(lines[index].replace(/^\d+\. /, ""));
        index += 1;
      }
      blocks.push(
        <ol key={key}>
          {items.map((item, i) => (
            <li key={i}>{inline(item, `${key}-${i}`, onRef)}</li>
          ))}
        </ol>,
      );
      continue;
    }
    if (line.trim() === "") {
      index += 1;
      continue;
    }
    blocks.push(<p key={key}>{inline(line, key, onRef)}</p>);
    index += 1;
  }
  return <article className="final-report">{blocks}</article>;
}
