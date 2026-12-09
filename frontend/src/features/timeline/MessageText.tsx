import { memo, useMemo, useState, type ReactNode } from "react";
import { Icon } from "../../components/Icon";
import { parseInline, parseMarkdown, type Inline } from "../../lib/markdown";

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="icon-button ghost code-copy"
      title={copied ? "Copied" : "Copy code"}
      aria-label={copied ? "Copied" : "Copy code"}
      onClick={() => {
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1400);
        });
      }}
    >
      <Icon name={copied ? "check" : "copy"} size={13} />
    </button>
  );
}

function InlineRuns({ runs }: { runs: Inline[] }) {
  return (
    <>
      {runs.map((run, index) => {
        if (run.type === "code") return <code key={index}>{run.text}</code>;
        if (run.type === "strong") return <strong key={index}>{run.text}</strong>;
        if (run.type === "link") {
          // The webview has no browser plugin, so an anchor would be a dead
          // control. The target stays available through the tooltip instead.
          return (
            <span className="msg-link" key={index} title={run.href}>
              {run.text}
            </span>
          );
        }
        return <span key={index}>{run.text}</span>;
      })}
    </>
  );
}

function Inline({ text }: { text: string }) {
  return <InlineRuns runs={parseInline(text)} />;
}

/**
 * Renderer for the agent's markdown-ish replies.
 *
 * Fenced code is the reason this exists: security answers are mostly HTTP
 * requests and payloads, and showing them as one wrapped paragraph destroys
 * them. Everything else stays conservative (see `lib/markdown.ts`).
 */
export const MessageText = memo(function MessageText({ text }: { text: string }) {
  // Parsed once per text: the app re-renders on every status poll, and
  // re-parsing a long transcript each time is pure waste.
  const blocks = useMemo(() => parseMarkdown(text), [text]);
  return (
    <div className="msg-body">
      {blocks.map((block, index): ReactNode => {
        switch (block.type) {
          case "code":
            return (
              <div className="code-block" key={index}>
                <div className="code-head">
                  <span className="code-lang">{block.lang || "text"}</span>
                  <CopyButton text={block.text} />
                </div>
                <pre>
                  <code>{block.text}</code>
                </pre>
              </div>
            );
          case "heading":
            return (
              <h3 className={`msg-h msg-h${Math.min(block.level, 3)}`} key={index}>
                <Inline text={block.text} />
              </h3>
            );
          case "ul":
            return (
              <ul className="msg-list" key={index}>
                {block.items.map((item, itemIndex) => (
                  <li key={itemIndex}>
                    <Inline text={item} />
                  </li>
                ))}
              </ul>
            );
          case "ol":
            return (
              <ol className="msg-list" key={index}>
                {block.items.map((item, itemIndex) => (
                  <li key={itemIndex}>
                    <Inline text={item} />
                  </li>
                ))}
              </ol>
            );
          case "quote":
            return (
              <blockquote className="msg-quote" key={index}>
                <Inline text={block.text} />
              </blockquote>
            );
          case "hr":
            return <hr className="msg-rule" key={index} />;
          default:
            return (
              <p className="msg-p" key={index}>
                <Inline text={block.text} />
              </p>
            );
        }
      })}
    </div>
  );
});
