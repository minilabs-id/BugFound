import { useEffect, useRef, useState } from "react";
import { Icon } from "../../components/Icon";
import { parseMarkdownBlocks } from "../../lib/timelineBlocks";

/** Dependency-free technical Markdown renderer for investigation messages. */
export function MessageText({ text }: { text: string }) {
  const blocks = parseMarkdownBlocks(text);

  return (
    <div className="msg-blocks">
      {blocks.map((block, index) => {
        if (block.type === "code") {
          return <CodeBlock key={index} lang={block.lang} content={block.content} />;
        }
        if (block.type === "heading") {
          const Tag = block.level === 1 ? "h2" : block.level === 2 ? "h3" : "h4";
          return (
            <Tag className={`msg-h msg-h-${block.level}`} key={index}>
              {inlineFormat(block.text)}
            </Tag>
          );
        }
        if (block.type === "ul") {
          return (
            <ul className="msg-ul" key={index}>
              {block.items.map((item, itemIndex) => (
                <li key={itemIndex}>{inlineFormat(item)}</li>
              ))}
            </ul>
          );
        }
        if (block.type === "ol") {
          return (
            <ol className="msg-ol" key={index}>
              {block.items.map((item, itemIndex) => (
                <li key={itemIndex}>{inlineFormat(item)}</li>
              ))}
            </ol>
          );
        }
        if (block.type === "blockquote") {
          return (
            <blockquote className="msg-blockquote" key={index}>
              {block.lines.map((line, lineIndex) => (
                <p key={lineIndex}>{inlineFormat(line)}</p>
              ))}
            </blockquote>
          );
        }
        return (
          <p className="msg-p" key={index}>
            {inlineFormat(block.text)}
          </p>
        );
      })}
    </div>
  );
}

function CodeBlock({ lang, content }: { lang: string; content: string }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  async function copyCode() {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => setCopied(false), 1600);
    } catch {
      /* Clipboard may be unavailable in restricted contexts. */
    }
  }

  return (
    <div className="msg-code-block">
      <div className="msg-code-bar">
        <span className="msg-code-lang mono">{lang}</span>
        <button
          type="button"
          className="msg-code-copy"
          onClick={copyCode}
          aria-label={`Copy ${lang} code`}
        >
          <Icon name={copied ? "check" : "copy"} size={12} />
          <span>{copied ? "Copied" : "Copy"}</span>
        </button>
      </div>
      <pre className="msg-code-pre">
        <code>{content}</code>
      </pre>
    </div>
  );
}

const INLINE_TOKEN_RE = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*|https?:\/\/[^\s<>()]+)/g;

function splitTrailingPunctuation(url: string): { clean: string; trailing: string } {
  const match = url.match(/^(.*?)([.,!?:;]+)$/);
  if (!match) return { clean: url, trailing: "" };
  return { clean: match[1], trailing: match[2] };
}

function inlineFormat(text: string): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  const re = new RegExp(INLINE_TOKEN_RE.source, "g");

  while ((match = re.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    const key = `${match.index}-${token.length}`;

    if (token.startsWith("`") && token.endsWith("`")) {
      nodes.push(<code key={key}>{token.slice(1, -1)}</code>);
    } else if (token.startsWith("**") && token.endsWith("**")) {
      nodes.push(<strong key={key}>{token.slice(2, -2)}</strong>);
    } else if (token.startsWith("*") && token.endsWith("*") && token.length > 2) {
      nodes.push(<em key={key}>{token.slice(1, -1)}</em>);
    } else if (token.startsWith("http://") || token.startsWith("https://")) {
      const { clean, trailing } = splitTrailingPunctuation(token);
      nodes.push(
        <a
          key={key}
          className="msg-link"
          href={clean}
          target="_blank"
          rel="noopener noreferrer"
        >
          {clean}
        </a>,
      );
      if (trailing) nodes.push(trailing);
    } else {
      nodes.push(token);
    }

    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }

  return nodes;
}
