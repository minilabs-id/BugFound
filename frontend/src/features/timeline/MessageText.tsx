/** Minimal, dependency-free formatting for the agent's markdown-ish answers. */
export function MessageText({ text }: { text: string }) {
  return (
    <>
      {text.split("\n").map((line, index) => {
        const trimmed = line.trim();
        if (!trimmed) return <div className="msg-space" key={index} />;
        if (trimmed.startsWith("## ")) {
          return <h3 className="msg-h" key={index}>{inlineFormat(trimmed.slice(3))}</h3>;
        }
        if (/^[-*]\s+/.test(trimmed)) {
          return <div className="msg-li" key={index}>• {inlineFormat(trimmed.replace(/^[-*]\s+/, ""))}</div>;
        }
        if (/^\d+\.\s+/.test(trimmed)) {
          return <div className="msg-li" key={index}>{inlineFormat(trimmed)}</div>;
        }
        return <p className="msg-p" key={index}>{inlineFormat(trimmed)}</p>;
      })}
    </>
  );
}

function inlineFormat(text: string): React.ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, index) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return <strong key={index}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return <code key={index}>{part.slice(1, -1)}</code>;
    }
    return part;
  });
}
