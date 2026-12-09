import { Component, StrictMode, type ErrorInfo, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "bootstrap-icons/font/bootstrap-icons.css";
import App from "./App";

class AppErrorBoundary extends Component<
  { children: ReactNode },
  { error: string | null }
> {
  state: { error: string | null } = { error: null };

  static getDerivedStateFromError(error: unknown) {
    return { error: error instanceof Error ? error.message : String(error) };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("BugFound UI error", error, info.componentStack);
    document.title = `BugFound — error: ${error.message}`;
  }

  render() {
    if (this.state.error) {
      return (
        <div
          style={{
            minHeight: "100%",
            padding: 24,
            background: "var(--bg, #fff)",
            color: "var(--danger, #b91c1c)",
            fontFamily: "var(--font-sans, system-ui)",
          }}
        >
          <h2>UI error</h2>
          <pre style={{ whiteSpace: "pre-wrap" }}>{this.state.error}</pre>
        </div>
      );
    }
    return this.props.children;
  }
}

window.addEventListener("unhandledrejection", (event) => {
  document.title = `BugFound — error: ${String(event.reason)}`;
});

const container = document.getElementById("root");
if (!container) {
  throw new Error("root element is missing");
}

createRoot(container).render(
  <StrictMode>
    <AppErrorBoundary>
      <App />
    </AppErrorBoundary>
  </StrictMode>,
);
