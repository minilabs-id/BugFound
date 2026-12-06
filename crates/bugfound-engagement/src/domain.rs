//! Bug-bounty implementation of the universal kernel's domain ports.
//!
//! The kernel sees only trait objects. All finding/scope/WSTG vocabulary lives
//! here, on the domain side of ADR-001.

use bugfound_kernel_traits::{
    digest_goal_and_context, GoalLock, ProgressObserver, PromptContributor, ToolResultSink,
};
use bugfound_store::{domain_progress_count, persist_tool_result, Hypothesis, MemoryWrite, Store};
use bugfound_tools::ToolResult;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

use crate::roles::{role_profile, RoleId};

/// Domain adapter supplied to the kernel Runner by engagement orchestration.
#[derive(Debug, Clone)]
pub struct BountyDomain {
    pub scope_summary: Option<String>,
    pub role: RoleId,
    pub scope_key: String,
    pub parent_session_id: Option<String>,
    pub task_id: Option<String>,
}

impl GoalLock for BountyDomain {
    fn digest(&self, goal: &str) -> String {
        digest_goal_and_context(goal, self.scope_summary.as_deref())
    }
}

impl PromptContributor for BountyDomain {
    fn additional_system_prompt(&self) -> Option<String> {
        let scope = match &self.scope_summary {
            Some(summary) => {
                format!("Engagement scope: {summary}. Never probe out-of-scope targets.")
            }
            None => "Never probe out-of-scope targets.".to_string(),
        };
        Some(format!(
            "{scope} {}",
            role_profile(self.role).system_addendum
        ))
    }
}

impl ToolResultSink for BountyDomain {
    fn on_tool_result(
        &self,
        store: &Store,
        session_id: &str,
        tool_name: &str,
        args: &Value,
        result: &ToolResult,
    ) {
        persist_tool_result(store, session_id, tool_name, args, result);
        if !result.ok || tool_name.starts_with("memory.") || tool_name.starts_with("role.") {
            return;
        }
        let raw = format!("tool={tool_name} args={} result={}", args, result.output);
        let content = bugfound_store::redact(&raw)
            .chars()
            .take(4096)
            .collect::<String>();
        let anchor = store
            .list_events(session_id, 1)
            .ok()
            .and_then(|events| events.first().map(|event| event.hash.clone()));
        let _ = store.add_memory(MemoryWrite {
            session_id,
            parent_session_id: self.parent_session_id.as_deref(),
            source_kind: "tool_result",
            source_id: tool_name,
            source_event_hash: anchor.as_deref(),
            role: Some(self.role.as_str()),
            task_id: self.task_id.as_deref(),
            scope_key: &self.scope_key,
            tier: "episodic",
            content: &content,
        });
    }
}

impl ProgressObserver for BountyDomain {
    fn progress_count(&self, store: &Store, session_id: &str) -> usize {
        domain_progress_count(store, session_id)
    }
}

/// Coverage-driven target suggestions. Scope entries are the only source of
/// candidates; hypotheses can change ranking but can never introduce a target.
pub fn prioritize_targets(
    scope_in: &[String],
    covered: &[String],
    hypotheses: &[Hypothesis],
) -> Vec<String> {
    let mut candidates = HashSet::new();
    for pattern in scope_in {
        let Some(host) = normalized_host(pattern) else {
            continue;
        };
        if let Some(suffix) = host.strip_prefix("*.") {
            candidates.insert(suffix.to_string());
            for sub in ["www", "api", "dev", "staging", "mail", "admin"] {
                candidates.insert(format!("{sub}.{suffix}"));
            }
        } else {
            candidates.insert(host);
        }
    }

    let covered: HashSet<String> = covered
        .iter()
        .filter_map(|target| normalized_host(target))
        .map(|host| host.trim_start_matches("*.").to_string())
        .collect();
    let mut scores: HashMap<String, i64> = HashMap::new();
    for candidate in candidates {
        let mut score = 0i64;
        for hypothesis in hypotheses {
            let status = hypothesis.status.to_ascii_lowercase();
            // Closed outcomes are not work to schedule again. Proof gaps and
            // explicitly open hypotheses are the most valuable to revisit.
            let weight = match status.as_str() {
                "open_proof_gap" | "needs-review" => 8,
                "open" | "confirmed-candidate" => 5,
                "tested" | "in_progress" => 2,
                "validated" | "ruled_out" | "blocked" | "not-applicable" | "disproved" => 0,
                _ => 1,
            };
            if weight == 0 {
                continue;
            }
            let evidence = format!(
                "{} {} {} {}",
                hypothesis.statement,
                hypothesis.claim,
                hypothesis.preconditions,
                hypothesis.rationale
            )
            .to_ascii_lowercase();
            // Rank assets named in an open hypothesis above generic scope
            // candidates. Keep the match boundary host-aware to avoid ranking
            // `api.example.com.attacker.invalid` for `api.example.com`.
            let mentions = evidence
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
                .any(|token| token == candidate);
            if mentions {
                score += weight;
            }
        }
        scores.insert(candidate, score);
    }

    let mut ranked: Vec<(i64, String)> = scores
        .into_iter()
        .filter(|(candidate, _)| !covered.contains(candidate))
        .map(|(candidate, score)| (score, candidate))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked.into_iter().map(|(_, candidate)| candidate).collect()
}

/// Canonical host key for scope, URL, and coverage inputs. URLs are reduced to
/// their hostname; wildcard prefixes are preserved for scope rules.
fn normalized_host(value: &str) -> Option<String> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    let (wildcard, candidate) = if let Some(suffix) = raw.strip_prefix("*.") {
        (true, suffix)
    } else {
        (false, raw)
    };
    let candidate = if candidate.contains("://") {
        url::Url::parse(candidate).ok()?.host_str()?.to_string()
    } else {
        candidate
            .split_once('/')
            .map(|(host, _)| host)
            .unwrap_or(candidate)
            .trim_end_matches('.')
            .to_string()
    };
    if candidate.is_empty() || candidate.contains('*') || candidate.chars().any(char::is_whitespace)
    {
        return None;
    }
    let candidate = candidate.to_ascii_lowercase();
    Some(if wildcard {
        format!("*.{candidate}")
    } else {
        candidate
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn planner_expands_scope_and_removes_covered_targets() {
        let scope = vec!["*.example.com".to_string(), "api.internal".to_string()];
        let covered = vec!["www.example.com".to_string()];
        let targets = prioritize_targets(&scope, &covered, &[]);
        assert!(targets.contains(&"example.com".to_string()));
        assert!(targets.contains(&"api.example.com".to_string()));
        assert!(targets.contains(&"api.internal".to_string()));
        assert!(!targets.contains(&"www.example.com".to_string()));
    }

    fn hypothesis(status: &str, statement: &str) -> Hypothesis {
        Hypothesis {
            id: "h1".into(),
            session_id: "s1".into(),
            statement: statement.into(),
            status: status.into(),
            created_at: String::new(),
            requirement_id: "asset-test".into(),
            claim: String::new(),
            preconditions: String::new(),
            oracle_type: String::new(),
            rationale: String::new(),
            evidence_ref: String::new(),
            updated_at: None,
        }
    }

    #[test]
    fn planner_prioritizes_open_proof_gaps_and_ignores_terminal_hypotheses() {
        let scope = vec!["*.example.com".to_string()];
        let hypotheses = vec![
            hypothesis("open", "Investigate www.example.com"),
            hypothesis(
                "open_proof_gap",
                "Recheck api.example.com with a paired control",
            ),
            hypothesis("validated", "Already confirmed on admin.example.com"),
            hypothesis("ruled_out", "Rule out mail.example.com"),
        ];
        let targets = prioritize_targets(&scope, &[], &hypotheses);
        assert_eq!(targets[0], "api.example.com");
        assert_eq!(targets[1], "www.example.com");
        assert!(
            targets
                .iter()
                .position(|t| t == "admin.example.com")
                .unwrap()
                > 1
        );
        assert!(
            targets
                .iter()
                .position(|t| t == "mail.example.com")
                .unwrap()
                > 1
        );
    }

    #[test]
    fn planner_normalizes_covered_urls_and_deduplicates_candidates() {
        let scope = vec![
            "API.Example.com/api/".to_string(),
            "https://api.example.com/v1".to_string(),
            "api.example.com".to_string(),
        ];
        let covered = vec!["https://API.EXAMPLE.COM/health".to_string()];
        let targets = prioritize_targets(&scope, &covered, &[]);
        assert!(targets.is_empty());
    }

    #[test]
    fn planner_hypotheses_cannot_add_out_of_scope_targets() {
        let scope = vec!["api.example.com".to_string()];
        let hypotheses = vec![hypothesis(
            "open_proof_gap",
            "Investigate api.example.com and attacker.invalid",
        )];
        assert_eq!(
            prioritize_targets(&scope, &[], &hypotheses),
            vec!["api.example.com".to_string()]
        );
    }

    #[test]
    fn planner_keeps_host_from_wildcard_path_scope() {
        let scope = vec!["*.api.example.com/api/".to_string()];
        let targets = prioritize_targets(&scope, &[], &[]);
        assert!(targets.contains(&"api.example.com".to_string()));
        assert!(targets.contains(&"staging.api.example.com".to_string()));
    }

    #[test]
    fn tool_reported_validation_never_promotes_finding() {
        let store = bugfound_store::Store::open(":memory:").unwrap();
        let finding = store
            .add_finding(
                "session",
                "Candidate",
                "high",
                Some("https://example.com"),
                None,
                "description",
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let result = bugfound_tools::ToolResult {
            ok: true,
            output: "valid".into(),
            structured: Some(serde_json::json!({ "valid": true })),
        };
        let args = serde_json::json!({ "finding_id": finding.id });
        bugfound_store::persist_tool_result(&store, "session", "validate_poc", &args, &result);
        let findings = store.list_findings("session").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].status, "open");
    }

    #[test]
    fn raw_capture_bytes_are_attached_to_finding() {
        let store = bugfound_store::Store::open(":memory:").unwrap();
        let args = serde_json::json!({
            "title": "Reflected XSS",
            "severity": "medium",
            "asset": "https://example.com/q",
            "request": "LLM supplied - must not be used",
            "response": "LLM supplied - must not be used",
        });
        let raw_request = b"GET /q?x=<script> HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let raw_response = b"HTTP/1.1 200 OK\r\nX-Canary: CANARY-42\r\n\r\nreflected";
        let result = bugfound_tools::ToolResult {
            ok: true,
            output: "captured".into(),
            structured: Some(serde_json::json!({
                "capture": {
                    "request": String::from_utf8_lossy(raw_request),
                    "response": String::from_utf8_lossy(raw_response),
                    "canary": "CANARY-42",
                }
            })),
        };
        bugfound_store::persist_tool_result(&store, "s", "save_finding", &args, &result);
        let findings = store.list_findings("s").unwrap();
        assert_eq!(findings.len(), 1);
        let capture = store
            .get_capture(&findings[0].id)
            .unwrap()
            .expect("capture must be persisted");
        assert_eq!(capture.request_bytes.as_slice(), raw_request);
        assert_eq!(capture.response_bytes.as_slice(), raw_response);
        assert_eq!(capture.canary, "CANARY-42");
    }

    #[test]
    fn task_put_and_clue_put_are_persisted() {
        let store = bugfound_store::Store::open(":memory:").unwrap();
        let ok = || bugfound_tools::ToolResult {
            ok: true,
            output: "ok".into(),
            structured: None,
        };
        let task_args = serde_json::json!({
            "statement": "check login",
            "playbook_id": "pb-1",
            "target": "example.com",
            "priority": "high",
        });
        bugfound_store::persist_tool_result(&store, "sess", "task_put", &task_args, &ok());
        let tasks = store.list_tasks("sess").unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].statement, "check login");
        assert_eq!(tasks[0].playbook_id, "pb-1");
        assert_eq!(tasks[0].priority, 3);

        let clue_args = serde_json::json!({
            "key": "header",
            "value": "X-Debug: 1",
            "source_tool": "http_request",
            "task_id": tasks[0].id,
        });
        bugfound_store::persist_tool_result(&store, "sess", "clue_put", &clue_args, &ok());
        let clues = store.list_clues("sess").unwrap();
        assert_eq!(clues.len(), 1);
        assert_eq!(clues[0].key, "header");
        assert_eq!(clues[0].source_tool, "http_request");
        assert_eq!(clues[0].task_id.as_deref(), Some(tasks[0].id.as_str()));
    }
}
