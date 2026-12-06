use bugfound_engagement::{
    engage_with_local_brief_tx_and_roe_and_loop, EngagementEvent, EngagementLoopOptions,
    EngagementOptions, EngagementRoeOptions,
};
use bugfound_policy::Mode;
use bugfound_store::Store;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

struct EnvRestore {
    values: Vec<(&'static str, Option<String>)>,
}

impl EnvRestore {
    fn set(values: &[(&'static str, String)]) -> Self {
        let saved = values
            .iter()
            .map(|(name, _)| (*name, std::env::var(name).ok()))
            .collect();
        for (name, value) in values {
            std::env::set_var(name, value);
        }
        Self { values: saved }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (name, previous) in &self.values {
            match previous {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

fn mock_text_only_provider() -> (String, thread::JoinHandle<Vec<Value>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut requests = Vec::new();
        let mut index = 0usize;
        while index < 3 && Instant::now() < deadline {
            let (mut stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(error) => panic!("mock provider accept failed: {error}"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut raw = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break;
                }
                raw.extend_from_slice(&buffer[..read]);
                if let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&raw[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if raw.len() >= header_end + 4 + content_length {
                        let body = &raw[header_end + 4..header_end + 4 + content_length];
                        requests.push(serde_json::from_slice::<Value>(body).unwrap());
                        break;
                    }
                }
            }
            let content = if index == 0 {
                r#"{"engagement":"Local Provider Contract","in_scope":["127.0.0.1"],"out_of_scope":[],"reporting_rules":[],"notes":"mock"}"#
            } else {
                "No tool call was produced by the mock provider."
            };
            let body = serde_json::json!({
                "model": "mock-tool-model",
                "choices": [{
                    "message": {"role":"assistant", "content": content, "tool_calls": []},
                    "finish_reason":"stop"
                }],
                "usage": {"prompt_tokens": 12, "completion_tokens": 5}
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            );
            stream.write_all(response.as_bytes()).unwrap();
            index += 1;
        }
        requests
    });
    (format!("http://{address}/v1"), handle)
}

fn temp_paths() -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("bugfound-provider-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    (root.join("engagement.db"), root)
}

#[test]
fn text_only_provider_causes_one_control_then_fails_fast_with_diagnostics() {
    let (base_url, provider) = mock_text_only_provider();
    let _env = EnvRestore::set(&[
        ("bugfound_API_KEY", "mock-local-key".to_string()),
        ("bugfound_BASE_URL", base_url),
        ("bugfound_MODEL", "mock-tool-model".to_string()),
    ]);
    let (db, workspace) = temp_paths();
    let brief =
        "Program: Local Tool Contract\nIn scope:\n- 127.0.0.1\nOut of scope:\n- all other hosts\n";
    let (tx, rx) = mpsc::channel::<EngagementEvent>();
    let result = engage_with_local_brief_tx_and_roe_and_loop(
        &db,
        &workspace,
        brief,
        EngagementOptions {
            mode: Mode::FullAuto,
            max_steps: 3,
            max_tool_calls: 3,
            max_network_calls: 3,
            requests_per_minute: 10,
            max_estimated_tokens: 1000,
            ..EngagementOptions::default()
        },
        EngagementRoeOptions::default(),
        EngagementLoopOptions { max_rounds: 3 },
        tx,
    );
    assert!(
        result.is_ok(),
        "engagement should report incomplete rather than panic: {result:?}"
    );
    let events: Vec<_> = rx.try_iter().collect();
    assert!(events.iter().any(|event| matches!(event, EngagementEvent::Finished { summary } if summary.contains("incomplete"))));

    let requests = provider.join().expect("mock provider should terminate");
    assert_eq!(
        requests.len(),
        3,
        "profile extraction + one control + one recovery turn"
    );
    assert!(requests[1]
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| !tools.is_empty()));
    assert_eq!(requests[1]["tool_choice"], "auto");
    assert_eq!(requests[2]["tool_choice"], "auto");

    let store = Store::open(&db).unwrap();
    let sessions = store.list_sessions(100).unwrap();
    assert_eq!(
        sessions.len(),
        1,
        "no fan-out into later controls after tool failure"
    );
    let messages = store.list_messages(&sessions[0].id).unwrap();
    assert!(messages
        .iter()
        .all(|message| message.tool_calls_json.as_deref().is_none_or(str::is_empty)));
    let engagement_id = result.unwrap();
    let trace = store.list_trace(&engagement_id, 100).unwrap();
    assert!(trace
        .iter()
        .any(|event| event.kind == "engagement.provider_no_tool_calls"));
}
