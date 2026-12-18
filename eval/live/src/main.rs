//! Live readiness harness for BugFound.
//!
//! Runs ONE real engagement against a loopback-only fixture using a live
//! OpenAI-compatible provider. It is a readiness check (exit code, report,
//! token hygiene, gate behaviour), not an effectiveness benchmark.
//!
//! Credentials are read only from the environment:
//!   BUGFOUND_API_KEY  (required)  BUGFOUND_BASE_URL  BUGFOUND_MODEL
//! The key is never printed, never written to disk and never passed to the
//! agent's tools.
//!
//! Usage:
//!   cargo run --manifest-path eval/live/Cargo.toml -- --brief <file>
//!       [--workspace <dir>] [--max-steps N] [--max-rounds N] [--oob-endpoint <url>]

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use bugfound_engagement::{
    engage_with_local_brief_tx_and_roe_and_loop, EngagementEvent, EngagementLoopOptions,
    EngagementOptions, EngagementRoeOptions,
};
use bugfound_llm::LlmConfig;
use bugfound_policy::Mode;

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .cloned()
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let brief_path = arg_value(&args, "--brief").unwrap_or_else(|| {
        "eval/fixtures/local-target/brief.txt".to_string()
    });
    let workspace = PathBuf::from(
        arg_value(&args, "--workspace").unwrap_or_else(|| "eval/work/live".to_string()),
    );
    let max_steps = arg_value(&args, "--max-steps")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(40);
    let max_rounds = arg_value(&args, "--max-rounds")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1);

    // Credentials: environment only, never logged.
    let api_key = env_non_empty("BUGFOUND_API_KEY")
        .context("BUGFOUND_API_KEY is not set (env-only, never pass a key on the command line)")?;
    let base_url = env_non_empty("BUGFOUND_BASE_URL")
        .context("BUGFOUND_BASE_URL is not set (e.g. https://openrouter.ai/api/v1)")?;
    let model = env_non_empty("BUGFOUND_MODEL").context("BUGFOUND_MODEL is not set")?;

    std::fs::create_dir_all(&workspace)
        .with_context(|| format!("create workspace {}", workspace.display()))?;
    let db = workspace.join("bugfound.db");
    let brief = std::fs::read_to_string(&brief_path)
        .with_context(|| format!("read brief {brief_path}"))?;

    let llm = LlmConfig {
        base_url,
        api_key,
        default_model: Some(model.clone()),
        fallback_models: env_non_empty("BUGFOUND_FALLBACK_MODELS")
            .map(|value| {
                value
                    .split(',')
                    .map(|model| model.trim().to_string())
                    .filter(|model| !model.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        timeout_ms: 120_000,
    };

    let options = EngagementOptions {
        mode: Mode::FullAuto,
        max_steps,
        allow_network_write: false,
        allow_intrusive: false,
        auto_approve_all: false,
        trusted_local_targets: vec!["127.0.0.1".to_string()],
        llm_config: Some(llm),
        oob_endpoint: arg_value(&args, "--oob-endpoint"),
        ..EngagementOptions::default()
    };
let roe_options = EngagementRoeOptions {
        mode: bugfound_engagement::RoePolicyMode::PermissiveAudited,
        ..EngagementRoeOptions::default()
    };
    let loop_options = EngagementLoopOptions {
        max_rounds,
        adaptive_planning: false,
        llm_planning: false,
    };

    let (tx, rx) = std::sync::mpsc::channel::<EngagementEvent>();
    let result = engage_with_local_brief_tx_and_roe_and_loop(
        &db,
        &workspace,
        &brief,
        options,
        roe_options,
        loop_options,
        tx,
    );
    let events: Vec<EngagementEvent> = rx.try_iter().collect();

    let mut report_path = None;
    for event in &events {
        match event {
            EngagementEvent::ReportReady { path } => report_path = Some(path.clone()),
            other => println!("event: {other:?}"),
        }
    }

    match result {
        Ok(engagement_id) => {
            println!("engagement: {engagement_id}");
            println!("events: {}", events.len());
            match report_path {
                Some(path) => println!("report: {}", path.display()),
                None => println!("report: none"),
            }
            println!("model: {model}");
            println!("key_env_var: BUGFOUND_API_KEY (key_value_logged=false)");
            Ok(())
        }
        Err(error) => {
            // The engagement may still have produced a partial report.
            for event in &events {
                if let EngagementEvent::ReportReady { path } = event {
                    println!("partial report: {}", path.display());
                }
            }
            bail!("engagement failed: {error:#}");
        }
    }
}
