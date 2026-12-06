mod config;
mod worker;

use bugfound_engagement::{EngagementEvent, EngagementStatus};
use bugfound_policy::Mode;
use bugfound_store::{redact, Store};
use config::AppConfig;
use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use worker::{Job, JobEvent};

const LOGO_WIDTH: usize = 304;
const LOGO_HEIGHT: usize = 392;
const LOGO_RGBA: &[u8] = include_bytes!("../../../assets/bugfound-logo.rgba");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Sessions,
    Run,
    Approvals,
    Config,
    Tools,
    Logs,
    Engagement,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DetailTab {
    Messages,
    Events,
    Findings,
    Assets,
    Artifacts,
    Coverage,
    Report,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModeChoice {
    Ask,
    FullAuto,
}

#[derive(Debug, Clone, Copy)]
enum EngageAction {
    Pause,
    Resume,
    Abort,
}

impl From<ModeChoice> for Mode {
    fn from(value: ModeChoice) -> Self {
        match value {
            ModeChoice::Ask => Mode::Ask,
            ModeChoice::FullAuto => Mode::FullAuto,
        }
    }
}

struct DesktopApp {
    config_path: PathBuf,
    config: AppConfig,
    store: Store,
    tab: Tab,
    detail_tab: DetailTab,
    mode_choice: ModeChoice,
    run_mode_choice: ModeChoice,
    goal: String,
    cwd: String,
    status: String,
    last_output: String,
    session_filter: String,
    selected: Option<String>,
    confirm_abort: bool,
    sessions: Vec<bugfound_store::Session>,
    messages: Vec<bugfound_store::Message>,
    events: Vec<bugfound_store::Event>,
    findings: Vec<bugfound_store::Finding>,
    assets: Vec<bugfound_store::Asset>,
    artifacts: Vec<bugfound_store::Artifact>,
    coverage: Vec<String>,
    hypotheses: Vec<bugfound_store::Hypothesis>,
    report: String,
    pending: Vec<(String, bugfound_store::Approval)>,
    cfg_default_model: String,
    cfg_system_prompt: String,
    cfg_proxy_url: String,
    show_api_key: bool,
    scope_engagement: String,
    scope_notes: String,
    scope_in_text: String,
    scope_out_text: String,
    tool_list: Vec<(String, String)>,
    engage_url: String,
    engage_cwd: String,
    /// The exact database path this engagement was launched with (H-10).
    engage_db: PathBuf,
    engagement_id: Option<String>,
    engage_events: Vec<EngagementEvent>,
    engage_status: Option<EngagementStatus>,
    engage_report: String,
    engage_msg: String,
    engage_rx: Option<Receiver<EngagementEvent>>,
    engage_worker: Option<JoinHandle<()>>,
    tx: Sender<JobEvent>,
    rx: Receiver<JobEvent>,
    worker: Option<JoinHandle<()>>,
    logo_texture: Option<egui::TextureHandle>,
}

impl DesktopApp {
    fn new() -> Self {
        let config_path = PathBuf::from("bugfound.toml");
        let config = AppConfig::load(&config_path).unwrap_or_else(|_| AppConfig::default());
        let store =
            Store::open(&config.storage.path).unwrap_or_else(|_| Store::open(":memory:").unwrap());
        let engage_db = PathBuf::from(&config.storage.path);
        let (tx, rx) = mpsc::channel();
        let mut app = Self {
            config_path,
            config,
            store,
            tab: Tab::Sessions,
            detail_tab: DetailTab::Messages,
            mode_choice: ModeChoice::Ask,
            run_mode_choice: ModeChoice::Ask,
            goal: String::new(),
            cwd: ".".into(),
            status: "ready".into(),
            last_output: String::new(),
            session_filter: String::new(),
            selected: None,
            confirm_abort: false,
            sessions: Vec::new(),
            messages: Vec::new(),
            events: Vec::new(),
            findings: Vec::new(),
            assets: Vec::new(),
            artifacts: Vec::new(),
            coverage: Vec::new(),
            hypotheses: Vec::new(),
            report: String::new(),
            pending: Vec::new(),
            cfg_default_model: String::new(),
            cfg_system_prompt: String::new(),
            cfg_proxy_url: String::new(),
            show_api_key: false,
            scope_engagement: String::new(),
            scope_notes: String::new(),
            scope_in_text: String::new(),
            scope_out_text: String::new(),
            tool_list: Vec::new(),
            engage_url: String::new(),
            engage_cwd: ".".into(),
            engage_db,
            engagement_id: None,
            engage_events: Vec::new(),
            engage_status: None,
            engage_report: String::new(),
            engage_msg: String::new(),
            engage_rx: None,
            engage_worker: None,
            tx,
            rx,
            worker: None,
            logo_texture: None,
        };
        app.load_config_fields();
        app.refresh();
        app.refresh_tools();
        app
    }

    fn load_config_fields(&mut self) {
        self.cfg_default_model = self.config.llm.default_model.clone().unwrap_or_default();
        self.cfg_system_prompt = self.config.agent.system_prompt.clone().unwrap_or_default();
        self.cfg_proxy_url = self.config.network.proxy_url.clone().unwrap_or_default();
        self.scope_engagement = self.config.scope.engagement.clone().unwrap_or_default();
        self.scope_notes = self.config.scope.notes.clone().unwrap_or_default();
        self.scope_in_text = self.config.scope.in_scope.join("\n");
        self.scope_out_text = self.config.scope.out_of_scope.join("\n");
        self.mode_choice = if self.config.agent.mode == "full_auto" {
            ModeChoice::FullAuto
        } else {
            ModeChoice::Ask
        };
        self.run_mode_choice = self.mode_choice;
    }

    fn apply_config_fields(&mut self) {
        self.config.llm.default_model =
            Some(self.cfg_default_model.trim().to_string()).filter(|s| !s.is_empty());
        self.config.agent.system_prompt =
            Some(self.cfg_system_prompt.trim().to_string()).filter(|s| !s.is_empty());
        self.config.network.proxy_url =
            Some(self.cfg_proxy_url.trim().to_string()).filter(|s| !s.is_empty());
        self.config.scope.engagement =
            Some(self.scope_engagement.trim().to_string()).filter(|s| !s.is_empty());
        self.config.scope.notes =
            Some(self.scope_notes.trim().to_string()).filter(|s| !s.is_empty());
        self.config.scope.in_scope = lines(&self.scope_in_text);
        self.config.scope.out_of_scope = lines(&self.scope_out_text);
        self.config.agent.mode = match self.mode_choice {
            ModeChoice::Ask => "ask".into(),
            ModeChoice::FullAuto => "full_auto".into(),
        };
    }

    fn refresh(&mut self) {
        self.sessions = self.store.list_sessions(200).unwrap_or_default();
        self.pending = self
            .sessions
            .iter()
            .filter_map(|session| {
                self.store
                    .get_pending_approval(&session.id)
                    .ok()
                    .flatten()
                    .map(|approval| (session.id.clone(), approval))
            })
            .collect();
        let selected = self.selected.clone();
        if let Some(id) = selected {
            self.messages = self.store.list_messages(&id).unwrap_or_default();
            self.events = self.store.list_events(&id, 300).unwrap_or_default();
            self.findings = self.store.list_findings(&id).unwrap_or_default();
            self.assets = self.store.list_assets(&id).unwrap_or_default();
            self.artifacts = self.store.list_artifacts(&id).unwrap_or_default();
            self.coverage = self.store.coverage_targets(&id).unwrap_or_default();
            self.hypotheses = self.store.list_hypotheses(&id).unwrap_or_default();
            self.report = self.store.export_report(&id).unwrap_or_default();
        }
    }

    fn refresh_tools(&mut self) {
        self.tool_list = bugfound_tools::external_tool_availability()
            .into_iter()
            .map(|(name, path)| {
                (
                    name,
                    path.map(|p| p.display().to_string())
                        .unwrap_or_else(|| "not installed".into()),
                )
            })
            .collect();
    }

    fn spawn(&mut self, job: Job, label: &str) {
        if self.worker.is_some() {
            self.status = "a job is already running".into();
            return;
        }
        if let Err(e) = self.config.validate() {
            self.status = format!("config error: {e:#}");
            return;
        }
        self.apply_config_fields();
        let config = self.config.clone();
        let tx = self.tx.clone();
        self.last_output.clear();
        self.status = format!("running: {label}");
        self.worker = Some(worker::spawn_job(config, job, tx));
    }

    fn poll_worker(&mut self) {
        let mut finished = false;
        while let Ok(event) = self.rx.try_recv() {
            match event {
                JobEvent::Started { label } => self.status = format!("running: {label}"),
                JobEvent::Finished { text } => {
                    self.last_output = text;
                    self.status = "finished".into();
                    finished = true;
                }
                JobEvent::Error { text } => {
                    self.last_output = text.clone();
                    self.status = format!("error: {text}");
                    finished = true;
                }
            }
        }
        if finished {
            self.worker = None;
            self.refresh();
        }
        if self.worker.is_some() {
            self.ctx_request_repaint();
        }
    }

    fn ctx_request_repaint(&self) {
        // Called from update via a context reference; no-op placeholder kept
        // so poll_worker stays simple. update() requests repaint below.
    }
}

fn engagement_options(
    config: &AppConfig,
    mode: ModeChoice,
) -> bugfound_engagement::EngagementOptions {
    // H-01: carry the operator's mode, budgets and risk opt-ins into the
    // engagement instead of using the permissive compatibility defaults.
    // A non-zero `[policy]` budget value wins over the legacy `[agent]` one.
    let budgets = config.effective_budgets();
    bugfound_engagement::EngagementOptions {
        mode: mode.into(),
        max_steps: budgets.max_steps,
        max_tool_calls: budgets.max_tool_calls,
        max_network_calls: budgets.max_network_calls,
        requests_per_minute: budgets.requests_per_minute,
        max_estimated_tokens: budgets.max_tokens,
        allow_network_write: config.network.allow_network_write,
        allow_intrusive: config.network.allow_intrusive,
        auto_approve_all: config.agent.auto_approve_all,
        oob_endpoint: None,
        trusted_local_targets: Vec::new(),
        external_commands: std::collections::BTreeMap::new(),
    }
}

impl DesktopApp {
    fn start_engagement(&mut self) {
        if self.engage_worker.is_some() {
            self.engage_msg = "an engagement is already running".into();
            return;
        }
        let (tx, rx) = mpsc::channel();
        let url = self.engage_url.trim().to_string();
        let cwd = self.engage_cwd.trim().to_string();
        let options = engagement_options(&self.config, self.run_mode_choice);
        let storage = PathBuf::from(&self.config.storage.path);
        self.engage_db = storage.clone();
        self.engage_events.clear();
        self.engage_status = None;
        self.engagement_id = None;
        self.engage_report.clear();
        self.engage_msg.clear();
        self.engage_rx = Some(rx);
        self.engage_worker = Some(std::thread::spawn(move || {
            let result = bugfound_engagement::engage_with_options(
                &url,
                Path::new(&cwd),
                &storage,
                options,
                tx.clone(),
            );
            if let Err(e) = result {
                let _ = tx.send(EngagementEvent::Error {
                    message: format!("{e:#}"),
                });
            }
        }));
    }

    fn poll_engagement(&mut self) {
        let mut terminal = false;
        if let Some(rx) = &self.engage_rx {
            while let Ok(event) = rx.try_recv() {
                if let EngagementEvent::Started { engagement_id } = &event {
                    self.engagement_id = Some(engagement_id.clone());
                }
                if matches!(
                    &event,
                    EngagementEvent::Finished { .. } | EngagementEvent::Error { .. }
                ) {
                    terminal = true;
                }
                self.engage_events.push(event);
            }
        }
        let thread_done = self
            .engage_worker
            .as_ref()
            .is_some_and(|handle| handle.is_finished());
        if terminal || thread_done {
            self.engage_worker = None;
            self.engage_rx = None;
        }
    }

    fn engage_action(&mut self, action: EngageAction) {
        let Some(id) = self.engagement_id.clone() else {
            self.engage_msg = "no engagement id yet (start an engagement first)".into();
            return;
        };
        let db = self.engage_db.clone();
        let result = match action {
            EngageAction::Pause => bugfound_engagement::pause_at(&db, &id),
            EngageAction::Resume => bugfound_engagement::resume_at(&db, &id),
            EngageAction::Abort => bugfound_engagement::abort_at(&db, &id),
        };
        self.engage_msg = match result {
            Ok(()) => format!("{action:?} sent"),
            Err(e) => format!("{action:?} error: {e:#}"),
        };
    }

    fn refresh_engagement_status(&mut self) {
        let Some(id) = self.engagement_id.clone() else {
            self.engage_msg = "no engagement id yet (start an engagement first)".into();
            return;
        };
        match bugfound_engagement::status_at(&self.engage_db, &id) {
            Ok(status) => {
                self.engage_status = Some(status);
                self.engage_msg.clear();
            }
            Err(e) => self.engage_msg = format!("status error: {e:#}"),
        }
    }

    fn open_report(&mut self, path: &Path) {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                self.engage_report = redact(&text);
                self.engage_msg = format!("report opened: {}", path.display());
            }
            Err(e) => self.engage_msg = format!("report read error: {e}"),
        }
    }
}

fn app_status_badge(status: &str, busy: bool) -> (&'static str, egui::Color32) {
    if busy {
        ("Running", egui::Color32::from_rgb(240, 178, 70))
    } else if status.to_ascii_lowercase().contains("error")
        || status.to_ascii_lowercase().contains("invalid")
    {
        ("Needs attention", egui::Color32::from_rgb(231, 95, 95))
    } else {
        ("Ready", egui::Color32::from_rgb(93, 190, 145))
    }
}

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

impl eframe::App for DesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.poll_engagement();
        if self.worker.is_some() || self.engage_worker.is_some() {
            ctx.request_repaint();
        }
        if self.logo_texture.is_none() {
            let image =
                egui::ColorImage::from_rgba_unmultiplied([LOGO_WIDTH, LOGO_HEIGHT], LOGO_RGBA);
            self.logo_texture =
                Some(ctx.load_texture("bugfound_logo", image, egui::TextureOptions::LINEAR));
        }

        egui::TopBottomPanel::top("top")
            .exact_height(68.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(texture) = &self.logo_texture {
                        ui.add(egui::Image::from_texture(texture).max_size([30.0, 40.0].into()));
                    }
                    ui.vertical(|ui| {
                        ui.heading("BugFound");
                        ui.small("Desktop control room");
                    });
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        for (tab, label) in [
                            (Tab::Sessions, "Sessions"),
                            (Tab::Run, "New Run"),
                            (Tab::Approvals, "Approvals"),
                            (Tab::Engagement, "Engagement"),
                            (Tab::Config, "Settings"),
                            (Tab::Tools, "Tools"),
                            (Tab::Logs, "Logs"),
                        ] {
                            let label = if tab == Tab::Approvals && !self.pending.is_empty() {
                                format!("Approvals ({})", self.pending.len())
                            } else {
                                label.to_string()
                            };
                            if ui.selectable_label(self.tab == tab, label).clicked() {
                                self.tab = tab;
                                self.refresh();
                            }
                        }
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Refresh").clicked() {
                            self.refresh();
                            self.refresh_engagement_status();
                        }
                        let (status, color) = app_status_badge(
                            &self.status,
                            self.worker.is_some() || self.engage_worker.is_some(),
                        );
                        ui.colored_label(color, format!("● {status}"));
                    });
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Sessions => self.ui_sessions(ui),
            Tab::Run => self.ui_run(ui),
            Tab::Approvals => self.ui_approvals(ui),
            Tab::Config => self.ui_config(ui),
            Tab::Tools => self.ui_tools(ui),
            Tab::Logs => self.ui_logs(ui),
            Tab::Engagement => self.ui_engagement(ui),
        });
    }
}

impl DesktopApp {
    fn ui_sessions(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Sessions");
            ui.label(format!("{} total", self.sessions.len()));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_sized(
                    [220.0, 28.0],
                    egui::TextEdit::singleline(&mut self.session_filter)
                        .hint_text("Filter by goal or status"),
                );
            });
        });
        ui.separator();
        egui::SidePanel::left("session_list")
            .resizable(true)
            .default_width(280.0)
            .show_inside(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for session in self.sessions.clone() {
                        let goal = redact(&session.goal);
                        let query = self.session_filter.trim().to_ascii_lowercase();
                        if !query.is_empty()
                            && !session.state.to_ascii_lowercase().contains(&query)
                            && !goal.to_ascii_lowercase().contains(&query)
                            && !session.id.to_ascii_lowercase().contains(&query)
                        {
                            continue;
                        }
                        let label = format!(
                            "{}  ·  {}\n{}",
                            &session.id[..session.id.len().min(8)],
                            session.state,
                            goal.chars().take(68).collect::<String>()
                        );
                        if ui
                            .selectable_label(
                                self.selected.as_deref() == Some(session.id.as_str()),
                                label,
                            )
                            .clicked()
                        {
                            self.selected = Some(session.id.clone());
                            self.refresh();
                        }
                    }
                });
            });
        egui::CentralPanel::default().show_inside(ui, |ui| {
            let Some(id) = self.selected.clone() else {
                ui.vertical_centered(|ui| {
                    ui.add_space(70.0);
                    ui.heading("Choose a session");
                    ui.label("Select a session on the left to inspect its messages, findings, and evidence.");
                });
                return;
            };
            ui.horizontal(|ui| {
                for (tab, label) in [
                    (DetailTab::Messages, "Messages"),
                    (DetailTab::Events, "Events"),
                    (DetailTab::Findings, "Findings"),
                    (DetailTab::Assets, "Assets"),
                    (DetailTab::Artifacts, "Artifacts"),
                    (DetailTab::Coverage, "Coverage"),
                    (DetailTab::Report, "Report"),
                ] {
                    if ui.selectable_label(self.detail_tab == tab, label).clicked() {
                        self.detail_tab = tab;
                    }
                }
            });
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| match self.detail_tab {
                DetailTab::Messages => {
                    for message in &self.messages {
                        ui.label(format!("[{}] {}", message.role, redact(&message.content)));
                        ui.separator();
                    }
                }
                DetailTab::Events => {
                    for event in &self.events {
                        ui.label(format!(
                            "{} [{}] {}",
                            event.created_at,
                            event.kind,
                            redact(&event.message)
                        ));
                    }
                }
                DetailTab::Findings => {
                    for finding in &self.findings {
                        ui.label(format!(
                            "[{}] {} | {} | status={}",
                            finding.severity,
                            redact(&finding.title),
                            redact(finding.asset.as_deref().unwrap_or("-")),
                            finding.status
                        ));
                        ui.label(redact(&finding.description));
                        if let Some(request) = &finding.request {
                            ui.label(format!("request: {}", redact(request)));
                        }
                        if let Some(response) = &finding.response {
                            ui.label(format!("response: {}", redact(response)));
                        }
                        ui.separator();
                    }
                }
                DetailTab::Assets => {
                    for asset in &self.assets {
                        ui.label(format!("{} = {}", asset.kind, redact(&asset.value)));
                    }
                }
                DetailTab::Artifacts => {
                    for artifact in &self.artifacts {
                        ui.label(format!(
                            "{} {}",
                            artifact.kind,
                            redact(artifact.path.as_deref().unwrap_or("-"))
                        ));
                    }
                }
                DetailTab::Coverage => {
                    for target in &self.coverage {
                        ui.label(redact(target));
                    }
                    ui.separator();
                    ui.label("Hypotheses:");
                    for hypothesis in &self.hypotheses {
                        ui.label(format!(
                            "[{}] {}",
                            hypothesis.status,
                            redact(&hypothesis.statement)
                        ));
                    }
                }
                DetailTab::Report => {
                    ui.text_edit_multiline(&mut self.report);
                    if ui.button("Save report to file").clicked() {
                        let path = format!("report-{}.md", &id[..id.len().min(8)]);
                        match std::fs::write(&path, &self.report) {
                            Ok(()) => self.status = format!("report written: {path}"),
                            Err(e) => self.status = format!("report error: {e}"),
                        }
                    }
                }
            });
        });
    }

    fn ui_run(&mut self, ui: &mut egui::Ui) {
        ui.heading("Start a run");
        ui.label(
            "Describe the authorized task. Scope and tool policy still apply to every action.",
        );
        ui.add_space(8.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.group(|ui| {
                ui.heading("1 · Task");
                ui.label("Goal");
                ui.add_sized(
                    [ui.available_width(), 110.0],
                    egui::TextEdit::multiline(&mut self.goal)
                        .hint_text("Example: Review the authorized API for access-control gaps…"),
                );
                ui.add_space(6.0);
                ui.label("Workspace folder");
                ui.add_sized(
                    [ui.available_width(), 28.0],
                    egui::TextEdit::singleline(&mut self.cwd).hint_text("./engagement"),
                );
            });
            ui.add_space(8.0);
            ui.group(|ui| {
                ui.heading("2 · Autonomy");
                ui.radio_value(
                    &mut self.run_mode_choice,
                    ModeChoice::Ask,
                    "Ask before approval-gated actions",
                );
                ui.radio_value(
                    &mut self.run_mode_choice,
                    ModeChoice::FullAuto,
                    "Full auto within configured policy and budgets",
                );
                if self.run_mode_choice == ModeChoice::FullAuto {
                    ui.colored_label(
                        egui::Color32::from_rgb(240, 178, 70),
                        "Review scope, policy, and opt-ins in Settings before starting.",
                    );
                }
            });
            ui.add_space(8.0);
            let can_start = !self.goal.trim().is_empty()
                && !self.cwd.trim().is_empty()
                && self.worker.is_none();
            if ui
                .add_enabled(can_start, egui::Button::new("Start run"))
                .clicked()
            {
                let job = Job::Run {
                    goal: self.goal.trim().to_string(),
                    cwd: self.cwd.trim().to_string(),
                    mode: self.run_mode_choice.into(),
                };
                self.spawn(job, "run");
            }
            if !self.goal.trim().is_empty() && self.cwd.trim().is_empty() {
                ui.colored_label(egui::Color32::LIGHT_RED, "Choose a workspace folder first.");
            }
            ui.add_space(12.0);
            ui.group(|ui| {
                ui.heading("Latest result");
                if self.last_output.is_empty() {
                    ui.weak("Run output will appear here.");
                } else {
                    ui.add_sized(
                        [ui.available_width(), 180.0],
                        egui::TextEdit::multiline(&mut self.last_output).interactive(false),
                    );
                }
            });
        });
    }

    fn ui_approvals(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Approvals");
            ui.colored_label(
                if self.pending.is_empty() {
                    egui::Color32::from_rgb(93, 190, 145)
                } else {
                    egui::Color32::from_rgb(240, 178, 70)
                },
                format!("{} pending", self.pending.len()),
            );
        });
        ui.label("Review the requested tool, risk, and arguments before deciding.");
        if self.pending.is_empty() {
            ui.add_space(18.0);
            ui.group(|ui| {
                ui.heading("All clear");
                ui.weak("There are no pending approval requests.");
            });
            return;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            let pending = self.pending.clone();
            for (session, approval) in pending {
                ui.group(|ui| {
                    ui.horizontal(|ui| {
                        ui.strong(redact(&approval.tool_name));
                        ui.colored_label(
                            if approval.risk.contains("intrusive")
                                || approval.risk.contains("write")
                            {
                                egui::Color32::from_rgb(231, 95, 95)
                            } else {
                                egui::Color32::from_rgb(240, 178, 70)
                            },
                            format!("{} risk", redact(&approval.risk)),
                        );
                    });
                    ui.small(format!("Session {}", &session[..session.len().min(8)]));
                    ui.label(format!(
                        "expires: {}",
                        approval.expires_at.as_deref().unwrap_or("-")
                    ));
                    ui.collapsing("Requested arguments", |ui| {
                        ui.add_sized(
                            [ui.available_width(), 88.0],
                            egui::TextEdit::multiline(&mut redact(&approval.args_json))
                                .interactive(false),
                        );
                    });
                    ui.horizontal(|ui| {
                        if ui.button("Approve once").clicked() {
                            let job = Job::Approve {
                                session: session.clone(),
                                decision: "approve".into(),
                                cwd: self.cwd.clone(),
                                mode: self.run_mode_choice.into(),
                            };
                            self.spawn(job, "approve");
                        }
                        if ui.button("Deny request").clicked() {
                            let job = Job::Approve {
                                session: session.clone(),
                                decision: "deny".into(),
                                cwd: self.cwd.clone(),
                                mode: self.run_mode_choice.into(),
                            };
                            self.spawn(job, "deny");
                        }
                    });
                });
            }
        });
    }

    fn ui_config(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        ui.label("Configure the model, autonomy, scope, and optional adapters.");
        ui.add_space(8.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
        egui::CollapsingHeader::new("Model connection")
            .default_open(true)
            .show(ui, |ui| {
        ui.label("LLM");
        ui.label("API base URL");
        ui.add_sized(
            [ui.available_width(), 28.0],
            egui::TextEdit::singleline(&mut self.config.llm.base_url)
                .hint_text("https://api.example.com"),
        );
        ui.horizontal(|ui| {
            ui.label("API key");
            let mut field = egui::TextEdit::singleline(&mut self.config.llm.api_key)
                .hint_text("literal key or env:VARIABLE");
            if !self.show_api_key {
                field = field.password(true);
            }
            ui.add_sized([ui.available_width() - 64.0, 28.0], field);
            ui.checkbox(&mut self.show_api_key, "Show");
        });
        ui.label("Model name");
        ui.add_sized(
            [ui.available_width(), 28.0],
            egui::TextEdit::singleline(&mut self.cfg_default_model)
                .hint_text("Leave blank to discover a default model"),
        );
        ui.horizontal(|ui| {
            ui.label("timeout_ms");
            ui.add(egui::DragValue::new(&mut self.config.llm.timeout_ms).speed(100));
        });
        ui.horizontal(|ui| {
            ui.label("cost /1K in");
            ui.add(egui::DragValue::new(&mut self.config.llm.cost_per_1k_input).speed(0.0001));
            ui.label("out");
            ui.add(egui::DragValue::new(&mut self.config.llm.cost_per_1k_output).speed(0.0001));
        });
        });
        egui::CollapsingHeader::new("Agent behavior and budgets")
            .default_open(true)
            .show(ui, |ui| {
        ui.label("Agent");
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.mode_choice, ModeChoice::Ask, "ask");
            ui.radio_value(&mut self.mode_choice, ModeChoice::FullAuto, "full_auto");
        });
        ui.horizontal(|ui| {
            ui.label("max_steps");
            ui.add(egui::DragValue::new(&mut self.config.agent.max_steps));
            ui.label("max_tools");
            ui.add(egui::DragValue::new(&mut self.config.agent.max_tool_calls));
            ui.label("max_net");
            ui.add(egui::DragValue::new(
                &mut self.config.agent.max_network_calls,
            ));
        });
        ui.horizontal(|ui| {
            ui.label("rpm");
            ui.add(egui::DragValue::new(
                &mut self.config.agent.requests_per_minute,
            ));
            ui.label("max_tokens");
            ui.add(egui::DragValue::new(
                &mut self.config.agent.max_estimated_tokens,
            ));
        });
        ui.label("system prompt");
        ui.text_edit_multiline(&mut self.cfg_system_prompt);
        ui.label(format!(
            "auto approve: {}",
            self.config.agent.auto_approve_tools.join(", ")
        ));
        ui.checkbox(
            &mut self.config.agent.auto_approve_all,
            "Auto-approve every prompt (advanced)",
        );
        if self.config.agent.auto_approve_all {
            ui.colored_label(
                egui::Color32::from_rgb(231, 95, 95),
                "High impact: this bypasses approval prompts. Keep disabled unless explicitly required.",
            );
        }
        });
        egui::CollapsingHeader::new("Scope and authorization")
            .default_open(true)
            .show(ui, |ui| {
        ui.label("Scope (one pattern per line)");
        ui.label("Program / engagement name");
        ui.add_sized(
            [ui.available_width(), 28.0],
            egui::TextEdit::singleline(&mut self.scope_engagement),
        );
        ui.columns(2, |columns| {
            columns[0].label("In scope · one pattern per line");
            columns[0].add_sized(
                [columns[0].available_width(), 92.0],
                egui::TextEdit::multiline(&mut self.scope_in_text),
            );
            columns[1].label("Out of scope · one pattern per line");
            columns[1].add_sized(
                [columns[1].available_width(), 92.0],
                egui::TextEdit::multiline(&mut self.scope_out_text),
            );
        });
        ui.label("Authorization notes");
        ui.add_sized(
            [ui.available_width(), 64.0],
            egui::TextEdit::multiline(&mut self.scope_notes)
                .hint_text("ROE notes for the operator; these do not expand scope."),
        );
        });
        egui::CollapsingHeader::new("Network and adapters")
            .default_open(false)
            .show(ui, |ui| {
        ui.label("Network / adapters");
        ui.checkbox(
            &mut self.config.network.allow_proxy,
            "allow proxy (loopback only)",
        );
        ui.horizontal(|ui| {
            ui.label("proxy_url");
            ui.text_edit_singleline(&mut self.cfg_proxy_url);
        });
        ui.label(format!(
            "trusted local: {}",
            self.config.network.trusted_local_targets.join(", ")
        ));
        ui.checkbox(
            &mut self.config.network.allow_network_write,
            "allow network-write tools during engagements",
        );
        ui.checkbox(
            &mut self.config.network.allow_intrusive,
            "allow intrusive/fuzzing tools during engagements",
        );
        ui.checkbox(
            &mut self.config.external_tools.enabled,
            "enable external adapters",
        );
        ui.checkbox(
            &mut self.config.external_tools.auto_detect,
            "auto-detect binaries",
        );
        });
        ui.add_space(8.0);
        if ui.button("Save settings").clicked() {
            self.apply_config_fields();
            match self
                .config
                .validate()
                .and_then(|_| self.config.save(&self.config_path))
            {
                Ok(()) => {
                    self.status = format!("config saved: {}", self.config_path.display());
                    self.load_config_fields();
                }
                Err(e) => self.status = format!("config error: {e:#}"),
            }
        }
        });
    }

    fn ui_tools(&mut self, ui: &mut egui::Ui) {
        ui.heading("External tool availability");
        if ui.button("Rescan PATH").clicked() {
            self.refresh_tools();
        }
        ui.separator();
        for (name, availability) in &self.tool_list {
            ui.label(format!("{name}: {availability}"));
        }
    }

    fn ui_logs(&mut self, ui: &mut egui::Ui) {
        ui.heading("Event log");
        egui::ScrollArea::vertical().show(ui, |ui| {
            for event in &self.events {
                ui.label(format!(
                    "{} [{}] {} {}",
                    event.created_at,
                    event.level,
                    event.kind,
                    redact(&event.message)
                ));
            }
            if self.events.is_empty() {
                ui.label("(no events; select a session)");
            }
        });
    }

    fn ui_engagement(&mut self, ui: &mut egui::Ui) {
        ui.heading("Engagement");
        ui.label("Run a scoped bounty assessment and monitor its progress.");
        ui.add_space(8.0);
        ui.group(|ui| {
            ui.heading("Program brief");
            ui.label("Brief URL");
            ui.add_sized(
                [ui.available_width(), 28.0],
                egui::TextEdit::singleline(&mut self.engage_url)
                    .hint_text("https://bugbounty.example/program"),
            );
            ui.add_space(4.0);
            ui.label("Workspace folder");
            ui.add_sized(
                [ui.available_width(), 28.0],
                egui::TextEdit::singleline(&mut self.engage_cwd).hint_text("./engagement"),
            );
        });
        let running = self.engage_worker.is_some();
        let has_id = self.engagement_id.is_some();
        ui.horizontal(|ui| {
            let valid_brief = self.engage_url.trim().starts_with("http://")
                || self.engage_url.trim().starts_with("https://");
            if ui
                .add_enabled(
                    !running && valid_brief && !self.engage_cwd.trim().is_empty(),
                    egui::Button::new("Start assessment"),
                )
                .clicked()
            {
                self.start_engagement();
            }
            if ui.add_enabled(has_id, egui::Button::new("Pause")).clicked() {
                self.engage_action(EngageAction::Pause);
            }
            if ui
                .add_enabled(has_id, egui::Button::new("Resume"))
                .clicked()
            {
                self.engage_action(EngageAction::Resume);
            }
            if ui
                .add_enabled(has_id, egui::Button::new("Abort…"))
                .clicked()
            {
                self.confirm_abort = true;
            }
            if ui.button("Refresh").clicked() {
                self.refresh_engagement_status();
            }
        });
        let brief_url = self.engage_url.trim();
        let brief_url_valid = brief_url.starts_with("http://") || brief_url.starts_with("https://");
        if !running && !brief_url.is_empty() && !brief_url_valid {
            ui.colored_label(
                egui::Color32::LIGHT_RED,
                "Enter a valid http:// or https:// brief URL.",
            );
        }
        ui.horizontal(|ui| {
            let (label, color) = if running {
                ("RUNNING", egui::Color32::from_rgb(240, 178, 70))
            } else if self
                .engage_status
                .as_ref()
                .is_some_and(|s| s.state == "completed")
            {
                ("COMPLETED", egui::Color32::from_rgb(93, 190, 145))
            } else if self
                .engage_status
                .as_ref()
                .is_some_and(|s| s.state == "incomplete")
            {
                ("INCOMPLETE", egui::Color32::from_rgb(240, 178, 70))
            } else {
                ("IDLE", egui::Color32::GRAY)
            };
            ui.colored_label(color, format!("● {label}"));
            if running {
                ui.spinner();
            }
        });
        if let Some(id) = &self.engagement_id {
            ui.label(format!("engagement id: {}", redact(id)));
        }
        if !self.engage_msg.is_empty() {
            ui.colored_label(egui::Color32::YELLOW, redact(&self.engage_msg));
        }

        ui.separator();
        ui.group(|ui| {
            ui.heading("Status");
            if let Some(status) = &self.engage_status {
                ui.label(format!("state: {}", redact(&status.state)));
                ui.label(format!(
                    "tasks: {}/{}",
                    status.tasks_done, status.tasks_total
                ));
                ui.label(format!("findings: {}", status.findings));
                ui.label(format!("coverage: {}", status.coverage));
                let report_path = status
                    .report_path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "-".into());
                ui.label(format!("report_path: {}", redact(&report_path)));
            } else {
                ui.label("(no status yet; click Refresh)");
            }
        });

        ui.separator();
        ui.heading("Activity");
        let mut open_path: Option<PathBuf> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for event in &self.engage_events {
                match event {
                    EngagementEvent::Started { engagement_id } => {
                        ui.label(format!("started: {}", redact(engagement_id)));
                    }
                    EngagementEvent::BriefIngested { profile } => {
                        ui.label(format!(
                            "brief ingested: in_scope={} out_of_scope={}",
                            profile.scope.in_scope.len(),
                            profile.scope.out_of_scope.len()
                        ));
                    }
                    EngagementEvent::PlanUpdated { tasks } => {
                        ui.label(format!("plan updated ({} tasks):", tasks.len()));
                        for task in tasks {
                            ui.label(format!("  - {}", redact(task)));
                        }
                    }
                    EngagementEvent::Action {
                        tool,
                        target,
                        ok,
                        detail,
                    } => {
                        ui.label(format!(
                            "action: tool={} target={} ok={} detail={}",
                            redact(tool),
                            redact(target.as_deref().unwrap_or("-")),
                            ok,
                            redact(detail)
                        ));
                    }
                    EngagementEvent::Finding {
                        id,
                        title,
                        severity,
                    } => {
                        ui.label(format!(
                            "finding: id={} severity={} title={}",
                            redact(id),
                            redact(severity),
                            redact(title)
                        ));
                    }
                    EngagementEvent::ReportReady { path } => {
                        ui.horizontal(|ui| {
                            ui.label(format!(
                                "report ready: {}",
                                redact(&path.display().to_string())
                            ));
                            if ui.button("Open").clicked() {
                                open_path = Some(path.clone());
                            }
                        });
                    }
                    EngagementEvent::Error { message } => {
                        ui.colored_label(egui::Color32::RED, format!("error: {}", redact(message)));
                    }
                    EngagementEvent::Finished { summary } => {
                        ui.colored_label(
                            egui::Color32::GREEN,
                            format!("finished: {}", redact(summary)),
                        );
                    }
                }
                ui.separator();
            }
            if self.engage_events.is_empty() {
                ui.label("(no engagement events yet)");
            }
        });
        if let Some(path) = open_path {
            self.open_report(&path);
        }

        ui.separator();
        ui.collapsing("Report preview", |ui| {
            if self.engage_report.is_empty() {
                ui.weak("The report appears here after an engagement finishes.");
            } else {
                ui.add_sized(
                    [ui.available_width(), 220.0],
                    egui::TextEdit::multiline(&mut self.engage_report).interactive(false),
                );
            }
        });
        if self.confirm_abort && has_id {
            egui::Window::new("Confirm abort")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ui.ctx(), |ui| {
                    ui.label("The engagement will stop at its next control boundary. This cannot be undone.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Keep running").clicked() {
                            self.confirm_abort = false;
                        }
                        if ui.button("Abort engagement").clicked() {
                            self.engage_action(EngageAction::Abort);
                            self.confirm_abort = false;
                        }
                    });
                });
        }
    }
}

fn main() -> eframe::Result<()> {
    let icon = egui::IconData {
        rgba: LOGO_RGBA.to_vec(),
        width: LOGO_WIDTH as u32,
        height: LOGO_HEIGHT as u32,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("bugfound Desktop")
            .with_icon(Arc::new(icon))
            .with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };
    eframe::run_native(
        "bugfound Desktop",
        options,
        Box::new(|_cc| Ok(Box::new(DesktopApp::new()) as Box<dyn eframe::App>)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_badge_prioritizes_running_and_surfaces_errors() {
        assert_eq!(
            app_status_badge("config error: invalid URL", true).0,
            "Running"
        );
        assert_eq!(
            app_status_badge("config error: invalid URL", false).0,
            "Needs attention"
        );
        assert_eq!(app_status_badge("ready", false).0, "Ready");
    }

    #[test]
    fn engagement_options_carry_policy_budgets() {
        let config: AppConfig = toml::from_str(crate::config::POLICY_CONFIG).expect("parse config");
        let options = engagement_options(&config, ModeChoice::FullAuto);
        assert_eq!(options.mode, Mode::FullAuto);
        assert_eq!(options.max_steps, 11);
        assert_eq!(options.max_tool_calls, 22);
        assert_eq!(options.max_network_calls, 33);
        assert_eq!(options.requests_per_minute, 44);
        assert_eq!(options.max_estimated_tokens, 55);
    }
}
