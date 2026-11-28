//! quark-bridge —— headless stdio JSON-RPC bridge.
//!
//! 把原 Tauri 内核（quark-core / quark-transfer / quark-agent / hub）包装成一个
//! 不依赖任何 GUI 的独立进程，通过 stdin/stdout 逐行 JSON 与 Electron 外壳通信。
//!
//! 协议（每行一个 JSON 对象）：
//!   Electron -> Rust  请求: {"id":N,"method":"fs.list","params":{...}}
//!   Electron -> Rust  宿主结果: {"id":M,"hostResult":<value>} / {"id":M,"hostError":{"code","message"}}
//!   Rust -> Electron  响应: {"id":N,"ok":true,"value":...} / {"id":N,"ok":false,"error":{...}}
//!   Rust -> Electron  事件: {"event":"qk:toast","payload":...}
//!   Rust -> Electron  宿主请求: {"id":M,"host":"dialog.pickFiles","params":{...}}
//!
//! 所有日志走 stderr，stdout 只承载协议，避免污染。

use quark_agent::host::ToolHost;
use quark_agent::runtime::AgentRuntime;
use quark_core::hub::{HubClient, HubConfig};
use quark_core::{Core, Error, Result};
use quark_transfer::TransferManager;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Duration;

#[derive(Clone)]
struct State {
    core: Core,
    transfers: TransferManager,
    agent: Arc<AgentRuntime>,
    hub: HubClient,
    logging_out: Arc<AtomicBool>,
    account_control: Arc<tokio::sync::Mutex<()>>,
    _profile_lock: Arc<std::fs::File>,
}

/// 宿主调用等待表：host id -> oneshot sender
type HostWaiters = Arc<Mutex<HashMap<u64, oneshot::Sender<std::result::Result<Value, Error>>>>>;

#[derive(Clone)]
struct Bus {
    out: mpsc::UnboundedSender<String>,
    hosts: HostWaiters,
    host_id: Arc<AtomicU64>,
}

impl Bus {
    fn emit(&self, event: &str, payload: &Value) {
        let line = json!({ "event": event, "payload": payload }).to_string();
        let _ = self.out.send(line);
    }
    fn respond(&self, id: u64, result: Result<Value>) {
        let line = match result {
            Ok(value) => json!({ "id": id, "ok": true, "value": value }).to_string(),
            Err(err) => json!({ "id": id, "ok": false, "error": err }).to_string(),
        };
        let _ = self.out.send(line);
    }
    /// 请求 Electron 外壳执行原生操作，并等待其回传结果。
    async fn host(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.host_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = oneshot::channel();
        self.hosts.lock().unwrap().insert(id, tx);
        let req = json!({ "id": id, "host": method, "params": params }).to_string();
        if self.out.send(req).is_err() {
            self.hosts.lock().unwrap().remove(&id);
            return Err(Error::new("BRIDGE_CLOSED", "宿主通道已关闭"));
        }
        match rx.await {
            Ok(result) => result,
            Err(_) => Err(Error::new("BRIDGE_CLOSED", "宿主未返回结果")),
        }
    }
}

fn shell_error(e: impl std::fmt::Display) -> Error {
    Error::new("SYSTEM", e.to_string())
}

/// 处理一个 qk_call 分发（原 main.rs::qk_call_inner 的 headless 版本）
async fn qk_call(state: &State, bus: &Bus, method: &str, params: Value) -> Result<Value> {
    if method == "app.info" {
        return Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "runtime": "Electron 26 + Rust bridge",
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        }));
    }
    if method == "app.quit" {
        let _ = bus.host("app.quit", Value::Null).await;
        return Ok(Value::Null);
    }

    // hub.* 可选作者服务器
    if method.starts_with("hub.") {
        let ver = env!("CARGO_PKG_VERSION");
        return match method {
            "hub.config" => Ok(state.hub.config_info(ver)),
            "hub.setOptIn" => {
                let opt_in = params["optIn"].as_bool().unwrap_or(false);
                state.hub.set_opt_in(opt_in, ver)
            }
            "hub.checkUpdate" => state.hub.check_update(ver).await,
            "hub.downloadUpdate" => {
                let bus2 = bus.clone();
                state
                    .hub
                    .download_update(
                        ver,
                        params["assetKey"].as_str(),
                        params["localDir"].as_str(),
                        move |prog| bus2.emit("qk:update-progress", &prog),
                    )
                    .await
            }
            "hub.sendTelemetry" => state.hub.send_telemetry(ver, params).await,
            "hub.flushTelemetry" => state.hub.flush_transfer_telemetry(ver).await,
            "hub.submitFeedback" => state.hub.submit_feedback(ver, params).await,
            "hub.listFeedback" => state.hub.list_feedback().await,
            "hub.replyFeedback" => state.hub.reply_feedback(params).await,
            "hub.logPreview" => Ok(json!({ "logs": state.hub.log_preview() })),
            "hub.recordEvent" => {
                state.hub.record_event_rich(
                    params["level"].as_str().unwrap_or("info"),
                    params["category"].as_str().unwrap_or("ui"),
                    params["code"].as_str(),
                    params["msg"].as_str().unwrap_or(""),
                    params["httpStatus"].as_u64().and_then(|n| u16::try_from(n).ok()),
                    params["bizCode"].as_i64(),
                    params["durationMs"].as_u64(),
                    params.get("meta").cloned(),
                );
                Ok(json!({ "ok": true }))
            }
            _ => Err(Error::new("INVALID_ARG", "未知服务接口")),
        };
    }

    // 原生系统操作全部委托 Electron 外壳
    if method.starts_with("dialog.") {
        return bus.host(method, params).await;
    }
    if method == "transfer.openItem" {
        let id = params["id"].as_str().unwrap_or_default();
        let task = state.transfers.task_status(id)?;
        let local_path = task["localPath"].as_str().filter(|s| !s.is_empty()).map(PathBuf::from);
        let local_dir = task["localDir"].as_str().filter(|s| !s.is_empty()).map(PathBuf::from);
        let path = match (local_path, local_dir) {
            (Some(p), _) if p.exists() => p,
            (_, Some(d)) if d.exists() => d,
            (Some(p), _) => p,
            (None, Some(d)) => d,
            (None, None) => return Err(Error::new("NOT_FOUND", "本地路径不存在")),
        };
        return bus
            .host("dialog.showInFolder", json!({ "path": path.to_string_lossy() }))
            .await;
    }

    // 登录：Electron 侧编排扫码窗口并抓取 cookie，回调 auth.submitCookies 完成校验
    if method == "auth.login" {
        return bus.host("auth.login", params).await;
    }

    let logout_guard = if method == "auth.logout" {
        state.logging_out.store(true, Ordering::SeqCst);
        let _account = state.account_control.lock().await;
        state.transfers.pause_all().await?;
        Some(LogoutGuard(state.logging_out.clone()))
    } else {
        None
    };

    let ai_beta_patched = method == "settings.set" && params.get("aiBetaEnabled").is_some();
    let result = if method.starts_with("agent.") || method.starts_with("chat.") {
        let bus_ev = bus.clone();
        let event: quark_agent::chat::EventCallback = Arc::new(move |ev: Value| {
            bus_ev.emit("qk:chat-event", &ev);
        });
        state
            .agent
            .handle(method, params, Some(event))
            .await
            .map_err(|e| {
                let code_out = e.raw_code.clone().unwrap_or_else(|| e.code.as_str().to_string());
                let mut message = e.message.clone();
                if let Some(h) = &e.hint {
                    message.push_str("（提示：");
                    message.push_str(h);
                    message.push('）');
                }
                if let Some(u) = &e.upstream_message {
                    message.push_str(&format!("（上游：{u}）"));
                }
                Error::new(code_out, message)
            })
    } else if method.starts_with("transfer.") {
        state.transfers.call(method, params).await
    } else if method == "auth.submitCookies" {
        submit_cookies(state, bus, params).await
    } else {
        state.core.call(method, params).await
    };
    drop(logout_guard);

    if method == "auth.logout" && result.is_ok() {
        state.agent.reset_for_account_change();
        state.transfers.notify_change();
    }
    if method == "settings.set" {
        if let Ok(ref saved) = result {
            state.transfers.notify_scheduler();
            if ai_beta_patched
                && saved.get("aiBetaEnabled").and_then(|v| v.as_bool()) == Some(true)
            {
                state.agent.boot().await;
            } else if ai_beta_patched {
                state.agent.suspend_gateway().await;
            }
        }
    }
    if method.starts_with("auth.") || result.as_ref().err().is_some_and(|e| e.code == "NEED_LOGIN") {
        if let Ok(auth) = state.core.call("auth.status", Value::Null).await {
            bus.emit("qk:auth-changed", &auth);
        }
    }
    result
}

/// Electron 抓到 cookie 后调用：替换会话并校验，语义对齐原 main.rs::login 的成功分支
async fn submit_cookies(state: &State, bus: &Bus, params: Value) -> Result<Value> {
    let cookies = match params.get("cookies") {
        Some(Value::Array(a)) => Value::Array(a.clone()),
        _ => return Err(Error::new("INVALID_ARG", "缺少 cookies 数组")),
    };
    let header = Core::cookies_for_api(cookies.clone())?;
    if header.is_empty() {
        return Err(Error::new("NEED_LOGIN", "Cookie 无效，请重新扫码"));
    }
    state.transfers.pause_all().await?;
    state.core.replace_cookies(cookies)?;
    state.agent.reset_for_account_change();
    state.core.call("auth.verify", Value::Null).await?;
    let _ = state.core.call("auth.getUserInfo", Value::Null).await;
    let auth = state.core.call("auth.status", Value::Null).await?;
    bus.emit("qk:auth-changed", &auth);
    Ok(auth)
}

struct LogoutGuard(Arc<AtomicBool>);
impl Drop for LogoutGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn profile_dir() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("QK_PROFILE_DIR") {
        return Ok(PathBuf::from(p));
    }
    // Electron 主进程总会设置；此处兜底供独立测试使用
    let base = directories_fallback();
    Ok(base.join("cn.quarkdrive.lite.tauri"))
}

fn directories_fallback() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join("Library/Application Support");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata);
        }
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg);
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".local/share");
        }
    }
    PathBuf::from(".")
}

fn build_state() -> Result<State> {
    let profile = profile_dir()?;
    if let Ok(meta) = std::fs::symlink_metadata(&profile) {
        if !meta.file_type().is_dir() {
            return Err(Error::new("STORAGE", "资料目录必须为普通目录"));
        }
    }
    std::fs::create_dir_all(&profile).map_err(shell_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o700))
            .map_err(shell_error)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let profile_lock = opts.open(profile.join("app.lock")).map_err(shell_error)?;
    fs2::FileExt::try_lock_exclusive(&profile_lock)
        .map_err(|_| Error::new("CONFLICT", "此资料目录已有客户端正在运行"))?;
    // 写入当前 PID，供 Electron 启动时判断锁是否为本次会话残留（进程已死则清理）
    {
        let pid = std::process::id();
        let _ = std::fs::write(profile.join("app.lock.pid"), pid.to_string());
    }

    let core = Core::open(profile.clone())?;
    let transfers = TransferManager::open(core.clone())?;
    let hub = HubClient::new(core.clone(), HubConfig::from_env_or_default())?;
    {
        let hub_obs = hub.clone();
        transfers.set_observer(Arc::new(move |sample| {
            hub_obs.record_transfer_sample(sample);
        }));
        let hub_flusher = hub.clone();
        tokio::spawn(async move {
            hub_flusher
                .run_telemetry_flusher_loop(env!("CARGO_PKG_VERSION"))
                .await;
        });
    }
    let host = ToolHost::new(core.clone(), transfers.clone());
    let generation_core = core.clone();
    let agent = AgentRuntime::new(
        profile.clone(),
        host,
        Arc::new(move || generation_core.session_generation()),
    )
    .map_err(|e| Error::new(e.code.as_str(), e.message))?;

    let ai_beta_on = core
        .settings()
        .get("aiBetaEnabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let agent_boot = agent.clone();
    if ai_beta_on {
        tokio::spawn(async move {
            agent_boot.boot().await;
        });
    }

    Ok(State {
        core,
        transfers,
        agent,
        hub,
        logging_out: Arc::new(AtomicBool::new(false)),
        account_control: Arc::new(tokio::sync::Mutex::new(())),
        _profile_lock: Arc::new(profile_lock),
    })
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("[quark-bridge] fatal: {} ({})", e.message, e.code);
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let state = match build_state() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[quark-bridge] init failed: {} ({})", e.message, e.code);
            return Err(e);
        }
    };
    eprintln!("[quark-bridge] ready, profile={:?}", profile_dir()?);

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<InMsg>();

    // stdout writer（独占写锁，保证每一行原子写出）
    let writer = tokio::task::spawn_blocking(move || {
        let stdout = io::stdout();
        let mut lock = stdout.lock();
        while let Some(line) = out_rx.blocking_recv() {
            if lock.write_all(line.as_bytes()).is_err() || lock.write_all(b"\n").is_err() {
                break;
            }
            if lock.flush().is_err() {
                break;
            }
        }
    });

    // stdin reader（阻塞读，逐行解析后投递）
    let reader_tx = in_tx.clone();
    tokio::task::spawn_blocking(move || {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let mut buf = String::new();
        loop {
            buf.clear();
            match lock.read_line(&mut buf) {
                Ok(0) => {
                    let _ = reader_tx.send(InMsg::Eof);
                    break;
                }
                Ok(_) => {
                    let trimmed = buf.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(v) => {
                            if let Some(id) = v.get("id").and_then(|x| x.as_u64()) {
                                if let Some(result) = v.get("hostResult") {
                                    let _ = reader_tx.send(InMsg::HostResult(id, Ok(result.clone())));
                                } else if let Some(err) = v.get("hostError") {
                                    let code = err["code"].as_str().unwrap_or("HOST_ERROR");
                                    let message = err["message"].as_str().unwrap_or("宿主操作失败");
                                    let _ = reader_tx.send(InMsg::HostResult(
                                        id,
                                        Err(Error::new(code, message)),
                                    ));
                                } else if let Some(method) = v.get("method").and_then(|x| x.as_str()) {
                                    let params = v.get("params").cloned().unwrap_or(Value::Null);
                                    let _ = reader_tx.send(InMsg::Call(id, method.to_string(), params));
                                }
                            }
                        }
                        Err(err) => eprintln!("[quark-bridge] bad JSON line: {err}"),
                    }
                }
                Err(err) => {
                    eprintln!("[quark-bridge] stdin error: {err}");
                    let _ = reader_tx.send(InMsg::Eof);
                    break;
                }
            }
        }
    });
    drop(in_tx);

    let hosts: HostWaiters = Arc::new(Mutex::new(HashMap::new()));
    let bus = Bus {
        out: out_tx.clone(),
        hosts: hosts.clone(),
        host_id: Arc::new(AtomicU64::new(0)),
    };

    // 传输进度事件循环（对齐原 main.rs 的 qk:transfer-update 推送）
    let bus_t = bus.clone();
    let transfers_t = state.transfers.clone();
    tokio::spawn(async move {
        let mut last_rev = transfers_t.revision();
        let mut last_emit = tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(tokio::time::Instant::now);
        loop {
            let next_rev = transfers_t.wait_change(last_rev).await;
            let elapsed = last_emit.elapsed();
            if elapsed < Duration::from_millis(150) {
                tokio::time::sleep(Duration::from_millis(150) - elapsed).await;
            }
            last_rev = transfers_t.revision().max(next_rev);
            let tasks = transfers_t.snapshot();
            bus_t.emit("qk:transfer-update", &tasks);
            last_emit = tokio::time::Instant::now();
        }
    });

    // 主分发循环
    while let Some(msg) = in_rx.recv().await {
        match msg {
            InMsg::Call(id, method, params) => {
                let st = state.clone();
                let b = bus.clone();
                tokio::spawn(async move {
                    let result = qk_call(&st, &b, &method, params).await;
                    b.respond(id, result);
                });
            }
            InMsg::HostResult(id, result) => {
                if let Some(tx) = hosts.lock().unwrap().remove(&id) {
                    let _ = tx.send(result);
                }
            }
            InMsg::Eof => break,
        }
    }

    // 优雅关闭：暂停传输、停网关
    let _ = tokio::time::timeout(Duration::from_secs(8), state.transfers.pause_all()).await;
    if state.hub.is_opted_in() && state.hub.pending_sample_count() > 0 {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            state.hub.flush_transfer_telemetry(env!("CARGO_PKG_VERSION")),
        )
        .await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), state.agent.gateway.stop()).await;
    drop(bus.out);
    let _ = writer.await;
    eprintln!("[quark-bridge] exited cleanly");
    Ok(())
}

enum InMsg {
    Call(u64, String, Value),
    HostResult(u64, std::result::Result<Value, Error>),
    Eof,
}
