//! Tool registry + dispatch. Every call arrives here from the broker after
//! policy has allowed it. Specs carry base risk, whether reading taints the
//! task (private data), and whether results are external (fenced) content.
pub mod apps;
pub mod browser;
pub mod desktop;
pub mod sys;

use crate::policy::Risk;
use serde_json::{json, Value};
use std::sync::Arc;

/// `image` = (mime type, base64 data).
pub struct ToolOut { pub text: String, pub image: Option<(String, String)>, pub external: bool }
impl ToolOut {
    pub fn text(t: impl Into<String>) -> Self { ToolOut { text: t.into(), image: None, external: false } }
    pub fn ext(t: impl Into<String>) -> Self { ToolOut { text: t.into(), image: None, external: true } }
    pub fn json(v: Value) -> Self { Self::text(serde_json::to_string_pretty(&v).unwrap_or_default()) }
}

pub struct Spec { pub name: &'static str, pub ns: &'static str, pub risk: Risk, pub taints: bool, pub desc: &'static str, pub schema: Value }

/// Shared context the broker hands to tools.
#[allow(dead_code)] // store is reserved for tools that read agent state
pub struct Ctx {
    pub cfg: crate::config::Config,
    pub store: Arc<crate::store::Store>,
    pub http: reqwest::Client,
    pub http_no_redirect: reqwest::Client,
    /// for http_request: public internet only, also after redirects
    pub web: reqwest::Client,
    pub web_no_redirect: reqwest::Client,
    pub browser: browser::Browser,
    pub jobs: sys::Jobs,
}

fn obj(props: Value, req: &[&str]) -> Value { json!({"type": "object", "properties": props, "required": req}) }
const SCREEN: &str = "Which desktop: 'agent' (your own computer, default) or 'user' (the human's screen).";

pub fn specs() -> Vec<Spec> {
    use Risk::*;
    let s = |d: &str| json!({"type": "string", "description": d});
    let i = |d: &str| json!({"type": "integer", "description": d});
    let b = |d: &str| json!({"type": "boolean", "description": d});
    let screen = json!({"type": "string", "enum": ["agent", "user"], "description": SCREEN});
    vec![
        // ---- core
        Spec { name: "shell", ns: "core", risk: Act, taints: false,
            desc: "Run a bash command. It has NO network (no internet, no local servers) unless network=true. Runs as the agent user unless run_as is 'root' or 'user'. Commands longer than yield_s keep running in the background and return a job id; use `job` to read them.",
            schema: obj(json!({"command": s("bash command"), "run_as": {"type": "string", "enum": ["agent", "root", "user"]},
                "network": b("give this command network access; set it for downloads, installs, git, curl or servers"), "cwd": s("working directory"), "yield_s": i("seconds to wait before backgrounding (default 10)"),
                "timeout_s": i("hard limit, default 1800")}), &["command"]) },
        Spec { name: "job", ns: "core", risk: Read, taints: false, desc: "Read the status and output of a background shell job.",
            schema: obj(json!({"id": s("job id"), "kill": b("stop the job")}), &["id"]) },
        Spec { name: "read_file", ns: "core", risk: Read, taints: true, desc: "Read a text file (or a line range).",
            schema: obj(json!({"path": s("absolute path"), "offset": i("first line, 1-based"), "limit": i("max lines"), "run_as": {"type": "string", "enum": ["agent", "root", "user"], "description": "whose permissions to use (default agent; root/user need approval)"}}), &["path"]) },
        Spec { name: "write_file", ns: "core", risk: Act, taints: false, desc: "Create or overwrite a file (append=true to append).",
            schema: obj(json!({"path": s("absolute path"), "content": s("text"), "append": b("append instead of overwrite"), "run_as": {"type": "string", "enum": ["agent", "root", "user"], "description": "whose permissions to use (default agent; root/user need approval)"}}), &["path", "content"]) },
        Spec { name: "list_dir", ns: "core", risk: Read, taints: false, desc: "List a directory.",
            schema: obj(json!({"path": s("absolute path"), "run_as": {"type": "string", "enum": ["agent", "root", "user"], "description": "whose permissions to use (default agent; root/user need approval)"}}), &["path"]) },
        Spec { name: "find_files", ns: "core", risk: Read, taints: false, desc: "Find files by name glob under a folder, optionally containing text.",
            schema: obj(json!({"root": s("absolute folder"), "name": s("glob like *.pdf"), "contains": s("text inside"), "run_as": {"type": "string", "enum": ["agent", "root", "user"], "description": "whose permissions to use (default agent; root/user need approval)"}}), &["root"]) },
        Spec { name: "system_info", ns: "core", risk: Read, taints: false, desc: "OS, uptime, CPU temp/throttling, memory, disk, IPs, logged-in sessions.", schema: obj(json!({}), &[]) },
        Spec { name: "notify", ns: "core", risk: Read, taints: false, desc: "Show a desktop notification to the human.",
            schema: obj(json!({"title": s("title"), "body": s("body")}), &["title"]) },
        Spec { name: "http_request", ns: "core", risk: Act, taints: false, desc: "HTTP request (no browser). GET is read-only. Use {{secret:NAME}} for credentials.",
            schema: obj(json!({"url": s("URL"), "method": s("GET/POST/..."), "headers": {"type": "object"}, "body": s("request body")}), &["url"]) },
        Spec { name: "connector", ns: "core", risk: Danger, taints: true, desc: "Call a connected service or account (email, Slack, GitHub, Notion, ...). Use the connectors tool first: only its documented methods and params exist. Sends usually need the human's OK.",
            schema: obj(json!({"service": s("connector id"), "method": s("documented method name"), "params": {"type": "object"}}), &["service", "method"]) },
        // ---- desktop
        Spec { name: "screenshot", ns: "pixels", risk: Read, taints: true, desc: "Screenshot a desktop (optionally a region 'x,y wxh').",
            schema: obj(json!({"screen": screen, "region": s("x,y wxh")}), &[]) },
        Spec { name: "list_windows", ns: "desktop", risk: Read, taints: false, desc: "List open windows (app id, title, state).",
            schema: obj(json!({"screen": screen}), &[]) },
        Spec { name: "window", ns: "desktop", risk: Act, taints: false, desc: "Focus/close/maximize/minimize/fullscreen windows matching app_id or title.",
            schema: obj(json!({"screen": screen, "action": {"type": "string", "enum": ["focus", "close", "maximize", "minimize", "fullscreen"]},
                "app_id": s("app id match"), "title": s("title match")}), &["action"]) },
        Spec { name: "list_apps", ns: "desktop", risk: Read, taints: false, desc: "Installed desktop applications.", schema: obj(json!({"filter": s("text filter")}), &[]) },
        Spec { name: "launch_app", ns: "desktop", risk: Act, taints: false, desc: "Open an application by desktop id or command.",
            schema: obj(json!({"screen": screen, "app": s("desktop id (e.g. org.gnome.Calculator) or command"), "args": {"type": "array", "items": {"type": "string"}}}), &["app"]) },
        Spec { name: "type_text", ns: "pixels", risk: Act, taints: false, desc: "Type text into the focused window.",
            schema: obj(json!({"screen": screen, "text": s("text")}), &["text"]) },
        Spec { name: "press_keys", ns: "pixels", risk: Act, taints: false, desc: "Press a key combo like 'ctrl+s', 'alt+tab', 'Return'.",
            schema: obj(json!({"screen": screen, "keys": s("combo")}), &["keys"]) },
        Spec { name: "mouse", ns: "pixels", risk: Act, taints: false, desc: "Move/click/scroll the pointer at absolute pixel x,y.",
            schema: obj(json!({"screen": screen, "action": {"type": "string", "enum": ["move", "click", "double", "right", "scroll_up", "scroll_down"]},
                "x": i("x"), "y": i("y")}), &["action"]) },
        Spec { name: "ui_tree", ns: "desktop", risk: Read, taints: true, desc: "Accessibility tree of an app's windows (roles, names, states, actions, paths). Prefer this over screenshots.",
            schema: obj(json!({"screen": screen, "app": s("application name filter"), "max": i("max nodes, default 400")}), &[]) },
        Spec { name: "ui_act", ns: "desktop", risk: Act, taints: false, desc: "Do an accessibility action (e.g. 'click') or set text on a node path from ui_tree.",
            schema: obj(json!({"screen": screen, "path": s("node path"), "action": s("action name"), "text": s("text to set")}), &["path"]) },
        Spec { name: "clipboard", ns: "desktop", risk: Act, taints: true, desc: "Get or set the clipboard.",
            schema: obj(json!({"screen": screen, "action": {"type": "string", "enum": ["get", "set"]}, "text": s("text for set")}), &["action"]) },
        // ---- browser (used by the browser agent only)
        Spec { name: "browser_open", ns: "browser", risk: Read, taints: false, desc: "Open a URL in the agent's own browser (new tab unless tab given). Returns a page snapshot.",
            schema: obj(json!({"url": s("URL"), "tab": s("tab id to reuse")}), &["url"]) },
        Spec { name: "browser_snapshot", ns: "browser", risk: Read, taints: false, desc: "Page text plus numbered interactive elements [ref]. Refresh after every action.",
            schema: obj(json!({"tab": s("tab id")}), &[]) },
        Spec { name: "browser_click", ns: "browser", risk: Act, taints: false, desc: "Click element by ref from the latest snapshot.",
            schema: obj(json!({"tab": s("tab id"), "ref": i("element ref"), "label": s("visible label (for the audit/approval card)")}), &["tab", "ref"]) },
        Spec { name: "browser_type", ns: "browser", risk: Act, taints: false, desc: "Type into an element by ref. Use {{secret:NAME}} for saved logins. submit=true presses Enter.",
            schema: obj(json!({"tab": s("tab id"), "ref": i("element ref"), "text": s("text"), "submit": b("press Enter after")}), &["tab", "ref", "text"]) },
        Spec { name: "browser_press", ns: "browser", risk: Act, taints: false, desc: "Press a key in the page (Enter, Tab, Escape, ArrowDown, PageDown...).",
            schema: obj(json!({"tab": s("tab id"), "key": s("key")}), &["tab", "key"]) },
        Spec { name: "browser_screenshot", ns: "browser", risk: Read, taints: false, desc: "Screenshot the page.", schema: obj(json!({"tab": s("tab id")}), &[]) },
        Spec { name: "browser_tabs", ns: "browser", risk: Read, taints: false, desc: "List tabs, or close one.",
            schema: obj(json!({"close": s("tab id to close")}), &[]) },
        Spec { name: "browser_back", ns: "browser", risk: Read, taints: false, desc: "Go back in the tab's history.", schema: obj(json!({"tab": s("tab id")}), &["tab"]) },
        // ---- admin
        Spec { name: "processes", ns: "admin", risk: Read, taints: false, desc: "List processes (top by CPU), optional filter.", schema: obj(json!({"filter": s("name filter")}), &[]) },
        Spec { name: "kill_process", ns: "admin", risk: Act, taints: false, desc: "Signal a process.", schema: obj(json!({"pid": i("pid"), "signal": s("TERM/KILL")}), &["pid"]) },
        Spec { name: "app", ns: "core", risk: Danger, taints: false, schema: apps::schema(),
            desc: "Keep a program running for good: a Discord or Slack bot, a relay, a watcher. It runs as its own user from a copy of your folder, restarts by itself, survives reboots, and gets secrets in its environment that you never see. 'start' copies the folder again and is approved by the human; its saved files belong in $DATA_DIR. Test the code first without the secret." },
        Spec { name: "service", ns: "admin", risk: Act, taints: false, desc: "systemd unit: status|logs|start|restart|stop|enable|disable.",
            schema: obj(json!({"name": s("unit"), "action": {"type": "string", "enum": ["status", "logs", "start", "restart", "stop", "enable", "disable"]}, "user": b("user unit of the human")}), &["name", "action"]) },
        Spec { name: "packages", ns: "admin", risk: Act, taints: false, desc: "apt: search|show|list_installed|install|remove|upgrade.",
            schema: obj(json!({"action": {"type": "string", "enum": ["search", "show", "list_installed", "install", "remove", "upgrade"]}, "names": {"type": "array", "items": {"type": "string"}}}), &["action"]) },
        Spec { name: "network", ns: "admin", risk: Act, taints: false, desc: "NetworkManager: status|wifi_list|wifi_connect|wifi_off|wifi_on.",
            schema: obj(json!({"action": {"type": "string", "enum": ["status", "wifi_list", "wifi_connect", "wifi_off", "wifi_on"]}, "ssid": s("ssid"), "password": s("use {{secret:NAME}}")}), &["action"]) },
        Spec { name: "audio", ns: "admin", risk: Act, taints: false, desc: "PipeWire: status|volume (0-150)|mute|unmute|play (file).",
            schema: obj(json!({"action": {"type": "string", "enum": ["status", "volume", "mute", "unmute", "play"]}, "value": i("volume %"), "file": s("audio file")}), &["action"]) },
        Spec { name: "power", ns: "admin", risk: Danger, taints: false, desc: "reboot|shutdown|suspend the Pi.",
            schema: obj(json!({"action": {"type": "string", "enum": ["reboot", "shutdown", "suspend"]}}), &["action"]) },
        Spec { name: "pi_hardware", ns: "admin", risk: Act, taints: false, desc: "Raspberry Pi: temp|throttled|gpio_get|gpio_set|camera_photo.",
            schema: obj(json!({"action": {"type": "string", "enum": ["temp", "throttled", "gpio_get", "gpio_set", "camera_photo"]}, "pin": i("BCM pin"), "value": i("0/1")}), &["action"]) },
    ]
}

pub fn spec(name: &str) -> Option<Spec> { specs().into_iter().find(|s| s.name == name) }

/// Argument-dependent risk refinement (shell text is refined by the policy engine).
pub fn risk_for(sp: &Spec, a: &Value) -> Risk {
    let act = a["action"].as_str().unwrap_or("");
    // Acting with root's or the human's permissions, or on the human's own
    // screen (where approval UIs live), always needs a human yes.
    if matches!(a["run_as"].as_str(), Some("root") | Some("user")) { return Risk::Danger; }
    let base = risk_inner(sp, a, act);
    if a["screen"] == "user" && base == Risk::Act { return Risk::Danger; }
    base
}

fn risk_inner(sp: &Spec, a: &Value, act: &str) -> Risk {
    match sp.name {
        "http_request" if a["method"].as_str().unwrap_or("GET").eq_ignore_ascii_case("GET") && a.get("body").is_none() => Risk::Read,
        "app" if apps::risk_is_read(a) => Risk::Read,
        // stopping a job changes something; reading one does not
        "job" if a["kill"] == true => Risk::Act,
        "service" if matches!(act, "status" | "logs") => Risk::Read,
        "service" if matches!(act, "stop" | "disable" | "enable") => Risk::Danger,
        "kill_process" => {
            // killing the agent's own processes is fine; anything else asks
            let pid = a["pid"].as_i64().unwrap_or(0);
            let agent_uid = crate::config::lookup_user("agent").map(|u| u.0);
            let owner = std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| s.lines()
                .find(|l| l.starts_with("Uid:")).and_then(|l| l.split_whitespace().nth(1).and_then(|x| x.parse::<u32>().ok())));
            if pid > 1 && owner.is_some() && owner == agent_uid { Risk::Act } else { Risk::Danger }
        }
        "packages" if matches!(act, "search" | "show" | "list_installed") => Risk::Read,
        "packages" if act == "remove" => Risk::Danger,
        "network" if act == "status" || act == "wifi_list" => Risk::Read,
        "network" if act == "wifi_off" => Risk::Danger,
        "audio" if act == "status" => Risk::Read,
        "pi_hardware" if act != "gpio_set" => Risk::Read,
        "clipboard" if act == "get" => Risk::Read,
        _ => sp.risk,
    }
}

pub fn private_path(p: &str) -> bool {
    p.starts_with("/home/") || p.starts_with("/root") || p.contains("/.ssh") || p.contains("/.config")
}

pub async fn execute(ctx: &Ctx, name: &str, a: &Value) -> anyhow::Result<ToolOut> {
    match name {
        "shell" => sys::shell(ctx, a).await,
        "job" => sys::job(ctx, a).await,
        "read_file" => sys::read_file(ctx, a).await,
        "write_file" => sys::write_file(ctx, a).await,
        "list_dir" => sys::list_dir(ctx, a).await,
        "find_files" => sys::find_files(ctx, a).await,
        "system_info" => sys::system_info(ctx).await,
        "notify" => desktop::notify(ctx, a).await,
        // built-in connectors arrive here already translated to an http_request by the broker
        "http_request" | "connector" => sys::http_request(ctx, a).await,
        "processes" => sys::processes(a).await,
        "kill_process" => sys::kill_process(a).await,
        "app" => apps::app(ctx, a).await,
        "service" => sys::service(ctx, a).await,
        "packages" => sys::packages(a).await,
        "network" => sys::network(a).await,
        "audio" => sys::audio(ctx, a).await,
        "power" => sys::power(a).await,
        "pi_hardware" => sys::pi_hardware(ctx, a).await,
        "screenshot" => desktop::screenshot(ctx, a).await,
        "list_windows" => desktop::list_windows(ctx, a).await,
        "window" => desktop::window(ctx, a).await,
        "list_apps" => desktop::list_apps(a).await,
        "launch_app" => desktop::launch_app(ctx, a).await,
        "type_text" => desktop::type_text(ctx, a).await,
        "press_keys" => desktop::press_keys(ctx, a).await,
        "mouse" => desktop::mouse(ctx, a).await,
        "ui_tree" => desktop::ui_tree(ctx, a).await,
        "ui_act" => desktop::ui_act(ctx, a).await,
        "clipboard" => desktop::clipboard(ctx, a).await,
        n if n.starts_with("browser_") => ctx.browser.call(ctx, n, a).await,
        _ => anyhow::bail!("unknown tool {name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn elevated_and_user_screen_need_approval() {
        let sh = spec("shell").unwrap();
        assert_eq!(risk_for(&sh, &json!({"command": "ls", "run_as": "root"})), Risk::Danger);
        assert_eq!(risk_for(&sh, &json!({"command": "ls", "run_as": "user"})), Risk::Danger);
        assert_eq!(risk_for(&sh, &json!({"command": "ls"})), Risk::Act);
        let rf = spec("read_file").unwrap();
        assert_eq!(risk_for(&rf, &json!({"path": "/etc/hosts", "run_as": "root"})), Risk::Danger);
        assert_eq!(risk_for(&rf, &json!({"path": "/etc/hosts"})), Risk::Read);
        let ua = spec("ui_act").unwrap();
        assert_eq!(risk_for(&ua, &json!({"path": "0/1", "screen": "user"})), Risk::Danger);
        assert_eq!(risk_for(&ua, &json!({"path": "0/1"})), Risk::Act);
        let kp = spec("kill_process").unwrap();
        assert_eq!(risk_for(&kp, &json!({"pid": -1})), Risk::Danger);
        assert_eq!(risk_for(&spec("service").unwrap(), &json!({"name": "x", "action": "enable"})), Risk::Danger);
    }
}
