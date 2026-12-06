//! Desktop control on labwc/Wayland. Two desktops:
//!   agent - the agent's own headless labwc session (watch/take over via VNC)
//!   user  - the human's real session
//! Tools: grim (screenshot), lswt + wlrctl (windows, pointer), wtype (keys),
//! wl-clipboard, gtk-launch, notify-send, AT-SPI helper (a11y.py).
use super::sys::{run, user_cmd};
use super::{Ctx, ToolOut};
use anyhow::{bail, Context};
use base64::Engine;
use serde_json::{json, Value};
use std::time::Duration;

fn who(a: &Value) -> &str { if a["screen"] == "user" { "user" } else { "agent" } }
const T: Duration = Duration::from_secs(30);

pub async fn screenshot(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let region = a["region"].as_str().unwrap_or("");
    let capture = |args: &[&str]| {
        let mut cmd = user_cmd(ctx, who(a), "grim", args);
        if !region.is_empty() { cmd.args(["-g", region]); }
        cmd.arg("-").output()
    };
    let mut mime = "image/jpeg";
    let mut o = tokio::time::timeout(T, capture(&["-t", "jpeg", "-q", "75"])).await.context("grim timed out")??;
    if !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("jpeg support disabled") {
        mime = "image/png";
        o = tokio::time::timeout(T, capture(&["-t", "png"])).await.context("grim timed out")??;
    }
    if !o.status.success() { bail!("grim failed: {}", String::from_utf8_lossy(&o.stderr)); }
    let b64 = base64::engine::general_purpose::STANDARD.encode(&o.stdout);
    Ok(ToolOut { text: format!("screenshot of the {} desktop ({} KB)", who(a), o.stdout.len() / 1024),
                 image: Some((mime.into(), b64)), external: true })
}

pub async fn list_windows(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let (code, out) = run(user_cmd(ctx, who(a), "lswt", &["-j"]), T).await?;
    if code == 0 { return Ok(ToolOut::ext(out)); }
    let (_, out) = run(user_cmd(ctx, who(a), "lswt", &[]), T).await?;
    Ok(ToolOut::ext(out))
}

pub async fn window(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let action = a["action"].as_str().context("action")?;
    if !matches!(action, "focus" | "close" | "maximize" | "minimize" | "fullscreen") { bail!("bad action"); }
    let mut m = vec![];
    if let Some(x) = a["app_id"].as_str() { m.push(format!("app_id:{x}")); }
    if let Some(x) = a["title"].as_str() { m.push(format!("title:{x}")); }
    if m.is_empty() { bail!("give app_id or title"); }
    let mut args = vec!["toplevel", action];
    args.extend(m.iter().map(|s| s.as_str()));
    let (code, out) = run(user_cmd(ctx, who(a), "wlrctl", &args), T).await?;
    Ok(ToolOut::text(if code == 0 { format!("{action}: ok") } else { format!("{action} failed (exit {code}): {out}") }))
}

/// The system file of an app installed for the desktop (a .desktop entry), as opposed to a script or a
/// program path. Only the system folders count: an entry the agent wrote into its own home is not an app.
pub fn installed_app_path(app: &str) -> Option<String> {
    let id = app.trim_end_matches(".desktop");
    if id.is_empty() || id.contains('/') || id.starts_with('.') { return None; }
    desktop_dirs().iter().map(|d| format!("{d}/{id}.desktop")).find(|p| std::path::Path::new(p).is_file())
}
pub fn is_installed_app(app: &str) -> bool { installed_app_path(app).is_some() }
fn desktop_dirs() -> Vec<String> {
    // tests see one installed app, chromium, whatever this machine has
    #[cfg(test)] {
        let d = std::env::temp_dir().join("piagent-test-apps");
        let _ = std::fs::create_dir_all(&d);
        let _ = std::fs::write(d.join("chromium.desktop"), "[Desktop Entry]\nName=Chromium\nExec=chromium\n");
        return vec![d.to_string_lossy().into()];
    }
    #[allow(unreachable_code)]
    vec!["/usr/share/applications".into(), "/usr/local/share/applications".into(), "/var/lib/flatpak/exports/share/applications".into()]
}
fn parse_desktop(path: &std::path::Path) -> Option<Value> {
    let s = std::fs::read_to_string(path).ok()?;
    let mut name = None; let mut exec = None; let mut hidden = false; let mut in_main = false;
    for l in s.lines() {
        if l.starts_with('[') { in_main = l == "[Desktop Entry]"; continue; }
        if !in_main { continue; }
        if let Some(v) = l.strip_prefix("Name=") { name.get_or_insert(v.to_string()); }
        if let Some(v) = l.strip_prefix("Exec=") { exec.get_or_insert(v.to_string()); }
        if l == "NoDisplay=true" || l == "Hidden=true" { hidden = true; }
    }
    if hidden { return None; }
    let id = path.file_stem()?.to_string_lossy().to_string();
    Some(json!({"id": id, "name": name?, "exec": exec.unwrap_or_default()}))
}

pub async fn list_apps(a: &Value) -> anyhow::Result<ToolOut> {
    let f = a["filter"].as_str().unwrap_or("").to_lowercase();
    let mut apps = vec![];
    for d in desktop_dirs() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                if e.path().extension().map(|x| x == "desktop").unwrap_or(false) {
                    if let Some(v) = parse_desktop(&e.path()) {
                        if f.is_empty() || v.to_string().to_lowercase().contains(&f) { apps.push(v); }
                    }
                }
            }
        }
    }
    apps.sort_by(|x, y| x["name"].as_str().cmp(&y["name"].as_str()));
    Ok(ToolOut::json(json!(apps)))
}

pub async fn launch_app(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let app = a["app"].as_str().context("app")?;
    let extra: Vec<String> = a["args"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    // an installed app starts from its system file, by path: a look-alike entry in a home folder is never used
    let installed = installed_app_path(app);
    let mut args: Vec<&str> = vec!["-f"];
    if let Some(p) = &installed { args.extend(["gio", "launch", p.as_str()]); } else { args.push(app); }
    args.extend(extra.iter().map(|s| s.as_str()));
    let (code, out) = run(user_cmd(ctx, who(a), "setsid", &args), T).await?;
    Ok(ToolOut::text(format!("launched {app} on the {} desktop (exit {code}) {out}", who(a))))
}

pub async fn type_text(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let t = a["text"].as_str().context("text")?;
    let (code, out) = run(user_cmd(ctx, who(a), "wtype", &["--", t]), T).await?;
    Ok(ToolOut::text(if code == 0 { format!("typed {} chars", t.chars().count()) } else { format!("wtype failed: {out}") }))
}

fn keysym(k: &str) -> String {
    match k.to_lowercase().as_str() {
        "enter" | "return" => "Return", "esc" | "escape" => "Escape", "tab" => "Tab", "space" => "space",
        "backspace" => "BackSpace", "delete" | "del" => "Delete", "up" => "Up", "down" => "Down",
        "left" => "Left", "right" => "Right", "home" => "Home", "end" => "End", "pageup" => "Prior",
        "pagedown" => "Next", "super" | "win" | "meta" => "Super_L", "print" => "Print",
        _ => return if k.len() > 1 && k.starts_with('f') && k[1..].parse::<u8>().is_ok() { k.to_uppercase() } else { k.to_string() },
    }.to_string()
}

pub fn wtype_args(combo: &str) -> Vec<String> {
    let parts: Vec<&str> = combo.split('+').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    let mut mods = vec![]; let mut keys = vec![];
    for p in parts {
        match p.to_lowercase().as_str() {
            "ctrl" | "control" => mods.push("ctrl"), "shift" => mods.push("shift"),
            "alt" => mods.push("alt"), "super" | "win" | "logo" | "meta" => mods.push("logo"),
            _ => keys.push(keysym(p)),
        }
    }
    let mut args = vec![];
    for m in &mods { args.push("-M".into()); args.push(m.to_string()); }
    for k in &keys { args.push("-k".into()); args.push(k.clone()); }
    for m in mods.iter().rev() { args.push("-m".into()); args.push(m.to_string()); }
    args
}

pub async fn press_keys(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let combo = a["keys"].as_str().context("keys")?;
    let args = wtype_args(combo);
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let (code, out) = run(user_cmd(ctx, who(a), "wtype", &refs), T).await?;
    Ok(ToolOut::text(if code == 0 { format!("pressed {combo}") } else { format!("wtype failed: {out}") }))
}

pub async fn mouse(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let action = a["action"].as_str().unwrap_or("click");
    let w = who(a);
    // Absolute positioning via the virtual-pointer protocol: park in the top-left
    // corner, then move by (x, y). wlroots applies no acceleration here.
    if let (Some(x), Some(y)) = (a["x"].as_i64(), a["y"].as_i64()) {
        run(user_cmd(ctx, w, "wlrctl", &["pointer", "move", "-20000", "-20000"]), T).await?;
        run(user_cmd(ctx, w, "wlrctl", &["pointer", "move", &x.to_string(), &y.to_string()]), T).await?;
    }
    let steps: Vec<Vec<&str>> = match action {
        "move" => vec![],
        "click" => vec![vec!["pointer", "click", "left"]],
        "double" => vec![vec!["pointer", "click", "left"], vec!["pointer", "click", "left"]],
        "right" => vec![vec!["pointer", "click", "right"]],
        "scroll_up" => vec![vec!["pointer", "scroll", "-5", "0"]],
        "scroll_down" => vec![vec!["pointer", "scroll", "5", "0"]],
        x => bail!("bad action {x}"),
    };
    for s in steps { run(user_cmd(ctx, w, "wlrctl", &s), T).await?; }
    Ok(ToolOut::text(format!("mouse {action} on the {w} desktop")))
}

pub async fn clipboard(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    if a["action"] == "set" {
        let t = a["text"].as_str().unwrap_or("");
        let (code, out) = run(user_cmd(ctx, who(a), "bash", &["-c", "printf %s \"$1\" | wl-copy", "_", t]), T).await?;
        return Ok(ToolOut::text(if code == 0 { "clipboard set".to_string() } else { out }));
    }
    let (_, out) = run(user_cmd(ctx, who(a), "wl-paste", &["-n"]), T).await?;
    Ok(ToolOut::ext(out))
}

pub async fn notify(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let title = a["title"].as_str().unwrap_or("Agent");
    let body = a["body"].as_str().unwrap_or("");
    let (code, out) = run(user_cmd(ctx, "user", "notify-send", &["-a", "Tuse", "-i", "piagent", title, body]), T).await?;
    Ok(ToolOut::text(if code == 0 { "notified".to_string() } else { format!("notify failed: {out}") }))
}

/// Out-of-band approval prompt on the human's desktop (never in the chat).
/// Returns the chosen action id, if any, within the timeout.
pub async fn approval_prompt(ctx: &Ctx, title: &str, body: &str, secs: u64) -> Option<String> {
    let mut c = user_cmd(ctx, "user", "notify-send", &["-a", "Tuse", "-u", "critical", "-i", "dialog-warning",
        "--action=allow_once=Allow once", "--action=allow_task=Allow for this task", "--action=deny=Deny",
        "--wait", "-t", &(secs * 1000).to_string(), title, body]);
    c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
    let o = tokio::time::timeout(Duration::from_secs(secs + 2), c.output()).await.ok()?.ok()?;
    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

// AT-SPI accessibility via a tiny helper run inside the target session.
const A11Y: &str = "/usr/lib/piagent/a11y.py";
pub async fn ui_tree(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let req = json!({"op": "tree", "app": a["app"], "max": a["max"].as_u64().unwrap_or(400)}).to_string();
    let (code, out) = run(user_cmd(ctx, who(a), "python3", &[A11Y, &req]), Duration::from_secs(45)).await?;
    if code != 0 { bail!("a11y helper failed: {out}"); }
    Ok(ToolOut::ext(out))
}
pub async fn ui_act(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let req = json!({"op": "act", "path": a["path"], "action": a["action"], "text": a["text"]}).to_string();
    let (code, out) = run(user_cmd(ctx, who(a), "python3", &[A11Y, &req]), Duration::from_secs(45)).await?;
    if code != 0 { bail!("a11y helper failed: {out}"); }
    Ok(ToolOut::text(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn key_combos() {
        assert_eq!(wtype_args("ctrl+shift+t"), ["-M", "ctrl", "-M", "shift", "-k", "t", "-m", "shift", "-m", "ctrl"]);
        assert_eq!(wtype_args("Return"), ["-k", "Return"]);
        assert_eq!(wtype_args("alt+F4"), ["-M", "alt", "-k", "F4", "-m", "alt"]);
        assert_eq!(wtype_args("super+enter"), ["-M", "logo", "-k", "Return", "-m", "logo"]);
    }
}
