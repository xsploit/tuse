//! The agent's own Chromium, driven over the DevTools protocol (CDP).
//! It runs as the `agent` user on the agent's desktop, with its own profile,
//! so the human can watch or take over through VNC. The model never runs page
//! JavaScript: it gets a numbered element snapshot and acts by ref.
use super::sys::user_cmd;
use super::{Ctx, ToolOut};
use anyhow::{bail, Context};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

pub struct Browser { pub port: u16, labels: Mutex<HashMap<String, HashMap<u64, String>>>, hosts: Mutex<HashMap<String, String>>, start: tokio::sync::Mutex<()>,
    /// tabs the agent opened, least recently used first
    opened: Mutex<Vec<String>>,
    /// one tab is opened at a time: helpers working at once would each see room for theirs
    room: tokio::sync::Mutex<()> }

/// Tabs kept open at most: each one costs a few hundred MB, and a 4 GB Pi runs out after about eight.
const MAX_TABS: usize = 4;
/// Which tabs to close so one more fits: unknown ones (from before a restart) first, then the oldest the agent opened.
fn tabs_to_close(open: &[String], opened_in_order: &[String]) -> Vec<String> {
    if open.len() < MAX_TABS { return vec![]; }
    let mut oldest: Vec<String> = open.iter().filter(|t| !opened_in_order.contains(t)).cloned().collect();
    oldest.extend(opened_in_order.iter().filter(|t| open.contains(t)).cloned());
    oldest.into_iter().take(open.len() + 1 - MAX_TABS).collect()
}

const SNAPSHOT_JS: &str = r#"(() => {
  const sel = 'a[href],button,input,select,textarea,summary,[role=button],[role=link],[role=checkbox],[role=tab],[role=menuitem],[role=option],[contenteditable=true],[onclick],[tabindex]:not([tabindex="-1"])';
  const out = []; let n = 0;
  document.querySelectorAll('[data-pa-ref]').forEach(e => e.removeAttribute('data-pa-ref'));
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect(); const cs = getComputedStyle(el);
    if (r.width < 2 || r.height < 2 || cs.visibility === 'hidden' || cs.display === 'none') continue;
    if (r.bottom < -200 || r.top > innerHeight * 3) continue;
    n++; el.setAttribute('data-pa-ref', n);
    let label = (el.getAttribute('aria-label') || el.innerText || (el.type === 'password' ? '' : el.value) || el.placeholder || el.title || el.name || el.alt || '').trim().replace(/\s+/g, ' ').slice(0, 90);
    const e = {ref: n, tag: el.tagName.toLowerCase(), label};
    if (el.type) e.type = el.type;
    if (el.getAttribute('role')) e.role = el.getAttribute('role');
    if (el.tagName === 'A') e.href = (el.getAttribute('href') || '').slice(0, 120);
    if (el.checked) e.checked = true;
    if (el.disabled) e.disabled = true;
    if (r.top > innerHeight) e.below_fold = true;
    out.push(e);
    if (n >= 250) break;
  }
  const text = (document.body ? document.body.innerText : '').replace(/\n{3,}/g, '\n\n').slice(0, 8000);
  return JSON.stringify({url: location.href, title: document.title, text, elements: out});
})()"#;

struct Conn { ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, id: u64 }
impl Conn {
    async fn call(&mut self, method: &str, params: Value) -> anyhow::Result<Value> {
        self.id += 1;
        let id = self.id;
        self.ws.send(Message::Text(json!({"id": id, "method": method, "params": params}).to_string().into())).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let msg = tokio::time::timeout_at(deadline, self.ws.next()).await.context("CDP timeout")?.context("CDP closed")??;
            if let Message::Text(t) = msg {
                let v: Value = serde_json::from_str(&t)?;
                if v["id"].as_u64() == Some(id) {
                    if let Some(e) = v.get("error") { bail!("CDP {method}: {e}"); }
                    return Ok(v["result"].clone());
                }
            }
        }
    }
    async fn eval(&mut self, expr: &str) -> anyhow::Result<Value> {
        let r = self.call("Runtime.evaluate", json!({"expression": expr, "returnByValue": true, "awaitPromise": true})).await?;
        if let Some(ex) = r.get("exceptionDetails") { bail!("page script error: {}", ex["text"]); }
        Ok(r["result"]["value"].clone())
    }
}

/// The longest one browser step may take (opening a page waits up to 45 s for it to load).
const STEP_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 120 });

impl Browser {
    pub fn new(port: u16) -> Self { Browser { port, labels: Default::default(), hosts: Default::default(), start: Default::default(), opened: Default::default(), room: Default::default() } }
    fn base(&self) -> String { format!("http://127.0.0.1:{}", self.port) }

    async fn alive(&self, ctx: &Ctx) -> bool {
        ctx.http.get(format!("{}/json/version", self.base())).timeout(Duration::from_secs(2)).send().await.is_ok()
    }

    pub async fn ensure(&self, ctx: &Ctx) -> anyhow::Result<()> {
        if self.alive(ctx).await { return Ok(()); }
        let _g = self.start.lock().await;
        if self.alive(ctx).await { return Ok(()); }
        // on the image the browser belongs to its own isolated user; never start one as the agent there
        if std::path::Path::new("/etc/systemd/system/piagent-browser.service").exists() {
            let st = tokio::process::Command::new("systemctl").args(["start", "piagent-browser.service"]).status().await?;
            if !st.success() { bail!("the browser service did not start"); }
            for _ in 0..120 {
                if self.alive(ctx).await { return Ok(()); }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            bail!("the browser service is running but does not answer");
        }
        let home = crate::config::lookup_user(&ctx.cfg.s("general.agent_user")).map(|u| u.2).unwrap_or("/tmp".into());
        let profile = format!("--user-data-dir={home}/.local/share/piagent/chromium");
        let port = format!("--remote-debugging-port={}", self.port);
        let bin = ["chromium", "chromium-browser", "google-chrome"].into_iter()
            .find(|b| std::process::Command::new("which").arg(b).output().map(|o| o.status.success()).unwrap_or(false))
            .context("no chromium installed")?;
        let mut args = vec!["-f", bin, &profile, &port, "--remote-debugging-address=127.0.0.1", "--no-first-run",
            "--no-default-browser-check", "--disable-features=Translate", "--password-store=basic", "--class=piagent-browser",
            "--force-renderer-accessibility", "--window-size=1280,900"];
        let headless = std::env::var("PIAGENT_BROWSER_HEADLESS").is_ok();
        if headless { args.extend(["--headless=new", "--no-sandbox"]); }
        // The detached browser inherits these descriptors and keeps them open.
        // Wait for the launcher only, then check the CDP endpoint below.
        let mut launcher = user_cmd(ctx, "agent", "setsid", &args);
        launcher.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()).kill_on_drop(true);
        let status = tokio::time::timeout(Duration::from_secs(10), launcher.status()).await??;
        if !status.success() { bail!("chromium launcher exited with {status}"); }
        for _ in 0..60 {
            if self.alive(ctx).await { return Ok(()); }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        bail!("chromium did not start (CDP port {})", self.port)
    }

    async fn pages(&self, ctx: &Ctx) -> anyhow::Result<Vec<Value>> {
        let v: Vec<Value> = ctx.http.get(format!("{}/json/list", self.base())).send().await?.json().await?;
        Ok(v.into_iter().filter(|t| t["type"] == "page").collect())
    }

    async fn connect(&self, ctx: &Ctx, tab: Option<&str>) -> anyhow::Result<(String, Conn)> {
        self.ensure(ctx).await?;
        let pages = self.pages(ctx).await?;
        // forget what was read from tabs that are gone, so these maps do not grow for ever
        let open: std::collections::HashSet<String> = pages.iter().filter_map(|p| p["id"].as_str().map(String::from)).collect();
        self.labels.lock().unwrap().retain(|t, _| open.contains(t));
        self.hosts.lock().unwrap().retain(|t, _| open.contains(t));
        let p = match tab {
            Some(t) => pages.into_iter().find(|p| p["id"] == t).context("no such tab")?,
            None => match pages.into_iter().next() { Some(p) => p, None => self.new_tab(ctx, "about:blank").await? },
        };
        // a tab in use moves to the back of the line, so the one closed for room is an idle one; a tab the agent
        // did not open itself (a sign-in popup, one you opened during Take over) joins the line once it is used
        if let Some(id) = p["id"].as_str() {
            let mut o = self.opened.lock().unwrap();
            o.retain(|t| t != id);
            o.push(id.to_string());
        }
        let url = p["webSocketDebuggerUrl"].as_str().context("tab has no debugger url (DevTools open?)")?;
        let (ws, _) = tokio_tungstenite::connect_async(url).await?;
        Ok((p["id"].as_str().unwrap_or("").to_string(), Conn { ws, id: 0 }))
    }

    /// Close the oldest tabs so a new one fits: ones from before a restart first, then the agent's oldest.
    async fn make_room(&self, ctx: &Ctx) {
        let Ok(pages) = self.pages(ctx).await else { return };
        let ids: Vec<String> = pages.iter().filter_map(|p| p["id"].as_str().map(String::from)).collect();
        if ids.len() < MAX_TABS { return; }
        let order = { let mut o = self.opened.lock().unwrap(); o.retain(|t| ids.contains(t)); o.clone() };
        for t in &tabs_to_close(&ids, &order) {
            let closed = ctx.http.get(format!("{}/json/close/{t}", self.base())).send().await.map(|r| r.status().is_success()).unwrap_or(false);
            if closed { self.opened.lock().unwrap().retain(|o| o != t); }
        }
    }

    async fn new_tab(&self, ctx: &Ctx, url: &str) -> anyhow::Result<Value> {
        let u = format!("{}/json/new?{}", self.base(), url);
        Ok(ctx.http.put(&u).send().await?.json().await?)
    }

    async fn snapshot(&self, tab: &str, c: &mut Conn) -> anyhow::Result<ToolOut> {
        let raw = c.eval(SNAPSHOT_JS).await?;
        let v: Value = serde_json::from_str(raw.as_str().unwrap_or("{}"))?;
        let mut labels = HashMap::new();
        let mut lines = vec![format!("tab {tab}\nurl: {}\ntitle: {}\n--- interactive elements ---", v["url"].as_str().unwrap_or(""), v["title"].as_str().unwrap_or(""))];
        for e in v["elements"].as_array().cloned().unwrap_or_default() {
            let r = e["ref"].as_u64().unwrap_or(0);
            labels.insert(r, e["label"].as_str().unwrap_or("").to_string());
            let mut l = format!("[{r}] {}", e["tag"].as_str().unwrap_or(""));
            for k in ["type", "role"] { if let Some(x) = e[k].as_str() { l.push_str(&format!(" {k}={x}")); } }
            l.push_str(&format!(" \"{}\"", e["label"].as_str().unwrap_or("")));
            if let Some(h) = e["href"].as_str() { l.push_str(&format!(" -> {h}")); }
            for k in ["checked", "disabled", "below_fold"] { if e[k] == true { l.push_str(&format!(" ({k})")); } }
            lines.push(l);
        }
        lines.push(format!("--- page text ---\n{}", v["text"].as_str().unwrap_or("")));
        self.labels.lock().unwrap().insert(tab.to_string(), labels);
        self.hosts.lock().unwrap().insert(tab.to_string(), crate::policy::host_of(v["url"].as_str().unwrap_or("")));
        Ok(ToolOut::ext(lines.join("\n")))
    }

    /// Visible label for a ref from the tab's latest snapshot (policy/approvals).
    pub fn label(&self, tab: &str, r: u64) -> String {
        self.labels.lock().unwrap().get(tab).and_then(|m| m.get(&r).cloned()).unwrap_or_default()
    }
    /// Host of the page last seen in this tab (Sentinel + rule scopes).
    pub fn host(&self, tab: &str) -> String { self.hosts.lock().unwrap().get(tab).cloned().unwrap_or_default() }

    /// Wait (up to ~45s) until the document finished loading and, when a
    /// navigation was requested, until the tab actually left about:blank.
    async fn settle(c: &mut Conn) {
        let start = tokio::time::Instant::now();
        while start.elapsed() < Duration::from_secs(45) {
            if let Ok(v) = c.eval("document.readyState + '|' + location.href").await {
                let s = v.as_str().unwrap_or("");
                if s.starts_with("complete|") && !s.ends_with("|about:blank") { break; }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    async fn center(c: &mut Conn, r: u64) -> anyhow::Result<(f64, f64)> {
        let v = c.eval(&format!(r#"(() => {{ const el = document.querySelector('[data-pa-ref="{r}"]');
            if (!el) return null; el.scrollIntoView({{block: 'center', inline: 'center'}});
            const b = el.getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; }})()"#)).await?;
        let a = v.as_array().context("element ref not found; take a new snapshot")?;
        Ok((a[0].as_f64().unwrap_or(0.0), a[1].as_f64().unwrap_or(0.0)))
    }

    async fn key(c: &mut Conn, key: &str) -> anyhow::Result<()> {
        let (code, vk, text) = match key.to_lowercase().as_str() {
            "enter" | "return" => ("Enter", 13, "\r"), "tab" => ("Tab", 9, ""), "escape" | "esc" => ("Escape", 27, ""),
            "backspace" => ("Backspace", 8, ""), "arrowdown" | "down" => ("ArrowDown", 40, ""), "arrowup" | "up" => ("ArrowUp", 38, ""),
            "arrowleft" | "left" => ("ArrowLeft", 37, ""), "arrowright" | "right" => ("ArrowRight", 39, ""),
            "pagedown" => ("PageDown", 34, ""), "pageup" => ("PageUp", 33, ""), "space" => ("Space", 32, " "),
            "home" => ("Home", 36, ""), "end" => ("End", 35, ""), "delete" => ("Delete", 46, ""),
            _ => bail!("unsupported key {key}"),
        };
        let k = if code == "Space" { " " } else { code };
        c.call("Input.dispatchKeyEvent", json!({"type": "keyDown", "key": k, "code": code, "windowsVirtualKeyCode": vk, "text": text})).await?;
        c.call("Input.dispatchKeyEvent", json!({"type": "keyUp", "key": k, "code": code, "windowsVirtualKeyCode": vk})).await?;
        Ok(())
    }

    /// Every browser step has a time limit: a crashed or hung page must not hold a task forever.
    /// When the browser itself stopped answering, it is restarted so the next step works.
    pub async fn call(&self, ctx: &Ctx, name: &str, a: &Value) -> anyhow::Result<ToolOut> {
        match tokio::time::timeout(STEP_LIMIT, self.call_inner(ctx, name, a)).await {
            Ok(r) => r,
            Err(_) => {
                if !self.alive(ctx).await && std::path::Path::new("/etc/systemd/system/piagent-browser.service").exists() {
                    let _ = tokio::process::Command::new("systemctl").args(["restart", "piagent-browser.service"]).status().await;
                    bail!("the browser stopped answering and was restarted; this step was not finished. Open the page again")
                }
                bail!("the page did not finish within {} seconds; try another page or try again later", STEP_LIMIT.as_secs())
            }
        }
    }

    async fn call_inner(&self, ctx: &Ctx, name: &str, a: &Value) -> anyhow::Result<ToolOut> {
        let tab = a["tab"].as_str();
        match name {
            "browser_open" => {
                let url = a["url"].as_str().context("url")?;
                if !(url.starts_with("http://") || url.starts_with("https://") || url == "about:blank") { bail!("only http(s) URLs"); }
                self.ensure(ctx).await?;
                let id = match tab {
                    Some(t) => { let (id, mut c) = self.connect(ctx, Some(t)).await?; c.call("Page.navigate", json!({"url": url})).await?; id }
                    None => {
                        let _one_at_a_time = self.room.lock().await;
                        self.make_room(ctx).await;
                        let id = self.new_tab(ctx, url).await?["id"].as_str().unwrap_or("").to_string();
                        if id.is_empty() { anyhow::bail!("the browser opened no tab"); }
                        self.opened.lock().unwrap().push(id.clone());
                        id
                    }
                };
                let (id, mut c) = self.connect(ctx, Some(&id)).await?;
                Self::settle(&mut c).await;
                self.snapshot(&id, &mut c).await
            }
            "browser_snapshot" => { let (id, mut c) = self.connect(ctx, tab).await?; self.snapshot(&id, &mut c).await }
            "browser_click" => {
                let r = a["ref"].as_u64().context("ref")?;
                let (id, mut c) = self.connect(ctx, tab).await?;
                let (x, y) = Self::center(&mut c, r).await?;
                for t in ["mouseMoved", "mousePressed", "mouseReleased"] {
                    c.call("Input.dispatchMouseEvent", json!({"type": t, "x": x, "y": y, "button": "left", "clickCount": 1})).await?;
                }
                Self::settle(&mut c).await;
                self.snapshot(&id, &mut c).await
            }
            "browser_type" => {
                let r = a["ref"].as_u64().context("ref")?;
                let text = a["text"].as_str().unwrap_or("");
                let (id, mut c) = self.connect(ctx, tab).await?;
                // the page must still be on the host the human's rules (and any secret) were checked against
                let host = serde_json::to_string(a["_host"].as_str().unwrap_or(""))?;
                let secret = a["_secret"] == true;
                if secret && a["_host"].as_str().unwrap_or("").is_empty() { bail!("take a snapshot of the page first; a secret is only typed into a page whose address was checked"); }
                // a secret goes in within the same step as the checks, into this element of this document,
                // so a navigation or focus change in between cannot send it elsewhere
                let fill = if secret { format!(r#"const v = {}; const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                    if (!('value' in el)) return 'not a text field'; Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
                    el.dispatchEvent(new Event('input', {{bubbles: true}})); el.dispatchEvent(new Event('change', {{bubbles: true}})); return 'filled';"#, serde_json::to_string(text)?) } else { "return 'focused';".into() };
                let ok = c.eval(&format!(r#"(() => {{ const want = {host}; if (want && location.hostname.toLowerCase() !== want) return 'moved';
                    const el = document.querySelector('[data-pa-ref="{r}"]'); if (!el) return 'missing';
                    el.focus(); if ('value' in el) {{ el.value = ''; el.dispatchEvent(new Event('input', {{bubbles: true}})); }}
                    else if (el.isContentEditable) {{ document.execCommand('selectAll'); document.execCommand('delete'); }} {fill} }})()"#)).await?;
                match ok.as_str().unwrap_or("") {
                    "moved" => bail!("the page moved to another address since it was checked; nothing was typed. Take a new snapshot"),
                    "missing" => bail!("element ref not found; take a new snapshot"),
                    "not a text field" => bail!("a secret can only go into a text field; nothing was typed"),
                    "filled" => {}
                    _ => { c.call("Input.insertText", json!({"text": text})).await?; }
                }
                if a["submit"].as_bool().unwrap_or(false) { Self::key(&mut c, "enter").await?; }
                Self::settle(&mut c).await;
                let mut out = self.snapshot(&id, &mut c).await?;
                out.text = format!("typed {} chars into [{r}]\n{}", text.chars().count(), out.text);
                Ok(out)
            }
            "browser_press" => {
                let (id, mut c) = self.connect(ctx, tab).await?;
                Self::key(&mut c, a["key"].as_str().unwrap_or("enter")).await?;
                Self::settle(&mut c).await;
                self.snapshot(&id, &mut c).await
            }
            "browser_back" => {
                let (id, mut c) = self.connect(ctx, tab).await?;
                c.eval("history.back()").await.ok();
                Self::settle(&mut c).await;
                self.snapshot(&id, &mut c).await
            }
            "browser_screenshot" => {
                let (_, mut c) = self.connect(ctx, tab).await?;
                let r = c.call("Page.captureScreenshot", json!({"format": "jpeg", "quality": 70})).await?;
                Ok(ToolOut { text: "browser screenshot".into(), image: Some(("image/jpeg".into(), r["data"].as_str().unwrap_or("").into())), external: true })
            }
            "browser_tabs" => {
                self.ensure(ctx).await?;
                if let Some(t) = a["close"].as_str() {
                    // a tab id only: anything else would reach other DevTools endpoints through the path
                    if t.is_empty() || t.len() > 128 || !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') { anyhow::bail!("close takes a tab id from browser_tabs"); }
                    ctx.http.get(format!("{}/json/close/{t}", self.base())).send().await?;
                }
                let tabs: Vec<Value> = self.pages(ctx).await?.iter().map(|p| json!({"tab": p["id"], "title": p["title"], "url": p["url"]})).collect();
                Ok(ToolOut::ext(serde_json::to_string_pretty(&tabs)?))
            }
            _ => bail!("unknown browser tool {name}"),
        }
    }
}

#[cfg(test)]
mod hang_tests {
    #[test] fn old_tabs_make_room_for_new_ones() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(tabs_to_close(&v(&["a", "b"]), &v(&["a", "b"])).is_empty());
        // four open: one goes, a tab from before a restart first
        assert_eq!(tabs_to_close(&v(&["x", "a", "b", "c"]), &v(&["a", "b", "c"])), v(&["x"]));
        // eight piled up: five go, oldest first, keeping the three newest
        assert_eq!(tabs_to_close(&v(&["a", "b", "c", "d", "e", "f", "g", "h"]), &v(&["a", "b", "c", "d", "e", "f", "g", "h"])), v(&["a", "b", "c", "d", "e"]));
    }

    use super::*;
    #[tokio::test] async fn a_hung_browser_never_holds_a_task() {
        // answers the health check, then hangs on everything a step needs
        let app = axum::Router::new()
            .route("/json/version", axum::routing::get(|| async { axum::Json(json!({"Browser": "fake"})) }))
            .route("/json/list", axum::routing::get(|| async { tokio::time::sleep(Duration::from_secs(600)).await; axum::Json(json!([])) }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let b = crate::broker::test_broker();
        let browser = Browser::new(port);
        let started = std::time::Instant::now();
        let e = browser.call(&b.ctx, "browser_snapshot", &json!({})).await.err().expect("timed out").to_string();
        assert!(e.contains("did not finish") && started.elapsed() < Duration::from_secs(10), "{e}");
    }
}
