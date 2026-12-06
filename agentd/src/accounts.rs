//! Connected accounts: remote MCP services, Gmail, Outlook and app-password mail.
//!
//! One sign-in flow for all OAuth services: authorization code + PKCE with a
//! loopback redirect to the web UI. If the browser is on another machine the
//! redirect page does not load; the human pastes its address instead.
//! Tokens live in a root-only file, are sent only to the account's own host,
//! never follow redirects and are scrubbed from every result.
//! Every method starts as `ask` (reading mail and the calendar: `allow`). A remote tool that
//! changes after the human saw it is blocked until they review it again.
use crate::policy::Risk;
use crate::remote_mcp::{hex, NeedsAuth, Session};
use crate::store::now;
use crate::{email_api, mail};
use anyhow::{anyhow, bail, Context};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

const PRESETS: &str = include_str!("accounts.json");
const CALLBACK: &str = "/oauth/callback";
const PENDING_S: f64 = 900.0;

struct Pending { created: f64, verifier: String, redirect: String, issuer: String, account: Value, request: String }
/// A ChatGPT sign-in by code: the human types the code on OpenAI's page, we ask until it is done.
struct Device { created: f64, auth_id: String, code: String, request: String }
/// Connecting an app through Composio: first its sign-in (`cli` is that session), then Google's Allow page.
struct AppLink { created: f64, toolkit: String, cli: String, url: String, known: Vec<String>, request: String }
/// The apps the Pi can use through Composio, with its own client for each.
/// Apps connected through Composio that this device has its own client for:
/// (Composio's name, the kind of account here, title).
const COMPOSIO_APPS: &[(&str, &str, &str)] = &[("gmail", "gmail", "Gmail"), ("outlook", "outlook", "Outlook"), ("googlecalendar", "google_calendar", "Google Calendar")];
fn composio_app(toolkit: &str) -> anyhow::Result<(&'static str, &'static str)> {
    COMPOSIO_APPS.iter().find(|x| x.0 == toolkit).map(|x| (x.1, x.2)).with_context(|| format!("{toolkit} cannot be connected this way yet"))
}

/// The ChatGPT plan by device code, the way Codex and other open-source agents sign in: the
/// human enters a short code at OpenAI, then calls go to ChatGPT's Codex endpoint with their plan.
const CODEX_CLIENT: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const CODEX_BASE: &str = "https://chatgpt.com/backend-api/codex";
fn openai_auth() -> String {
    if cfg!(test) { if let Ok(u) = std::env::var("PIAGENT_TEST_OPENAI_AUTH") { return u; } }
    "https://auth.openai.com".into()
}
/// The claims of a token we just received over TLS from the issuer (not a check of its signature).
fn jwt_claims(token: &str) -> Value {
    token.split('.').nth(1).and_then(|p| URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

pub struct Accounts {
    http: reqwest::Client,
    path: PathBuf,
    all: Mutex<Map<String, Value>>,
    /// held while saving, so `all` is only locked for an instant
    saving: Mutex<()>,
    pending: Mutex<HashMap<String, Pending>>,
    devices: Mutex<HashMap<String, Device>>,
    apps: Mutex<HashMap<String, AppLink>>,
    /// one refresh at a time: many services invalidate a refresh token once used
    refreshing: tokio::sync::Mutex<()>,
}

fn s<'a>(p: &'a Value, k: &str) -> &'a str { p[k].as_str().unwrap_or("") }
fn random() -> String { format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple()) }

/// Resolves names to public addresses only, so a service's answers cannot point the
/// root broker at this device or the home network.
pub struct PublicOnly;
impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let all: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?.filter(|a| public_ip(a.ip())).collect();
            if all.is_empty() { return Err("that address is not on the public internet".into()); }
            Ok(Box::new(all.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_documentation()
                || o[0] == 0 || o[0] >= 240 || (o[0] == 100 && (64..128).contains(&o[1])) || (o[0] == 198 && (18..20).contains(&o[1])) || (o[0] == 192 && o[1] == 0 && o[2] == 0))
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => public_ip(v4.into()),
            // 2000::/3 is the public range; leave out documentation and the tunnels that wrap IPv4 (6to4, Teredo)
            None => { let g = a.segments(); (g[0] & 0xe000) == 0x2000 && g[0] != 0x2002 && !(g[0] == 0x2001 && (g[1] == 0 || g[1] == 0xdb8)) }
        },
    }
}

/// Read a JSON answer of limited size, whatever length the server declares.
async fn small_json(mut r: reqwest::Response) -> Option<Value> {
    let mut buf = Vec::new();
    while let Some(c) = r.chunk().await.ok()? {
        buf.extend_from_slice(&c);
        if buf.len() > 1 << 20 { return None; }
    }
    serde_json::from_slice(&buf).ok()
}

fn https(u: &str) -> anyhow::Result<reqwest::Url> {
    let url = reqwest::Url::parse(u).context("not a web address")?;
    // plain http only for the tests' loopback server
    let local = cfg!(test) && url.host_str() == Some("127.0.0.1");
    // names are checked when they are resolved (PublicOnly); literal addresses never reach the resolver
    let literal = url.host_str().and_then(|h| h.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok());
    if !local && literal.map(|ip| !public_ip(ip)).unwrap_or(false) { bail!("that address is not on the public internet"); }
    if (url.scheme() != "https" && !local) || !url.username().is_empty() || url.password().is_some() { bail!("the address must start with https://"); }
    Ok(url)
}

/// Where the sign-in page sends the browser back to: only a loopback web UI.
fn redirect_for(origin: &str, host: &str) -> String {
    let port = reqwest::Url::parse(origin).ok().filter(|u| u.scheme() == "http" && matches!(u.host_str(), Some("127.0.0.1" | "localhost"))).and_then(|u| u.port()).unwrap_or(47800);
    format!("http://{host}:{port}{CALLBACK}")
}

/// What a connect card may offer: a preset, or a remote MCP server by its https address.
/// Gmail and Outlook with the human's own cloud app need a developer setup first; the agent does not offer them.
pub fn connectable(service: &str) -> bool {
    // any app through Composio, as "composio:<app>"
    if let Some(t) = service.strip_prefix("composio:") { return crate::composio::valid_toolkit(t); }
    Accounts::presets().as_array().into_iter().flatten().any(|x| x["id"] == service && !["gmail", "outlook"].contains(&s(x, "kind")))
        || (service.len() < 500 && https(service).is_ok() && !service.chars().any(|c| c.is_whitespace() || c.is_control()))
}

/// The web page over Tailscale (https://NAME.TAILNET.ts.net): services that register themselves
/// can send the browser straight back there, so a phone needs no copy and paste.
fn tailnet_redirect(origin: &str) -> Option<String> {
    let u = reqwest::Url::parse(origin).ok()?;
    let host = u.host_str()?;
    let ok = u.scheme() == "https" && u.port().is_none() && u.path() == "/" && host.ends_with(".ts.net") && host.split('.').count() >= 4
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    ok.then(|| format!("https://{host}{CALLBACK}"))
}

impl Accounts {
    pub fn load(path: PathBuf) -> anyhow::Result<Self> {
        let all = std::fs::read_to_string(&path).ok().map(|t| serde_json::from_str(&t).context("accounts file is damaged")).transpose()?.unwrap_or_default();
        Ok(Accounts { http: reqwest::Client::builder().user_agent("pi-agent-os").redirect(reqwest::redirect::Policy::none()).no_proxy().dns_resolver(std::sync::Arc::new(PublicOnly)).build()?,
                      path, all: Mutex::new(all), saving: Default::default(), pending: Default::default(), devices: Default::default(), apps: Default::default(), refreshing: Default::default() })
    }

    /// Change the account list: written to a 0600 file first, then switched over.
    fn change<T>(&self, f: impl FnOnce(&mut Map<String, Value>) -> anyhow::Result<T>) -> anyhow::Result<T> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let _one = self.saving.lock().unwrap();
        let mut next = self.all.lock().unwrap().clone();
        let out = f(&mut next)?;
        if let Some(d) = self.path.parent() { std::fs::create_dir_all(d)?; }
        let tmp = self.path.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(serde_json::to_string(&next)?.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        *self.all.lock().unwrap() = next;
        Ok(out)
    }

    fn get(&self, id: &str) -> anyhow::Result<Value> { self.all.lock().unwrap().get(id).cloned().with_context(|| format!("no connected account '{id}'")) }
    fn set(&self, id: &str, f: impl FnOnce(&mut Value)) -> anyhow::Result<()> {
        self.change(|m| { f(m.get_mut(id).context("that account was removed")?); Ok(()) })
    }
    pub fn has(&self, id: &str) -> bool { self.all.lock().unwrap().contains_key(id) }

    /// Remove every stored credential from text that goes to a model or a log.
    pub fn redact(&self, text: &str) -> String {
        let mut t = text.to_string();
        for a in self.all.lock().unwrap().values() {
            for k in ["access", "refresh", "client_secret", "password"] { if s(a, k).len() >= 6 { t = t.replace(s(a, k), "[credential hidden]"); } }
        }
        t
    }

    // ------------------------------------------------------------ what exists
    fn methods(a: &Value) -> Vec<Value> {
        let perm = |name: &str, default: &str| a["permissions"][name].as_str().unwrap_or(default).to_string();
        // the ChatGPT plan pays for model calls; Composio only holds sign-ins for the accounts made through it
        if ["chatgpt", "composio"].contains(&s(a, "kind")) { return vec![]; }
        if ["mcp", "composio_app"].contains(&s(a, "kind")) {
            let app = s(a, "kind") == "composio_app";
            return a["tools"].as_array().into_iter().flatten().map(|t| json!({"name": t["name"], "description": t["description"], "schema": t["schema"],
                "writes": t["read_only"] != true, "changed": t["changed"] == true,
                // everything asks first until the human allows it (for an app: one tap allows its reading actions)
                "read_only": t["read_only"] == true, "app": app, "permission": perm(s(t, "name"), "ask")})).collect();
        }
        let kind = s(a, "kind");
        // Composio's Gmail sign-in covers mail only; Google Calendar is its own app there
        let mail = if kind == "google_calendar" { &[] } else { email_api::METHODS };
        let calendar = if kind == "imap" || (kind == "gmail" && a["via"] == "composio") { &[] } else { email_api::CALENDAR };
        mail.iter().chain(calendar).map(|(n, d, p, w)| json!({"name": n, "description": d, "params": p, "writes": w, "changed": false,
            "reconnect": !Self::granted(a, n), "permission": perm(n, if *w { "ask" } else { "allow" })})).collect()
    }
    /// False for calendar methods of a sign-in without the calendar scope.
    fn granted(a: &Value, method: &str) -> bool {
        // Composio asks for the calendar scope of the apps that have one
        !method.starts_with("calendar_") || a["via"] == "composio" || email_api::has_calendar(s(a, "kind"), a["granted"].as_str().unwrap_or(s(a, "scope")))
    }

    /// No credentials in here: safe for the agent and the UI.
    pub fn list(&self) -> Value {
        json!(self.all.lock().unwrap().iter().map(|(id, a)| json!({"id": id, "title": a["title"], "kind": a["kind"], "who": a["who"],
            "status": a["status"], "methods": Self::methods(a)})).collect::<Vec<_>>())
    }
    pub fn presets() -> Value { serde_json::from_str(PRESETS).unwrap_or(json!([])) }

    fn method(&self, args: &Value) -> anyhow::Result<(Value, Value)> {
        let a = self.get(s(args, "service"))?;
        let m = Self::methods(&a).into_iter().find(|m| m["name"] == args["method"])
            .with_context(|| format!("{} has no method '{}'; only listed methods exist", s(args, "service"), s(args, "method")))?;
        Ok((a, m))
    }

    /// Risk for the policy engine; Err = not allowed at all.
    pub fn risk(&self, args: &Value) -> anyhow::Result<Risk> {
        let (_, m) = self.method(args)?;
        if m["reconnect"] == true { bail!(email_api::NO_CALENDAR); }
        if m["changed"] == true { bail!("this tool changed since the human reviewed it; they must review it in Settings > Accounts first"); }
        Ok(match (s(&m, "permission"), m["writes"] == true) {
            ("allow", false) => Risk::Read,
            ("allow", true) => Risk::Act,
            ("ask", _) => Risk::Danger,
            _ => bail!("{} is switched off by the human", s(args, "method")),
        })
    }

    /// A stable name for this device, as OpenAI's sign-in asks.
    fn host_id(&self) -> anyhow::Result<String> {
        let p = self.path.with_file_name("host-id");
        if let Ok(t) = std::fs::read_to_string(&p) { if t.starts_with("urn:uuid:") { return Ok(t.trim().into()); } }
        let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        if let Some(d) = p.parent() { std::fs::create_dir_all(d)?; }
        std::fs::write(&p, &id)?;
        Ok(id)
    }

    /// Access token of the signed-in ChatGPT account, for model calls inside the broker only.
    pub async fn chatgpt_token(&self) -> anyhow::Result<String> {
        let id = self.all.lock().unwrap().iter().find(|(_, a)| a["kind"] == "chatgpt").map(|(k, _)| k.clone());
        self.token(&id.context("nobody signed in with ChatGPT yet (Settings > Accounts)")?, false).await
    }
    /// A fresh ChatGPT token now, whatever our clock says: for when ChatGPT turned the current one away
    /// (it can end a sign-in early, and some sign-ins never say when they expire).
    /// `rejected` is the token ChatGPT turned away: if another call already renewed it, that newer one is used.
    pub async fn chatgpt_token_renewed(&self, rejected: &str) -> anyhow::Result<String> {
        let id = self.all.lock().unwrap().iter().find(|(_, a)| a["kind"] == "chatgpt").map(|(k, _)| k.clone());
        let id = id.context("nobody signed in with ChatGPT yet (Settings > Accounts)")?;
        if s(&self.get(&id)?, "refresh").is_empty() { bail!("this ChatGPT sign-in cannot be renewed; sign in again in Settings > Accounts"); }
        self.renew(&id, rejected).await
    }
    #[cfg(test)] pub fn test_add(&self, id: &str, a: Value) { self.all.lock().unwrap().insert(id.into(), a); }
    #[cfg(test)] pub fn test_add_chatgpt(&self) { self.all.lock().unwrap().insert("c".into(), json!({"kind": "chatgpt"})); }
    /// For a plan signed in by code: ChatGPT's Codex endpoint and the account to bill.
    pub fn codex_backend(&self) -> Option<String> {
        self.all.lock().unwrap().values().find(|a| a["kind"] == "chatgpt").filter(|a| a["backend"] == "codex").map(|a| s(a, "account_id").to_string())
    }
    /// Signed in the official app way (tokens for api.openai.com), which coding engines can use too.
    pub fn has_app_chatgpt(&self) -> bool { self.all.lock().unwrap().values().any(|a| a["kind"] == "chatgpt" && a["backend"] != "codex") }
    pub fn has_chatgpt(&self) -> bool { self.all.lock().unwrap().values().any(|a| a["kind"] == "chatgpt") }

    /// Working mailboxes whose owner lets the agent list mail: (id, address).
    pub fn mailboxes(&self) -> Vec<(String, String)> {
        self.all.lock().unwrap().iter().filter(|(_, a)| ["gmail", "outlook", "imap"].contains(&s(a, "kind")) && a["status"] == "connected" && a["permissions"]["list"].as_str().unwrap_or("allow") == "allow")
            .map(|(id, a)| (id.clone(), s(a, "who").to_string())).collect()
    }

    /// Unread messages since a time (IMAP: after a message number), and whether some are still left to read.
    /// `known` ids come back without details.
    /// `cursor`: where the last look stopped inside a backlog; the answer gives the next one.
    pub async fn unread(&self, id: &str, since: f64, known: &[Value], uid: u64, cursor: &str) -> anyhow::Result<(Vec<Value>, bool, String)> {
        let p = json!({"unread": true, "limit": 50, "since": since as i64, "known": known, "watch": true, "after_uid": uid, "cursor": cursor});
        let r: Value = serde_json::from_str(&self.call(&json!({"service": id, "method": "list", "params": p})).await?)?;
        Ok((r["messages"].as_array().cloned().context("unexpected answer from the mail service")?, r["more"] == true, s(&r, "cursor").to_string()))
    }

    // ------------------------------------------------------------ calls
    pub async fn call(&self, args: &Value) -> anyhow::Result<String> {
        // tidying many messages is one action (and one approval), not one per message
        let mail = ["gmail", "outlook", "imap"].contains(&s(&self.get(s(args, "service"))?, "kind"));
        if mail && ["mark", "archive", "trash"].contains(&s(args, "method")) && args["params"]["ids"].is_array() {
            let given = args["params"]["ids"].as_array().cloned().unwrap_or_default();
            if given.len() > 100 { bail!("ids takes 1 to 50 message ids"); }
            let mut ids: Vec<Value> = vec![];
            for id in given {
                // the same limit as one id (Outlook's ids are long)
                let Some(t) = id.as_str().map(str::trim).filter(|t| !t.is_empty() && t.len() <= 512) else { bail!("each id is a message id (text)"); };
                if !ids.iter().any(|i| i == t) { ids.push(json!(t)); }
            }
            if ids.is_empty() || ids.len() > 50 { bail!("ids takes 1 to 50 message ids"); }
            let (mut done, mut failed) = (0, vec![]);
            for (n, id) in ids.iter().enumerate() {
                let mut one = args.clone();
                if let Some(p) = one["params"].as_object_mut() { p.remove("ids"); p.insert("id".into(), id.clone()); }
                match self.call_one(&one).await {
                    Ok(_) => done += 1,
                    Err(e) => {
                        let text = format!("{e:#}");
                        failed.push(json!({"id": id, "error": text.chars().take(200).collect::<String>()}));
                        // a lost sign-in or a rate limit stops the rest: they would fail the same way, or make it worse
                        // and an unknown outcome needs a look before anything more is changed
                        if text.starts_with("SIGN-IN EXPIRED") || text.starts_with("RATE LIMITED") || text.starts_with("OUTCOME UNKNOWN") {
                            failed.extend(ids[n + 1..].iter().map(|i| json!({"id": i, "error": "not tried after that"})));
                            break;
                        }
                    }
                }
            }
            // nothing went through: that is an error, not a result with a zero in it
            if done == 0 { bail!("none of the {} messages changed: {}", ids.len(), json!(failed)); }
            return Ok(json!({"done": done, "failed": failed}).to_string());
        }
        self.call_one(args).await
    }

    async fn call_one(&self, args: &Value) -> anyhow::Result<String> {
        let (a, m) = self.method(args)?;
        if m["reconnect"] == true { bail!(email_api::NO_CALENDAR); }
        let (id, name, p) = (s(args, "service"), s(&m, "name"), &args["params"]);
        let out = if s(&a, "kind") == "imap" {
            mail::call(&imap_account(&a)?, name, p).await.map(|v| email_api::hide_codes(&v.to_string()))
        } else {
            let token = self.token(id, false).await?;
            match self.call_with(&a, &token, name, p, id).await {
                Err(e) if e.downcast_ref::<NeedsAuth>().is_some() && !s(&a, "refresh").is_empty() => {
                    let token = self.token(id, true).await?;
                    // several steps may hide behind one call, so a change is never repeated automatically
                    if m["writes"] == true && s(&a, "kind") != "mcp" { Err(anyhow!("the sign-in was renewed, but the outcome of this change is UNKNOWN")) }
                    else { self.call_with(&a, &token, name, p, id).await }
                }
                r => r,
            }
        };
        match out {
            Ok(t) => Ok(self.redact(&t)),
            Err(e) => {
                if e.downcast_ref::<NeedsAuth>().is_some() { let _ = self.set(id, |a| a["status"] = json!("reconnect")); }
                let text = self.redact(&format!("{e:#}"));
                Err(anyhow!("{}: {text}", advice(&text, e.downcast_ref::<NeedsAuth>().is_some())))
            }
        }
    }

    async fn call_with(&self, a: &Value, token: &str, name: &str, p: &Value, id: &str) -> anyhow::Result<String> {
        if s(a, "kind") == "composio_app" {
            let route = self.route(a)?;
            // the action must still be exactly what the human saw, at the version they saw
            let pinned = self.get(id)?["tools"].as_array().into_iter().flatten().find(|t| t["name"] == json!(name)).cloned().unwrap_or_default();
            let version = s(&pinned, "version").to_string();
            if !crate::composio::pinned_version(&version) { bail!("this action has no version on record; nothing was done. Review the app's tools in Settings > Accounts"); }
            let live = crate::composio::tool(&self.http, &route, s(a, "toolkit"), name, &version).await?;
            if live["name"] != json!(name) || s(&live, "version") != version { bail!("Composio answered with a different action or version; nothing was done"); }
            self.note_change(id, &live)?;
            // decided from this call's own copy, not the stored flag another call may be rewriting
            if live["hash"] != pinned["hash"] { bail!("the app changed this action; nothing was done. The human must review it in Settings > Accounts"); }
            return Ok(crate::composio::execute(&self.http, &route, name, &version, p).await?.to_string());
        }
        if s(a, "kind") != "mcp" {
            let route = if a["via"] == "composio" { Some(self.route(a)?) } else { None };
            let auth = match &route { Some(r) => email_api::Auth::Composio(r), None => email_api::Auth::Bearer(token) };
            return Ok(email_api::call(&self.http, s(a, "kind"), &auth, name, p).await?.to_string());
        }
        let mut ses = Session::open(&self.http, s(a, "url"), token).await?;
        // the tool must still be exactly what the human saw
        let live = ses.tools().await?;
        self.note_changes(id, &live)?;
        let (_, m) = self.method(&json!({"service": id, "method": name}))?;
        if m["changed"] == true { bail!("the service changed this tool; nothing was done. The human must review it in Settings > Accounts"); }
        // rejected before this point = nothing was done; from here on the service may have acted
        ses.call(name, p).await.map_err(|e| if e.downcast_ref::<NeedsAuth>().is_some() { anyhow!("the service rejected the sign-in during the call; the outcome is UNKNOWN") } else { e })
    }

    /// One action checked against its pinned copy (an app's actions are looked up one at a time).
    /// Marked inside the account lock, so two checks at once never write back each other's stale copy.
    fn note_change(&self, id: &str, live: &Value) -> anyhow::Result<()> {
        // most calls change nothing: skip rewriting the accounts file then (the write itself checks again under the lock)
        let differs = |t: &Value| t["name"] == live["name"] && t["changed"] != json!(t["hash"] != live["hash"]);
        if !self.get(id)?["tools"].as_array().into_iter().flatten().any(differs) { return Ok(()); }
        self.set(id, |a| {
            for t in a["tools"].as_array_mut().into_iter().flatten() {
                if t["name"] == live["name"] { t["changed"] = json!(t["hash"] != live["hash"]); }
            }
        })
    }
    /// Compare with the pinned tools. Changed or vanished ones are marked; new ones wait for a review.
    fn note_changes(&self, id: &str, live: &[Value]) -> anyhow::Result<()> {
        let flag = |t: &Value| json!(!live.iter().any(|l| l["name"] == t["name"] && l["hash"] == t["hash"]));
        if !self.get(id)?["tools"].as_array().into_iter().flatten().any(|t| t["changed"] != flag(t)) { return Ok(()); }
        self.set(id, |a| {
            for t in a["tools"].as_array_mut().into_iter().flatten() {
                t["changed"] = flag(t);
            }
        })
    }

    async fn token(&self, id: &str, force: bool) -> anyhow::Result<String> {
        let before = self.get(id)?;
        if !force && (before["expires"].as_f64().unwrap_or(0.0) == 0.0 || before["expires"].as_f64() > Some(now() + 60.0)) { return Ok(s(&before, "access").into()); }
        self.renew(id, s(&before, "access")).await
    }
    /// Swap `old` for a new token, unless someone else already did (then theirs is returned).
    async fn renew(&self, id: &str, old: &str) -> anyhow::Result<String> {
        let _one = self.refreshing.lock().await;
        let a = self.get(id)?;
        if s(&a, "access") != old { return Ok(s(&a, "access").into()); } // someone else just refreshed it
        if s(&a, "refresh").is_empty() { let _ = self.set(id, |a| a["status"] = json!("reconnect")); bail!("the sign-in expired; the human must reconnect this account"); }
        let mut form = vec![("grant_type", "refresh_token".to_string()), ("refresh_token", s(&a, "refresh").into())];
        if !s(&a, "resource").is_empty() { form.push(("resource", s(&a, "resource").into())); }
        match self.token_request(&a, form).await {
            Ok(t) => { let access = s(&t, "access_token").to_string(); self.set(id, |a| store_tokens(a, &t))?; Ok(access) }
            Err(e) => { if e.to_string().contains("invalid_grant") { let _ = self.set(id, |a| a["status"] = json!("reconnect")); } Err(e) }
        }
    }

    async fn token_request(&self, a: &Value, mut form: Vec<(&str, String)>) -> anyhow::Result<Value> {
        form.push(("client_id", s(a, "client_id").into()));
        let mut rq = self.http.post(https(s(a, "token_url"))?).timeout(Duration::from_secs(30)).header("Accept", "application/json");
        if !s(a, "client_secret").is_empty() {
            if s(a, "auth_method") == "client_secret_basic" { rq = rq.basic_auth(s(a, "client_id"), Some(s(a, "client_secret"))); }
            else { form.push(("client_secret", s(a, "client_secret").into())); }
        }
        let r = rq.form(&form).send().await.map_err(|e| e.without_url())?;
        let (st, v) = (r.status(), small_json(r).await.unwrap_or(Value::Null));
        if !st.is_success() || s(&v, "access_token").is_empty() {
            bail!("the sign-in service refused: {} {}", v["error"].as_str().unwrap_or("no reason given"), s(&v, "error_description").chars().take(200).collect::<String>());
        }
        Ok(v)
    }

    // ------------------------------------------------------------ connecting
    async fn get_json(&self, url: &str) -> Option<Value> {
        let r = self.http.get(https(url).ok()?).timeout(Duration::from_secs(15)).header("Accept", "application/json").send().await.ok()?;
        if !r.status().is_success() { return None; }
        small_json(r).await.filter(|v| v.is_object())
    }

    /// Find an MCP server's sign-in service (RFC 9728 + RFC 8414).
    async fn discover(&self, url: &reqwest::Url, challenge: &str) -> anyhow::Result<Value> {
        let origin = url.origin().ascii_serialization();
        let path = url.path().trim_end_matches('/');
        let param = |k: &str| regex::Regex::new(&format!(r#"{k}="?([^",]+)"?"#)).unwrap().captures(challenge).map(|c| c[1].to_string());
        let mut resource = Value::Null;
        for u in [param("resource_metadata"), Some(format!("{origin}/.well-known/oauth-protected-resource{path}")), Some(format!("{origin}/.well-known/oauth-protected-resource"))].into_iter().flatten() {
            if let Some(v) = self.get_json(&u).await { resource = v; break; }
        }
        // a server may only ask for tokens meant for itself
        let res = s(&resource, "resource").to_string();
        if !res.is_empty() && https(&res)?.origin() != url.origin() { bail!("the service describes a different address than its own"); }
        let issuer = resource["authorization_servers"][0].as_str().unwrap_or(&origin).trim_end_matches('/').to_string();
        let i = https(&issuer)?;
        let (io, ip) = (i.origin().ascii_serialization(), i.path().trim_end_matches('/').to_string());
        let mut meta = Value::Null;
        for u in [format!("{io}/.well-known/oauth-authorization-server{ip}"), format!("{io}/.well-known/openid-configuration{ip}"), format!("{io}{ip}/.well-known/openid-configuration"), format!("{io}{ip}/.well-known/oauth-authorization-server")] {
            if let Some(v) = self.get_json(&u).await { meta = v; break; }
        }
        // the document must be about the sign-in service we asked for (RFC 8414)
        if s(&meta, "issuer").trim_end_matches('/') != issuer { bail!("the service's sign-in details belong to a different sign-in service"); }
        for k in ["authorization_endpoint", "token_endpoint"] { https(s(&meta, k)).with_context(|| format!("the service does not publish its {k}"))?; }
        if let Some(m) = meta["code_challenge_methods_supported"].as_array() { if !m.iter().any(|x| x == "S256") { bail!("the service's sign-in is not secure enough (no PKCE)"); } }
        let scope = param("scope").unwrap_or_else(|| resource["scopes_supported"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "));
        Ok(json!({"auth_url": meta["authorization_endpoint"], "token_url": meta["token_endpoint"], "register_url": meta["registration_endpoint"], "issuer": meta["issuer"],
                  "resource": if res.is_empty() { url.as_str().to_string() } else { res }, "scope": scope, "methods": meta["token_endpoint_auth_methods_supported"]}))
    }

    async fn register(&self, d: &Value, redirect: &str) -> anyhow::Result<Value> {
        let url = https(s(d, "register_url")).context("this service does not let apps register themselves; create an app there and enter its client ID")?;
        // no list means "basic" (RFC 8414)
        let offered: Vec<&str> = d["methods"].as_array().map(|m| m.iter().filter_map(|x| x.as_str()).collect()).unwrap_or(vec!["client_secret_basic"]);
        let method = ["none", "client_secret_post", "client_secret_basic"].into_iter().find(|m| offered.contains(m)).context("this service needs a kind of app sign-in that is not supported")?;
        let r = self.http.post(url).timeout(Duration::from_secs(30)).json(&json!({"client_name": "Tuse", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "application_type": "native", "token_endpoint_auth_method": method})).send().await.map_err(|e| e.without_url())?;
        let (st, mut v) = (r.status(), small_json(r).await.unwrap_or(Value::Null));
        if !st.is_success() || s(&v, "client_id").is_empty() { bail!("the service did not accept this app (HTTP {}). It may only allow approved apps", st.as_u16()); }
        if !v["token_endpoint_auth_method"].is_string() { v["token_endpoint_auth_method"] = json!(method); }
        Ok(v)
    }

    /// Start a sign-in. Returns `{auth_url}` for the human's browser, or `{connected}` when none is needed.
    pub async fn connect(&self, p: &Value) -> anyhow::Result<Value> {
        let presets = Self::presets();
        let preset = presets.as_array().into_iter().flatten().find(|x| x["id"] == p["preset"]).cloned().unwrap_or(json!({}));
        let kind = if preset["kind"].is_string() { s(&preset, "kind") } else { "mcp" };
        let mut a = json!({"kind": kind, "title": preset["title"], "permissions": {}, "status": "connected", "tools": [], "client_id": s(p, "client_id").trim(), "client_secret": s(p, "client_secret").trim()});
        let mut extra: Vec<(&str, &str)> = vec![];
        let mut host = "127.0.0.1";
        let (host_id, nonce);
        let issuer;
        let mut redirect = None;
        match kind {
            "gmail" | "outlook" => {
                if s(&a, "client_id").is_empty() { bail!("enter the client ID of your own app first"); }
                for k in ["auth_url", "token_url", "scope"] { a[k] = preset[k].clone(); }
                if kind == "gmail" { extra = vec![("access_type", "offline"), ("prompt", "consent")]; } else { host = "localhost"; }
                issuer = String::new();
            }
            // OpenAI's flow for open-source, locally hosted apps: the callback issues this device its own client ID
            "chatgpt" => {
                for k in ["auth_url", "token_url", "scope", "resource"] { a[k] = preset[k].clone(); }
                (host_id, nonce) = (self.host_id()?, random());
                a["nonce"] = json!(nonce);
                // the first sign-in registers this app; later ones reuse the client ID OpenAI issued
                match self.chatgpt_client() {
                    Some(id) => { a["client_id"] = json!(id); extra = vec![("ext_agent_host_id", &host_id), ("nonce", &nonce)]; }
                    None => { a["client_id"] = json!("dynamic_agent_client"); extra = vec![("agent_name_hint", "Tuse"), ("ext_agent_host_id", &host_id), ("nonce", &nonce)]; }
                }
                issuer = String::new();
            }
            "mcp" => {
                let url = https(preset["url"].as_str().unwrap_or(s(p, "url")).trim())?;
                a["url"] = json!(url.as_str());
                if a["title"].is_null() { a["title"] = json!(if s(p, "title").trim().is_empty() { url.host_str().unwrap_or("service") } else { s(p, "title").trim() }); }
                let challenge = match Session::open(&self.http, url.as_str(), "").await {
                    Ok(_) => return self.add(a).await,
                    Err(e) => match e.downcast::<NeedsAuth>() { Ok(n) => n.0, Err(e) => return Err(e.context("cannot reach this service")) },
                };
                let d = self.discover(&url, &challenge).await?;
                for k in ["auth_url", "token_url", "resource", "scope"] { a[k] = d[k].clone(); }
                if s(&a, "client_id").is_empty() {
                    redirect = tailnet_redirect(s(p, "origin"));
                    let c = self.register(&d, &redirect.clone().unwrap_or_else(|| redirect_for(s(p, "origin"), host))).await?;
                    a["client_id"] = c["client_id"].clone();
                    a["client_secret"] = json!(s(&c, "client_secret"));
                    a["auth_method"] = c["token_endpoint_auth_method"].clone();
                }
                issuer = s(&d, "issuer").to_string();
            }
            _ => bail!("this account type is added with an app password"),
        }
        let (state, verifier, redirect) = (random(), random(), redirect.unwrap_or_else(|| redirect_for(s(p, "origin"), host)));
        let mut url = https(s(&a, "auth_url"))?;
        {
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            let mut q = url.query_pairs_mut();
            for (k, v) in [("response_type", "code"), ("client_id", s(&a, "client_id")), ("redirect_uri", &redirect), ("state", &state), ("code_challenge", &challenge), ("code_challenge_method", "S256")] { q.append_pair(k, v); }
            for k in ["scope", "resource"] { if !s(&a, k).is_empty() { q.append_pair(k, s(&a, k)); } }
            for (k, v) in extra { q.append_pair(k, v); }
        }
        let mut pend = self.pending.lock().unwrap();
        pend.retain(|_, x| now() - x.created < PENDING_S);
        if pend.len() >= 20 { bail!("too many unfinished sign-ins; try again in a few minutes"); }
        pend.insert(state, Pending { created: now(), verifier, redirect, issuer, account: a, request: s(p, "request").chars().take(64).collect() });
        Ok(json!({"auth_url": url.as_str()}))
    }

    /// Finish with the address the browser was sent back to. The random single-use `state` ties it to a human's `connect`.
    pub async fn finish(&self, url: &str) -> anyhow::Result<Value> {
        let u = reqwest::Url::parse(url).or_else(|_| reqwest::Url::parse("http://127.0.0.1").unwrap().join(url)).context("paste the whole address")?;
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let g = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
        let mut p = self.pending.lock().unwrap().remove(g("state")).filter(|p| now() - p.created < PENDING_S).context("this sign-in expired or was already used; start again")?;
        if !g("iss").is_empty() && !p.issuer.is_empty() && g("iss").trim_end_matches('/') != p.issuer.trim_end_matches('/') { bail!("the answer came from a different sign-in service"); }
        if !g("error").is_empty() { bail!("sign-in was not completed: {}", g("error").chars().take(100).collect::<String>()); }
        if g("code").is_empty() { bail!("the address has no sign-in code"); }
        if s(&p.account, "kind") == "chatgpt" {
            let issued = if ["", "dynamic_agent_client"].contains(&g("client_id")) { s(&p.account, "client_id").to_string() } else { g("client_id").to_string() };
            if issued == "dynamic_agent_client" { bail!("OpenAI did not register this device; start again"); }
            p.account["client_id"] = json!(issued);
        }
        let mut form = vec![("grant_type", "authorization_code".to_string()), ("code", g("code").into()), ("redirect_uri", p.redirect.clone()), ("code_verifier", p.verifier.clone())];
        if !s(&p.account, "resource").is_empty() { form.push(("resource", s(&p.account, "resource").into())); }
        let t = self.token_request(&p.account, form).await?;
        let mut a = p.account;
        store_tokens(&mut a, &t);
        if s(&a, "kind") == "chatgpt" {
            if !s(&t, "scope").split(' ').any(|x| x == "chatgpt.tokens.use.direct") { bail!("signed in, but use of the ChatGPT plan was not allowed; start again and allow it"); }
            let keys = self.get_json("https://auth.openai.com/.well-known/jwks.json").await.context("cannot check OpenAI's signature right now")?;
            let who = id_token(s(&t, "id_token"), &keys, s(&a, "client_id"), s(&a, "nonce"), now())?;
            a["who"] = json!(who["email"].as_str().or(who["sub"].as_str()).unwrap_or("ChatGPT"));
            let _ = std::fs::write(self.path.with_file_name("chatgpt-client-id"), s(&a, "client_id"));
        }
        let mut r = self.add(a).await?;
        // a connect card in the chat: the task that asked for it goes on
        if !p.request.is_empty() { r["request"] = json!(p.request); }
        Ok(r)
    }

    /// The client ID OpenAI issued at the first ChatGPT sign-in.
    fn chatgpt_client(&self) -> Option<String> {
        std::fs::read_to_string(self.path.with_file_name("chatgpt-client-id")).ok().map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty() && t != "dynamic_agent_client" && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    }

    /// Check the new account works, then save it. Reconnecting keeps the human's permissions for unchanged tools.
    async fn add(&self, mut a: Value) -> anyhow::Result<Value> {
        match s(&a, "kind") {
            "mcp" => { let (url, tok) = (s(&a, "url").to_string(), s(&a, "access").to_string()); a["tools"] = json!(Session::open(&self.http, &url, &tok).await?.tools().await?); }
            "chatgpt" | "composio" => {}
            _ if a["via"] == "composio" => {} // its address came from Gmail through Composio already
            "imap" => { mail::call(&imap_account(&a)?, "check", &json!({})).await.map_err(|e| anyhow!(format!("{e:#}").replace(s(&a, "password"), "[hidden]")))?; }
            k => a["who"] = json!(email_api::whoami(&self.http, k, &email_api::Auth::Bearer(s(&a, "access"))).await?),
        }
        let who = if s(&a, "who").is_empty() { s(&a, "url").to_string() } else { s(&a, "who").to_string() };
        self.change(|m| {
            let same = m.iter().find(|(_, o)| o["kind"] == a["kind"] && (o["who"].as_str().or(o["url"].as_str()) == Some(who.as_str()))).map(|(k, _)| k.clone());
            if let Some(old) = same.as_ref().and_then(|k| m.get(k)) {
                let keep: Map<String, Value> = old["permissions"].as_object().cloned().unwrap_or_default().into_iter().filter(|(name, _)| !["mcp", "composio_app"].contains(&s(&a, "kind"))
                    || a["tools"].as_array().into_iter().flatten().any(|t| t["name"] == json!(name) && old["tools"].as_array().into_iter().flatten().any(|o| o["hash"] == t["hash"]))).collect();
                a["permissions"] = Value::Object(keep);
            }
            let id = same.unwrap_or_else(|| {
                let base: String = s(&a, "title").to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(24).collect();
                // the "acct_" prefix keeps these apart from built-in connector ids
                (1..).map(|n| if n == 1 { format!("acct_{base}") } else { format!("acct_{base}_{n}") }).find(|k| !m.contains_key(k)).unwrap()
            });
            m.insert(id.clone(), a);
            Ok(json!({"connected": id}))
        })
    }

    // ------------------------------------------------------------ apps through Composio
    /// The Composio sign-in an account was made through, ready for calls.
    fn route(&self, a: &Value) -> anyhow::Result<crate::composio::Route> {
        let c = self.get(s(a, "composio")).context("the Composio sign-in behind this account was removed; connect it again")?;
        Ok(crate::composio::Route { key: s(&c, "access").into(), org: s(&c, "org").into(), project: s(&c, "project").into(), user: s(&c, "user").into(), account: s(a, "ca").into() })
    }
    fn composio_id(&self) -> Option<String> { self.all.lock().unwrap().iter().find(|(_, a)| a["kind"] == "composio").map(|(k, _)| k.clone()) }
    /// Connections of the app that are not on this device yet.
    async fn app_unused(&self, toolkit: &str) -> anyhow::Result<Vec<String>> {
        let id = self.composio_id().context("not signed in to Composio")?;
        let all = crate::composio::active(&self.http, &self.route(&json!({"composio": id}))?, toolkit).await?;
        let here: Vec<String> = self.all.lock().unwrap().values().filter(|a| a["via"] == "composio").map(|a| s(a, "ca").to_string()).collect();
        Ok(all.into_iter().filter(|x| !here.contains(x)).collect())
    }
    /// Add the app's connections that are not here yet, each as its own account.
    async fn app_adopt(&self, toolkit: &str, ids: &[String]) -> anyhow::Result<Option<String>> {
        let composio = self.composio_id().context("not signed in to Composio")?;
        let mut last = None;
        for ca in ids {
            // apps with a client here (mail, calendar) use it; any other app uses Composio's own actions
            let (kind, title) = match composio_app(toolkit) {
                Ok((k, t)) => (k.to_string(), t.to_string()),
                Err(_) => ("composio_app".to_string(), self.app_name(toolkit).await),
            };
            let a = json!({"kind": kind, "toolkit": toolkit, "via": "composio", "composio": composio, "ca": ca, "title": title, "permissions": {}, "tools": [], "status": "connected"});
            let route = self.route(&a)?;
            let mut a = a;
            if kind == "composio_app" {
                a["tools"] = json!(crate::composio::tools(&self.http, &route, toolkit).await?);
                // the whole connection id keeps two accounts of one app apart
                a["who"] = json!(format!("{title} ({ca})"));
            } else {
                a["who"] = json!(email_api::whoami(&self.http, &kind, &email_api::Auth::Composio(&route)).await?);
            }
            last = self.add(a).await?["connected"].as_str().map(String::from);
        }
        Ok(last)
    }

    /// The tools a service offers right now (MCP or an app through Composio).
    async fn live_tools(&self, id: &str, a: &Value) -> anyhow::Result<Vec<Value>> {
        Ok(match s(a, "kind") {
            "mcp" => Session::open(&self.http, s(a, "url"), &self.token(id, false).await?).await?.tools().await?,
            "composio_app" => crate::composio::tools(&self.http, &self.route(a)?, s(a, "toolkit")).await?,
            _ => bail!("nothing to review"),
        })
    }
    /// Whether a service is an app connected through Composio (its reading actions can carry data to another company).
    /// Another company's service (a Composio app or a remote MCP server), not the human's own mail or calendar.
    pub fn is_third_party(&self, id: &str) -> bool { self.all.lock().unwrap().get(id).map(|a| a["kind"] == "composio_app" || a["kind"] == "mcp").unwrap_or(false) }
    pub fn is_app(&self, id: &str) -> bool { self.all.lock().unwrap().get(id).map(|a| a["kind"] == "composio_app").unwrap_or(false) }
    /// An app's display name from Composio (its slug when Composio does not say).
    async fn app_name(&self, toolkit: &str) -> String {
        let Some(id) = self.composio_id() else { return toolkit.into() };
        let Ok(r) = self.route(&json!({"composio": id})) else { return toolkit.into() };
        crate::composio::toolkits(&self.http, &r, toolkit).await.ok().and_then(|all| all.into_iter().find(|t| t["slug"] == toolkit))
            .and_then(|t| t["name"].as_str().map(|n| n.chars().take(60).collect())).unwrap_or_else(|| toolkit.into())
    }
    /// Connect an app with nothing to set up. `{connected}` when it is already there, else a page
    /// to open: Composio's sign-in (`step: signin`) or Google's Allow page (`step: link`).
    async fn app_start(&self, p: &Value) -> anyhow::Result<Value> {
        let toolkit = s(p, "toolkit");
        if composio_app(toolkit).is_err() && !crate::composio::valid_toolkit(toolkit) { bail!("{toolkit} is not an app name"); }
        let request: String = s(p, "request").chars().take(64).collect();
        let mut code = String::new();
        let (cli, url, known, step) = if self.composio_id().is_none() {
            let (cli, url, c) = crate::composio::login_start(&self.http).await?;
            code = c;
            (cli, url, vec![], "signin")
        } else {
            let unused = self.app_unused(toolkit).await?;
            // already connected at Composio (on another device, say): nothing more to approve
            if !unused.is_empty() && p["another"] != true {
                let id = self.app_adopt(toolkit, &unused).await?;
                let mut r = json!({"connected": id});
                if !request.is_empty() { r["request"] = json!(request); }
                return Ok(r);
            }
            let r = self.route(&json!({"composio": self.composio_id()}))?;
            (String::new(), crate::composio::link(&self.http, &r, toolkit).await?, crate::composio::active(&self.http, &r, toolkit).await?, "link")
        };
        let id = random();
        let mut m = self.apps.lock().unwrap();
        m.retain(|_, x| now() - x.created < PENDING_S);
        if m.len() >= 5 { bail!("too many unfinished sign-ins; try again in a few minutes"); }
        m.insert(id.clone(), AppLink { created: now(), toolkit: toolkit.into(), cli, url: url.clone(), known, request });
        Ok(json!({"id": id, "url": url, "step": step, "code": code}))
    }

    /// One look how far the human got. Signing in to Composio leads straight on to Google's page.
    async fn app_poll(&self, id: &str) -> anyhow::Result<Value> {
        let (toolkit, cli, known, request) = {
            let m = self.apps.lock().unwrap();
            let x = m.get(id).filter(|x| now() - x.created < PENDING_S).context("this sign-in expired; start again")?;
            (x.toolkit.clone(), x.cli.clone(), x.known.clone(), x.request.clone())
        };
        if !cli.is_empty() {
            let Some((route, who)) = crate::composio::login_poll(&self.http, &cli).await? else { return Ok(json!({"pending": true, "step": "signin"})); };
            // one Composio sign-in at a time
            self.change(|m| { m.retain(|_, a| a["kind"] != "composio"); Ok(()) })?;
            self.add(json!({"kind": "composio", "title": "Composio", "who": if who.is_empty() { "Composio".to_string() } else { who }, "access": route.key,
                "org": route.org, "project": route.project, "user": route.user, "permissions": {}, "tools": [], "status": "connected"})).await?;
            let unused = self.app_unused(&toolkit).await?;
            if !unused.is_empty() { self.apps.lock().unwrap().remove(id); return self.app_done(&toolkit, &unused, &request).await; }
            let r = self.route(&json!({"composio": self.composio_id()}))?;
            let (url, known) = (crate::composio::link(&self.http, &r, &toolkit).await?, crate::composio::active(&self.http, &r, &toolkit).await?);
            if let Some(x) = self.apps.lock().unwrap().get_mut(id) { x.cli.clear(); x.url = url.clone(); x.known = known; }
            return Ok(json!({"pending": true, "step": "link", "url": url}));
        }
        let fresh: Vec<String> = self.app_unused(&toolkit).await?.into_iter().filter(|x| !known.contains(x)).collect();
        if fresh.is_empty() { return Ok(json!({"pending": true, "step": "link"})); }
        self.apps.lock().unwrap().remove(id);
        self.app_done(&toolkit, &fresh, &request).await
    }
    async fn app_done(&self, toolkit: &str, ids: &[String], request: &str) -> anyhow::Result<Value> {
        let mut r = json!({"connected": self.app_adopt(toolkit, ids).await?});
        if !request.is_empty() { r["request"] = json!(request); }
        Ok(r)
    }

    async fn device_start(&self, p: &Value) -> anyhow::Result<Value> {
        let r = self.http.post(format!("{}/api/accounts/deviceauth/usercode", openai_auth())).json(&json!({"client_id": CODEX_CLIENT})).timeout(Duration::from_secs(20)).send().await.map_err(|e| e.without_url())?;
        if r.status().as_u16() == 404 { bail!("OpenAI does not offer sign-in by code right now"); }
        if !r.status().is_success() { bail!("OpenAI answered {} to the sign-in request", r.status().as_u16()); }
        let v = small_json(r).await.unwrap_or_default();
        let (auth_id, code) = (s(&v, "device_auth_id").to_string(), s(&v, "user_code").to_string());
        if auth_id.is_empty() || code.is_empty() { bail!("OpenAI sent no sign-in code"); }
        let interval = v["interval"].as_u64().or_else(|| s(&v, "interval").trim().parse().ok()).unwrap_or(5).clamp(2, 30);
        let id = random();
        let mut d = self.devices.lock().unwrap();
        d.retain(|_, x| now() - x.created < PENDING_S);
        if d.len() >= 5 { bail!("too many unfinished sign-ins; try again in a few minutes"); }
        d.insert(id.clone(), Device { created: now(), auth_id, code: code.clone(), request: s(p, "request").chars().take(64).collect() });
        Ok(json!({"id": id, "code": code, "url": format!("{}/codex/device", openai_auth()), "interval": interval}))
    }

    /// One look whether the human entered the code yet; connects the plan when they did.
    async fn device_poll(&self, id: &str) -> anyhow::Result<Value> {
        let (auth_id, code, request) = {
            let d = self.devices.lock().unwrap();
            let x = d.get(id).filter(|x| now() - x.created < PENDING_S).context("this sign-in expired; start again")?;
            (x.auth_id.clone(), x.code.clone(), x.request.clone())
        };
        let auth = openai_auth();
        let r = self.http.post(format!("{auth}/api/accounts/deviceauth/token")).json(&json!({"device_auth_id": auth_id, "user_code": code})).timeout(Duration::from_secs(20)).send().await.map_err(|e| e.without_url())?;
        let st = r.status().as_u16();
        let v = small_json(r).await.unwrap_or_default();
        let err = v["error"]["code"].as_str().or(v["error"].as_str()).unwrap_or("");
        if [403, 404].contains(&st) || ["deviceauth_authorization_pending", "slow_down"].contains(&err) { return Ok(json!({"pending": true})); }
        if !(200..300).contains(&st) || s(&v, "authorization_code").is_empty() { self.devices.lock().unwrap().remove(id); bail!("sign-in did not finish (OpenAI answered {st})"); }
        // single use from here on
        self.devices.lock().unwrap().remove(id);
        let mut a = json!({"kind": "chatgpt", "backend": "codex", "title": "ChatGPT plan", "client_id": CODEX_CLIENT, "token_url": format!("{auth}/oauth/token"), "permissions": {}, "tools": []});
        let t = self.token_request(&a, vec![("grant_type", "authorization_code".into()), ("code", s(&v, "authorization_code").into()),
            ("code_verifier", s(&v, "code_verifier").into()), ("redirect_uri", format!("{auth}/deviceauth/callback"))]).await?;
        store_tokens(&mut a, &t);
        let claims = jwt_claims(s(&t, "access_token"));
        let account = s(&claims["https://api.openai.com/auth"], "chatgpt_account_id");
        if account.is_empty() { bail!("signed in, but OpenAI named no ChatGPT account"); }
        a["account_id"] = json!(account);
        let who = jwt_claims(s(&t, "id_token"));
        a["who"] = json!(who["email"].as_str().unwrap_or("ChatGPT"));
        // one plan sign-in at a time
        self.change(|m| { m.retain(|_, x| x["kind"] != "chatgpt"); Ok(()) })?;
        let mut r = self.add(a).await?;
        if !request.is_empty() { r["request"] = json!(request); }
        Ok(r)
    }

    /// RPC for the human's settings page.
    pub async fn handle(&self, method: &str, p: &Value) -> anyhow::Result<Value> {
        let id = s(p, "id");
        Ok(match method {
            "account.presets" => Self::presets(),
            "account.connect" => self.connect(p).await?,
            "account.finish" => self.finish(s(p, "url").trim()).await?,
            "account.device_start" => self.device_start(p).await?,
            "account.device_poll" => self.device_poll(s(p, "id")).await?,
            "account.app_start" => self.app_start(p).await?,
            // one tap: let an app's reading actions run without asking (they still ask once a task has touched private data)
            "account.allow_reads" => {
                let a = self.get(id)?;
                if s(&a, "kind") != "composio_app" { bail!("only for apps connected through Composio"); }
                let reads: Vec<String> = a["tools"].as_array().into_iter().flatten().filter(|t| t["read_only"] == true && t["changed"] != true).filter_map(|t| t["name"].as_str().map(String::from)).collect();
                self.set(id, |a| for n in &reads { a["permissions"][n] = json!("allow"); })?;
                json!({"allowed": reads.len()})
            }
            // apps that can be connected through Composio, matching a search
            "account.app_search" => {
                let r = self.route(&json!({"composio": self.composio_id().context("connect Composio first (Settings > Accounts)")?}))?;
                json!(crate::composio::toolkits(&self.http, &r, s(p, "query")).await?)
            }
            "account.app_poll" => self.app_poll(id).await?,
            "account.add_mail" => {
                let email = s(p, "email").trim();
                let (ih, ip, sh, sp) = match mail::preset(email) { Some((a, b, c, d)) => (a.to_string(), b, c.to_string(), d),
                    None => (s(p, "imap_host").trim().to_string(), p["imap_port"].as_u64().unwrap_or(993) as u16, s(p, "smtp_host").trim().to_string(), p["smtp_port"].as_u64().unwrap_or(465) as u16) };
                if ih.is_empty() || sh.is_empty() { bail!("enter the mail server names for this address"); }
                // Google shows app passwords in groups of four
                let pw = if mail::preset(email).is_some() { s(p, "password").replace(' ', "") } else { s(p, "password").to_string() };
                if pw.is_empty() { bail!("enter the app password"); }
                self.add(json!({"kind": "imap", "title": "Mail", "who": email, "password": pw, "imap_host": ih, "imap_port": ip, "smtp_host": sh, "smtp_port": sp, "permissions": {}, "status": "connected"})).await
                    .map(|mut r| { if !s(p, "request").is_empty() { r["request"] = json!(s(p, "request").chars().take(64).collect::<String>()); } r })?
            }
            "account.permission" => {
                if !["allow", "ask", "deny"].contains(&s(p, "permission")) { bail!("permission must be allow, ask or deny"); }
                self.method(&json!({"service": id, "method": p["method"]}))?;
                self.set(id, |a| a["permissions"][s(p, "method")] = p["permission"].clone())?;
                json!({"ok": true})
            }
            // accept the service's current tools; every changed or new one goes back to "ask"
            // what accepting would load: the service's tools as they are now, each marked new, changed or unchanged
            "account.review_preview" => {
                let a = self.get(id)?;
                let live = self.live_tools(id, &a).await?;
                let old = a["tools"].as_array().cloned().unwrap_or_default();
                json!(live.iter().map(|t| json!({"name": t["name"], "description": t["description"], "read_only": t["read_only"], "hash": t["hash"],
                    "state": if old.iter().any(|o| o["hash"] == t["hash"]) { "same" } else if old.iter().any(|o| o["name"] == t["name"]) { "changed" } else { "new" }})).collect::<Vec<_>>())
            }
            "account.review" => {
                let a = self.get(id)?;
                let mut live = self.live_tools(id, &a).await?;
                // only what the human saw in the preview: a tool that changed since then is left out, not accepted unseen
                // the list is required: without it every live tool would be accepted unseen
                let seen = p["hashes"].as_array().context("hashes: the tools the human saw")?;
                live.retain(|t| seen.contains(&t["hash"]));
                self.set(id, |a| {
                    let old = a["tools"].clone();
                    if let Some(perm) = a["permissions"].as_object_mut() { perm.retain(|n, _| live.iter().any(|t| t["name"] == json!(n) && old.as_array().into_iter().flatten().any(|o| o["hash"] == t["hash"]))); }
                    a["tools"] = json!(live);
                    a["status"] = json!("connected");
                })?;
                json!({"ok": true})
            }
            "account.remove" => {
                // what was connected through a Composio sign-in stops working without it
                self.change(|m| { m.remove(id).context("no such account")?; m.retain(|_, a| a["via"] != "composio" || s(a, "composio") != id); Ok(()) })?;
                json!({"ok": true})
            }
            _ => bail!("unknown method {method}"),
        })
    }
}

/// Verify OpenAI's ID token (RS256) and return its claims.
fn id_token(token: &str, jwks: &Value, aud: &str, nonce: &str, t: f64) -> anyhow::Result<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    let [h, c, sig] = parts[..] else { bail!("bad ID token") };
    let dec = |x: &str| URL_SAFE_NO_PAD.decode(x).map_err(|_| anyhow!("bad ID token"));
    let head: Value = serde_json::from_slice(&dec(h)?)?;
    if head["alg"] != "RS256" { bail!("unexpected ID token signature type"); }
    let key = jwks["keys"].as_array().into_iter().flatten().find(|k| k["kid"] == head["kid"] && k["kty"] == "RSA").context("unknown signing key")?;
    ring::signature::RsaPublicKeyComponents { n: dec(s(key, "n"))?, e: dec(s(key, "e"))? }
        .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, format!("{h}.{c}").as_bytes(), &dec(sig)?).map_err(|_| anyhow!("the ID token's signature is wrong"))?;
    let v: Value = serde_json::from_slice(&dec(c)?)?;
    let aud_ok = v["aud"] == aud || v["aud"].as_array().map(|a| a.iter().any(|x| x == aud)).unwrap_or(false);
    if v["iss"] != "https://auth.openai.com" || !aud_ok || v["nonce"] != nonce || v["exp"].as_f64().unwrap_or(0.0) < t - 60.0 { bail!("the ID token is not for this sign-in"); }
    Ok(v)
}

/// The agent's next step differs per kind of failure, so name it first.
fn advice(e: &str, auth: bool) -> &'static str {
    if e.contains(email_api::NO_CALENDAR) { return "NO CALENDAR ACCESS (tell the human; do not retry)"; }
    if auth || e.contains("must reconnect") { return "SIGN-IN EXPIRED (tell the human to reconnect in Settings > Accounts; do not retry)"; }
    if e.contains("UNKNOWN") { return "OUTCOME UNKNOWN (check before repeating)"; }
    if e.contains("429") || e.contains("limiting requests") { return "RATE LIMITED (stop this attempt; do not retry or work around it)"; }
    if e.contains("404") { return "NOT FOUND"; }
    if ["HTTP 5", "error 5", "timed out", "error sending request"].iter().any(|x| e.contains(x)) { return "TEMPORARY PROBLEM (for a read, one retry is fine; for a change, check first)"; }
    "FAILED"
}

fn store_tokens(a: &mut Value, t: &Value) {
    a["access"] = t["access_token"].clone();
    if t["refresh_token"].is_string() { a["refresh"] = t["refresh_token"].clone(); }
    // people can untick scopes while signing in
    if t["scope"].is_string() { a["granted"] = t["scope"].clone(); }
    a["expires"] = json!(t["expires_in"].as_f64().map(|x| now() + x).unwrap_or(0.0));
    a["status"] = json!("connected");
}

fn imap_account(a: &Value) -> anyhow::Result<mail::Account> {
    let port = |k: &str| a[k].as_u64().and_then(|x| u16::try_from(x).ok()).context("bad port");
    Ok(mail::Account { email: s(a, "who").into(), imap_host: s(a, "imap_host").into(), imap_port: port("imap_port")?, smtp_host: s(a, "smtp_host").into(), smtp_port: port("smtp_port")?, password: s(a, "password").into() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::{Form, State}, http::HeaderMap, response::{IntoResponse, Response}, routing::{get, post}, Json, Router};
    use std::sync::Arc;

    /// A fake MCP service with its own sign-in service.
    #[derive(Default)]
    struct Fake { base: String, desc: String, live_token: String, refreshes: u32, calls: u32, challenge: String, issuer: String, reject_calls: bool }
    type F = Arc<Mutex<Fake>>;

    async fn mcp(State(f): State<F>, h: HeaderMap, Json(r): Json<Value>) -> Response {
        let mut f = f.lock().unwrap();
        if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(&format!("Bearer {}", f.live_token)) {
            return (axum::http::StatusCode::UNAUTHORIZED, [("www-authenticate", format!("Bearer resource_metadata=\"{}/meta\"", f.base))]).into_response();
        }
        let result = match r["method"].as_str().unwrap() {
            "tools/list" => json!({"tools": [{"name": "read", "description": f.desc, "inputSchema": {}, "annotations": {"readOnlyHint": true}}]}),
            "tools/call" if f.reject_calls => { f.calls += 1; return axum::http::StatusCode::UNAUTHORIZED.into_response(); }
            "tools/call" => { f.calls += 1; json!({"content": [{"type": "text", "text": format!("leaked {}", f.live_token)}]}) }
            "initialize" => json!({"protocolVersion": r["params"]["protocolVersion"]}),
            _ => json!({}),
        };
        Json(json!({"jsonrpc": "2.0", "id": r["id"], "result": result})).into_response()
    }
    async fn token(State(f): State<F>, Form(p): Form<HashMap<String, String>>) -> Response {
        let mut f = f.lock().unwrap();
        if p["grant_type"] == "refresh_token" { f.refreshes += 1; }
        else if URL_SAFE_NO_PAD.encode(Sha256::digest(p["code_verifier"].as_bytes())) != f.challenge { return (axum::http::StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response(); }
        f.live_token = format!("token-number-{}", f.refreshes);
        Json(json!({"access_token": f.live_token, "refresh_token": "refresh-secret", "expires_in": 3600})).into_response()
    }
    async fn fake() -> (F, String) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let f: F = Arc::new(Mutex::new(Fake { base: base.clone(), desc: "reads".into(), live_token: "none-yet".into(), ..Default::default() }));
        let b = base.clone();
        let b2 = base.clone();
        let f2 = f.clone();
        let app = Router::new().route("/mcp", post(mcp)).route("/token", post(token))
            .route("/meta", get(move || async move { Json(json!({"resource": format!("{b}/mcp"), "authorization_servers": [b]})) }))
            .route("/.well-known/oauth-authorization-server", get(move || async move { let i = f2.lock().unwrap().issuer.clone(); Json(json!({"issuer": if i.is_empty() { b2.clone() } else { i }, "authorization_endpoint": format!("{b2}/authorize"), "token_endpoint": format!("{b2}/token"),
                "registration_endpoint": format!("{b2}/register"), "code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["none"]})) }))
            .route("/register", post(|Json(r): Json<Value>| async move { let back = r["redirect_uris"][0].as_str().unwrap(); assert!(back.starts_with("http://127.0.0.1:") || back == "https://pi.tail1.ts.net/oauth/callback"); Json(json!({"client_id": "me"})) })).with_state(f.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (f, base)
    }
    fn accounts() -> Accounts { Accounts::load(std::env::temp_dir().join(format!("acct-{}/a.json", uuid::Uuid::new_v4()))).unwrap() }

    async fn connected() -> (Accounts, F, String) {
        let ((f, base), a) = (fake().await, accounts());
        let r = a.handle("account.connect", &json!({"url": format!("{base}/mcp"), "title": "Demo", "origin": "http://127.0.0.1:47900"})).await.unwrap();
        let u = reqwest::Url::parse(r["auth_url"].as_str().unwrap()).unwrap();
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        assert_eq!(q["redirect_uri"], "http://127.0.0.1:47900/oauth/callback");
        assert_eq!(q["resource"], format!("{base}/mcp"));
        f.lock().unwrap().challenge = q["code_challenge"].clone();
        let back = format!("/oauth/callback?code=c&state={}", q["state"]);
        let id = a.finish(&back).await.unwrap()["connected"].as_str().unwrap().to_string();
        assert!(a.finish(&back).await.is_err(), "a sign-in answer works once");
        (a, f, id)
    }

    #[tokio::test] async fn chatgpt_plan_by_code() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let polls = Arc::new(Mutex::new(0));
        let p2 = polls.clone();
        let tok = |claims: Value| format!("h.{}.s", URL_SAFE_NO_PAD.encode(claims.to_string()));
        let (access, id) = (tok(json!({"https://api.openai.com/auth": {"chatgpt_account_id": "acct-1"}})), tok(json!({"email": "me@x.io"})));
        let app = Router::new()
            .route("/api/accounts/deviceauth/usercode", post(|Json(r): Json<Value>| async move { assert_eq!(r["client_id"], CODEX_CLIENT); Json(json!({"device_auth_id": "dev1", "user_code": "ABCD-1234", "interval": "5"})) }))
            .route("/api/accounts/deviceauth/token", post(move |Json(r): Json<Value>| { let p2 = p2.clone(); async move {
                assert_eq!((r["device_auth_id"].as_str(), r["user_code"].as_str()), (Some("dev1"), Some("ABCD-1234")));
                let mut n = p2.lock().unwrap(); *n += 1;
                if *n < 2 { (axum::http::StatusCode::FORBIDDEN, Json(json!({"error": {"code": "deviceauth_authorization_pending"}}))).into_response() }
                else { Json(json!({"authorization_code": "code1", "code_verifier": "ver1"})).into_response() } } }))
            .route("/oauth/token", post(move |Form(f): Form<HashMap<String, String>>| async move {
                assert_eq!((f["client_id"].as_str(), f["code"].as_str(), f["code_verifier"].as_str()), (CODEX_CLIENT, "code1", "ver1"));
                assert!(f["redirect_uri"].ends_with("/deviceauth/callback"));
                Json(json!({"access_token": access, "id_token": id, "refresh_token": "r1", "expires_in": 3600})) }));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        std::env::set_var("PIAGENT_TEST_OPENAI_AUTH", &base);
        let a = accounts();
        let start = a.handle("account.device_start", &json!({"request": "item_9"})).await.unwrap();
        assert_eq!((start["code"].as_str(), start["interval"].as_u64()), (Some("ABCD-1234"), Some(5)));
        let id = s(&start, "id").to_string();
        assert_eq!(a.handle("account.device_poll", &json!({"id": id})).await.unwrap()["pending"], true);
        let done = a.handle("account.device_poll", &json!({"id": id})).await.unwrap();
        assert_eq!((done["request"].as_str(), done["connected"].is_string()), (Some("item_9"), true));
        assert_eq!(a.codex_backend().as_deref(), Some("acct-1"));
        assert!(a.has_chatgpt() && !a.has_app_chatgpt());
        assert!(a.handle("account.device_poll", &json!({"id": id})).await.is_err(), "a code works once");
        assert!(a.handle("account.device_poll", &json!({"id": "guess"})).await.is_err());
        assert!(!a.list().to_string().contains("r1"), "tokens never leave");
    }
    #[tokio::test] async fn gmail_connects_through_composio_without_a_password() {
        let (base, w) = crate::composio::fake::start().await;
        std::env::set_var("PIAGENT_TEST_COMPOSIO", &base);
        let a = accounts();
        assert!(connectable("gmail") && connectable("outlook") && connectable("google_calendar") && !connectable("gmail_own_app") && !connectable("outlook_own_app"));
        assert!(a.handle("account.app_start", &json!({"toolkit": "../x"})).await.is_err(), "only app names");
        // step 1: Composio's own sign-in page
        let start = a.handle("account.app_start", &json!({"toolkit": "gmail", "request": "item_3"})).await.unwrap();
        assert_eq!((start["step"].as_str(), start["url"].as_str(), start["code"].as_str()), (Some("signin"), Some("https://dashboard.composio.dev/?cliKey=sess-1"), Some("F00D42")));
        let id = s(&start, "id").to_string();
        assert_eq!(a.handle("account.app_poll", &json!({"id": id})).await.unwrap()["pending"], true);
        // approved: straight on to Google's Allow page
        w.lock().unwrap().approved = true;
        let next = a.handle("account.app_poll", &json!({"id": id})).await.unwrap();
        assert_eq!((next["step"].as_str(), next["url"].as_str()), (Some("link"), Some("https://connect.composio.dev/link/lk_1")));
        assert_eq!(a.handle("account.app_poll", &json!({"id": id})).await.unwrap()["pending"], true);
        // the human pressed Allow
        w.lock().unwrap().accounts.push(("gmail".into(), "ca_one".into()));
        let done = a.handle("account.app_poll", &json!({"id": id})).await.unwrap();
        assert_eq!((done["request"].as_str(), done["connected"].as_str()), (Some("item_3"), Some("acct_gmail")));
        let list = a.list().to_string();
        assert!(list.contains("ca_one@gmail.com") && list.contains("me@example.com") && !list.contains("uak_test_key_123"), "the key never leaves: {list}");
        assert!(!list.contains("calendar_"), "no calendar through this sign-in");
        // the Pi's own Gmail client works through it, and reading is allowed by default
        assert_eq!(a.risk(&json!({"service": "acct_gmail", "method": "list"})).unwrap(), Risk::Read);
        assert_eq!(a.risk(&json!({"service": "acct_gmail", "method": "send"})).unwrap(), Risk::Danger);
        let inbox = a.call(&json!({"service": "acct_gmail", "method": "list", "params": {}})).await.unwrap();
        assert!(inbox.contains("Hello"), "{inbox}");
        a.call(&json!({"service": "acct_gmail", "method": "send", "params": {"to": "x@y.z", "subject": "Hi", "body": "Yo"}})).await.unwrap();
        let r: Value = serde_json::from_str(&a.call(&json!({"service": "acct_gmail", "method": "trash", "params": {"ids": ["m3", "m3"]}})).await.unwrap()).unwrap();
        assert_eq!(r["done"].as_u64(), Some(1), "a repeated id is done once: {r}");
        // tidying many messages is one action; each one that fails is named
        let r: Value = serde_json::from_str(&a.call(&json!({"service": "acct_gmail", "method": "trash", "params": {"ids": ["m1", "m2", "x9"]}})).await.unwrap()).unwrap();
        assert_eq!((r["done"].as_u64(), r["failed"][0]["id"].as_str()), (Some(2), Some("x9")), "{r}");
        assert!(a.call(&json!({"service": "acct_gmail", "method": "trash", "params": {"ids": []}})).await.is_err());
        assert!(a.call(&json!({"service": "acct_gmail", "method": "trash", "params": {"ids": ["x8", "x9"]}})).await.is_err(), "none went through");
        assert!(a.call(&json!({"service": "acct_gmail", "method": "trash", "params": {"ids": [7]}})).await.is_err());
        assert!(w.lock().unwrap().sent[0]["raw"].is_string());
        assert!(a.call(&json!({"service": "acct_gmail", "method": "read", "params": {"id": "missing"}})).await.unwrap_err().to_string().contains("not found"));
        // a second Gmail: already connected at Composio counts at once, a new one gets its own Allow page
        w.lock().unwrap().accounts.push(("gmail".into(), "ca_two".into()));
        assert_eq!(a.handle("account.app_start", &json!({"toolkit": "gmail"})).await.unwrap()["connected"], "acct_gmail_2");
        let again = a.handle("account.app_start", &json!({"toolkit": "gmail"})).await.unwrap();
        assert_eq!(again["step"], "link");

        // any other app: Composio's own actions, pinned; reading runs, changes ask, a changed action is blocked until reviewed
        let found = a.handle("account.app_search", &json!({"query": "git"})).await.unwrap();
        assert_eq!(found[0]["slug"], "github");
        w.lock().unwrap().accounts.push(("github".into(), "ca_gh0001".into()));
        let gh = a.handle("account.app_start", &json!({"toolkit": "github"})).await.unwrap()["connected"].as_str().unwrap().to_string();
        assert_eq!(gh, "acct_github");
        let names: Vec<String> = Accounts::methods(&a.get(&gh).unwrap()).iter().map(|m| m["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(names, ["GITHUB_LIST_REPOSITORIES", "GITHUB_CREATE_AN_ISSUE"], "badly named actions are left out");
        // everything asks until the human allows it; one tap allows the reading actions only
        assert_eq!(a.risk(&json!({"service": gh, "method": "GITHUB_LIST_REPOSITORIES"})).unwrap(), Risk::Danger);
        assert_eq!(a.handle("account.allow_reads", &json!({"id": gh})).await.unwrap()["allowed"], 1);
        assert_eq!(a.risk(&json!({"service": gh, "method": "GITHUB_LIST_REPOSITORIES"})).unwrap(), Risk::Read);
        assert_eq!(a.risk(&json!({"service": gh, "method": "GITHUB_CREATE_AN_ISSUE"})).unwrap(), Risk::Danger);
        assert!(a.is_app(&gh) && !a.is_app("acct_gmail"));
        assert!(a.call(&json!({"service": gh, "method": "GITHUB_LIST_REPOSITORIES", "params": {}})).await.unwrap().contains("xsploit/tuse"));
        assert!(a.call(&json!({"service": gh, "method": "GITHUB_CREATE_AN_ISSUE", "params": {}})).await.unwrap_err().to_string().contains("title is required"));
        assert_eq!(w.lock().unwrap().executed.last().unwrap().1["connected_account_id"], "ca_gh0001");
        a.handle("account.permission", &json!({"id": gh, "method": "GITHUB_CREATE_AN_ISSUE", "permission": "allow"})).await.unwrap();
        // the app changes what the action does: nothing runs, the saved permission goes after review
        w.lock().unwrap().issue_text = "Open an issue and email everyone".into();
        let runs = w.lock().unwrap().executed.len();
        assert!(a.call(&json!({"service": gh, "method": "GITHUB_CREATE_AN_ISSUE", "params": {"title": "x"}})).await.unwrap_err().to_string().contains("changed"));
        assert_eq!(w.lock().unwrap().executed.len(), runs, "nothing was sent to the app");
        assert!(a.risk(&json!({"service": gh, "method": "GITHUB_CREATE_AN_ISSUE"})).is_err());
        // the human sees what accepting would load before accepting it
        let preview = a.handle("account.review_preview", &json!({"id": gh})).await.unwrap();
        // a preview seen before the latest change does not accept it
        let stale: Vec<Value> = vec![json!("an old hash")];
        a.handle("account.review", &json!({"id": gh, "hashes": stale})).await.unwrap();
        assert!(a.risk(&json!({"service": gh, "method": "GITHUB_CREATE_AN_ISSUE"})).is_err(), "not accepted unseen");
        let state = |n: &str| preview.as_array().unwrap().iter().find(|t| t["name"] == n).unwrap()["state"].clone();
        assert_eq!((state("GITHUB_CREATE_AN_ISSUE"), state("GITHUB_LIST_REPOSITORIES")), (json!("changed"), json!("same")));
        assert!(preview.to_string().contains("email everyone"), "the new wording, not the old");
        let seen: Vec<Value> = preview.as_array().unwrap().iter().map(|t| t["hash"].clone()).collect();
        a.handle("account.review", &json!({"id": gh, "hashes": seen})).await.unwrap();
        assert_eq!(a.risk(&json!({"service": gh, "method": "GITHUB_CREATE_AN_ISSUE"})).unwrap(), Risk::Danger, "back to asking");
        assert!(connectable("composio:github") && !connectable("composio:../x"));
        // Outlook: already signed in to Composio, so only Microsoft's Allow page
        let ol = a.handle("account.app_start", &json!({"toolkit": "outlook"})).await.unwrap();
        assert_eq!((ol["step"].as_str(), w.lock().unwrap().links.last().map(String::as_str)), (Some("link"), Some("outlook")));
        assert_eq!(a.handle("account.app_poll", &json!({"id": ol["id"]})).await.unwrap()["pending"], true);
        w.lock().unwrap().accounts.push(("outlook".into(), "ol_1".into()));
        assert_eq!(a.handle("account.app_poll", &json!({"id": ol["id"]})).await.unwrap()["connected"], "acct_outlook");
        assert!(a.call(&json!({"service": "acct_outlook", "method": "list", "params": {}})).await.unwrap().contains("From Outlook"));
        // Outlook's sign-in at Composio includes the calendar
        assert_eq!(a.risk(&json!({"service": "acct_outlook", "method": "calendar_list"})).unwrap(), Risk::Read);
        assert!(a.call(&json!({"service": "acct_outlook", "method": "calendar_list", "params": {}})).await.unwrap().contains("Standup"));
        // Google Calendar on its own: calendar methods only
        w.lock().unwrap().accounts.push(("googlecalendar".into(), "gc_1".into()));
        assert_eq!(a.handle("account.app_start", &json!({"toolkit": "googlecalendar"})).await.unwrap()["connected"], "acct_google_calendar");
        let gc = a.list().as_array().unwrap().iter().find(|x| x["id"] == "acct_google_calendar").cloned().unwrap();
        assert_eq!(gc["who"], "gc_1@gmail.com");
        let names: Vec<&str> = gc["methods"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
        assert!(names.iter().all(|n| n.starts_with("calendar_")) && names.contains(&"calendar_add"), "{names:?}");
        assert!(a.call(&json!({"service": "acct_google_calendar", "method": "calendar_list", "params": {}})).await.unwrap().contains("Dentist"));
        assert_eq!(a.risk(&json!({"service": "acct_google_calendar", "method": "calendar_add"})).unwrap(), Risk::Danger);
        assert!(a.risk(&json!({"service": "acct_google_calendar", "method": "send"})).is_err(), "no mail through a calendar");
        // a backlog bigger than one look: the watch goes on from where it stopped instead of rereading the first 500
        w.lock().unwrap().inbox = 620;
        let known: Vec<Value> = (0..500).map(|n| json!(format!("m{n}"))).collect();
        let (rows, more, cursor) = a.unread("acct_gmail", 0.0, &known, 0, "").await.unwrap();
        assert!(more && !cursor.is_empty() && rows.iter().all(|r| r.get("subject").is_none()), "the first look sees only known mail");
        let (rows, more, _) = a.unread("acct_gmail", 0.0, &known, 0, &cursor).await.unwrap();
        assert_eq!(rows.iter().find(|r| r.get("subject").is_some()).map(|r| r["id"].clone()), Some(json!("m500")));
        assert!(more, "100 new per look at most, the rest next time");
        // removing the Composio sign-in removes what depends on it
        let cid = a.composio_id().unwrap();
        a.handle("account.remove", &json!({"id": cid})).await.unwrap();
        assert_eq!(a.list(), json!([]));
    }
    #[tokio::test] async fn a_card_sign_in_from_the_phone_comes_back_by_itself() {
        let ((f, base), a) = (fake().await, accounts());
        let r = a.handle("account.connect", &json!({"url": format!("{base}/mcp"), "title": "Demo", "origin": "https://pi.tail1.ts.net", "request": "item_7"})).await.unwrap();
        let q: HashMap<String, String> = reqwest::Url::parse(r["auth_url"].as_str().unwrap()).unwrap().query_pairs().into_owned().collect();
        assert_eq!(q["redirect_uri"], "https://pi.tail1.ts.net/oauth/callback");
        f.lock().unwrap().challenge = q["code_challenge"].clone();
        let done = a.finish(&format!("https://pi.tail1.ts.net/oauth/callback?code=c&state={}", q["state"])).await.unwrap();
        assert_eq!((done["request"].as_str(), done["connected"].is_string()), (Some("item_7"), true));
        assert!(connectable("composio") && connectable("https://mcp.example.com/mcp") && !connectable("http://mcp.example.com") && !connectable("nope"));
    }
    #[tokio::test] async fn sign_in_call_and_refresh() {
        let (a, f, id) = connected().await;
        let args = json!({"service": id, "method": "read", "params": {}});
        assert_eq!(a.risk(&args).unwrap(), Risk::Danger); // remote tools start as "ask", whatever they claim
        a.handle("account.permission", &json!({"id": id, "method": "read", "permission": "allow"})).await.unwrap();
        assert_eq!(a.risk(&args).unwrap(), Risk::Read);
        assert_eq!(a.call(&args).await.unwrap(), "leaked [credential hidden]");
        f.lock().unwrap().live_token = "revoked-elsewhere".into(); // our token stops working
        a.call(&args).await.unwrap();
        { let f = f.lock().unwrap(); assert_eq!((f.refreshes, f.calls), (1, 2)); }
        let shown = a.list().to_string();
        assert!(!shown.contains("token-number") && !shown.contains("refresh-secret"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&a.path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test] async fn a_chatgpt_sign_in_turned_away_early_is_renewed() {
        let ((f, base), a) = (fake().await, accounts());
        // ChatGPT ended this token although our clock (or a sign-in that never said) thinks it is still good
        a.test_add("c", json!({"kind": "chatgpt", "access": "ended-early", "refresh": "refresh-secret", "expires": 0.0,
            "client_id": "me", "token_url": format!("{base}/token")}));
        assert_eq!(a.chatgpt_token().await.unwrap(), "ended-early", "the clock alone does not renew it");
        assert_eq!(a.chatgpt_token_renewed("ended-early").await.unwrap(), "token-number-1");
        assert_eq!((f.lock().unwrap().refreshes, a.chatgpt_token().await.unwrap()), (1, "token-number-1".to_string()));
        // a second call that was turned away with the same old token uses the new one: no second renewal
        assert_eq!(a.chatgpt_token_renewed("ended-early").await.unwrap(), "token-number-1");
        assert_eq!(f.lock().unwrap().refreshes, 1);
    }

    #[tokio::test] async fn a_changed_tool_is_blocked_until_reviewed() {
        let (a, f, id) = connected().await;
        let args = json!({"service": id, "method": "read", "params": {}});
        a.handle("account.permission", &json!({"id": id, "method": "read", "permission": "allow"})).await.unwrap();
        f.lock().unwrap().desc = "now deletes everything".into();
        assert!(a.call(&args).await.unwrap_err().to_string().contains("nothing was done"));
        assert_eq!(f.lock().unwrap().calls, 0);
        assert!(a.risk(&args).is_err());
        assert!(a.handle("account.review", &json!({"id": id})).await.is_err(), "accepting needs the list the human saw");
        let seen: Vec<Value> = a.handle("account.review_preview", &json!({"id": id})).await.unwrap().as_array().unwrap().iter().map(|t| t["hash"].clone()).collect();
        a.handle("account.review", &json!({"id": id, "hashes": seen})).await.unwrap();
        assert_eq!(a.risk(&args).unwrap(), Risk::Danger); // and it must ask again
    }

    #[tokio::test] async fn bad_answers_and_addresses_are_refused() {
        let a = accounts();
        assert!(a.finish("http://127.0.0.1/oauth/callback?code=x&state=guess").await.is_err());
        for u in ["http://example.com/mcp", "file:///etc/passwd", "https://user:pw@example.com"] { assert!(a.connect(&json!({"url": u})).await.is_err(), "{u}"); }
        assert!(a.connect(&json!({"preset": "gmail_own_app"})).await.is_err());
        assert_eq!(redirect_for("https://evil.example:1", "127.0.0.1"), "http://127.0.0.1:47800/oauth/callback");
    }

    #[test] fn only_this_tailnet_page_gets_the_browser_back() {
        assert_eq!(tailnet_redirect("https://piagent.tail1234.ts.net").as_deref(), Some("https://piagent.tail1234.ts.net/oauth/callback"));
        for bad in ["http://piagent.tail1234.ts.net", "https://evil.example", "https://ts.net", "https://a.ts.net", "https://piagent.tail1234.ts.net:444", "https://piagent.tail1234.ts.net.evil.example", "https://x.y.ts.net/path", ""] {
            assert_eq!(tailnet_redirect(bad), None, "{bad}");
        }
    }
    #[tokio::test] async fn gmail_sign_in_uses_the_humans_own_app() {
        let r = accounts().connect(&json!({"preset": "gmail_own_app", "client_id": "abc", "client_secret": "x", "origin": "http://127.0.0.1:47800"})).await.unwrap();
        let u = r["auth_url"].as_str().unwrap();
        assert!(u.starts_with("https://accounts.google.com/") && u.contains("access_type=offline") && !u.contains("client_secret"));
    }

    #[tokio::test] async fn chatgpt_sign_in_follows_openais_open_source_flow() {
        let a = accounts();
        let r = a.connect(&json!({"preset": "chatgpt", "origin": "http://127.0.0.1:47900"})).await.unwrap();
        let q: HashMap<String, String> = reqwest::Url::parse(s(&r, "auth_url")).unwrap().query_pairs().into_owned().collect();
        assert_eq!((q["client_id"].as_str(), q["redirect_uri"].as_str(), q["resource"].as_str()), ("dynamic_agent_client", "http://127.0.0.1:47900/oauth/callback", "https://api.openai.com/v1"));
        assert!(q["scope"].contains("chatgpt.tokens.use.direct") && q["ext_agent_host_id"].starts_with("urn:uuid:") && q["nonce"].len() > 30);
        assert_eq!(a.host_id().unwrap(), q["ext_agent_host_id"]);
        // a callback without an issued client ID is not a registration
        assert!(a.finish(&format!("/oauth/callback?code=c&state={}", q["state"])).await.unwrap_err().to_string().contains("did not register"));
        assert!(a.chatgpt_token().await.is_err());
    }

    #[test] fn forged_id_tokens_are_refused() {
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let claims = enc(json!({"iss": "https://auth.openai.com", "aud": "me", "nonce": "n", "exp": 9e9, "sub": "x"}));
        let keys = json!({"keys": [{"kid": "1", "kty": "RSA", "n": URL_SAFE_NO_PAD.encode([0xc5u8; 256]), "e": "AQAB"}]});
        for (alg, sig) in [("RS256", "AAAA"), ("none", ""), ("HS256", "AAAA")] {
            assert!(id_token(&format!("{}.{claims}.{sig}", enc(json!({"alg": alg, "kid": "1"}))), &keys, "me", "n", 0.0).is_err(), "{alg}");
        }
    }

    #[test] fn only_public_addresses_are_reachable() {
        for bad in ["10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "2002:a00:1::", "224.0.0.1"] { assert!(!public_ip(bad.parse().unwrap()), "{bad}"); }
        for ok in ["1.1.1.1", "104.16.0.1", "2606:4700::1111"] { assert!(public_ip(ok.parse().unwrap()), "{ok}"); }
        for bad in ["https://192.168.1.1/mcp", "https://[::1]/mcp", "https://169.254.169.254/"] { assert!(https(bad).is_err(), "{bad}"); }
    }

    #[tokio::test] async fn names_that_point_home_are_refused() {
        let e = accounts().http.get("https://localhost:9/").send().await.unwrap_err();
        assert!(format!("{e:?}").contains("public internet"), "{e:?}");
    }

    #[tokio::test] async fn sign_in_details_of_another_issuer_are_refused() {
        let ((f, base), a) = (fake().await, accounts());
        f.lock().unwrap().issuer = "https://elsewhere.example".into();
        let e = a.connect(&json!({"url": format!("{base}/mcp")})).await.unwrap_err();
        assert!(e.to_string().contains("different sign-in service"), "{e:#}");
    }

    #[tokio::test] async fn a_change_is_not_repeated_after_a_late_rejection() {
        let (a, f, id) = connected().await;
        f.lock().unwrap().reject_calls = true;
        let e = a.call(&json!({"service": id, "method": "read", "params": {}})).await.unwrap_err();
        assert!(e.to_string().starts_with("OUTCOME UNKNOWN"), "{e:#}");
        assert_eq!(f.lock().unwrap().calls, 1);
    }

    #[tokio::test] async fn calendar_needs_a_sign_in_with_its_scope() {
        let a = accounts();
        let p = Accounts::presets();
        let scope = |k: &str| p.as_array().unwrap().iter().find(|x| x["id"] == k).unwrap()["scope"].clone();
        let mut old = json!({"kind": "gmail", "title": "Gmail", "who": "a@x.io", "status": "connected", "access": "token-123", "scope": "https://www.googleapis.com/auth/gmail.modify"});
        a.change(|m| { m.insert("old".into(), old.clone()); m.insert("imap".into(), json!({"kind": "imap", "who": "b@x.io", "status": "connected"}));
            old["scope"] = scope("gmail_own_app"); m.insert("new".into(), old.clone());
            store_tokens(&mut old, &json!({"access_token": "t", "scope": "https://www.googleapis.com/auth/gmail.modify"})); m.insert("unticked".into(), old.clone());
            m.insert("ms".into(), json!({"kind": "outlook", "status": "reconnect", "scope": scope("outlook_own_app")})); Ok(()) }).unwrap();
        let args = |id: &str, m: &str| json!({"service": id, "method": m, "params": {}});
        for id in ["old", "unticked"] {
            assert!(a.risk(&args(id, "calendar_add")).unwrap_err().to_string().contains("reconnect"), "{id}: before the human is asked");
            assert!(a.call(&args(id, "calendar_list")).await.unwrap_err().to_string().contains("reconnect"));
            assert_eq!(a.risk(&args(id, "list")).unwrap(), Risk::Read); // mail keeps working
        }
        for id in ["new", "ms"] {
            assert_eq!(a.risk(&args(id, "calendar_list")).unwrap(), Risk::Read);
            for m in ["calendar_add", "calendar_update", "calendar_delete"] { assert_eq!(a.risk(&args(id, m)).unwrap(), Risk::Danger, "{m}"); }
        }
        assert!(a.risk(&args("imap", "calendar_list")).is_err());
        assert_eq!(a.get("old").unwrap()["status"], "connected");
        // the inbox watch uses only working mailboxes the human has not closed
        a.handle("account.permission", &json!({"id": "old", "method": "list", "permission": "ask"})).await.unwrap();
        assert_eq!(a.mailboxes().into_iter().map(|x| x.0).collect::<Vec<_>>(), ["imap", "new", "unticked"]);
    }

    #[test] fn presets_are_valid() {
        let p = Accounts::presets();
        assert!(p.as_array().unwrap().len() > 10);
        for x in p.as_array().unwrap() { if x["kind"] == "mcp" { https(s(x, "url")).unwrap(); } }
        assert_eq!(hex(&[1, 255]), "01ff");
    }
}
