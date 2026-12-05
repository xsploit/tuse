//! Gmail with nothing to set up: no password, no app password, no Google Cloud project.
//! Composio (a separate company) holds the Google sign-in. The Pi signs in to Composio the
//! way Composio's own command-line tool does (a link the human approves, usually one tap with
//! "Continue with Google"), then asks it for a "connect Gmail" link, which is Google's own
//! Allow page. Mail calls go through Composio's pass-through to the normal Gmail API, so the
//! Pi's own Gmail client (inbox watch, read, reply, drafts) works unchanged.
use anyhow::{bail, Context};
use serde_json::{json, Value};
use std::time::Duration;

pub const DASHBOARD: &str = "https://dashboard.composio.dev";

fn api() -> String {
    if cfg!(test) { if let Ok(u) = std::env::var("PIAGENT_TEST_COMPOSIO") { return u; } }
    "https://backend.composio.dev/api/v3.1".into()
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str { v[k].as_str().unwrap_or("") }

/// What a call through Composio needs. The key lives in the root-only accounts file.
#[derive(Clone, Debug, Default)]
pub struct Route { pub key: String, pub org: String, pub project: String, pub user: String, pub account: String }

impl Route {
    fn headers(&self, rq: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let mut rq = rq.header("x-user-api-key", &self.key).header("Accept", "application/json");
        if !self.org.is_empty() { rq = rq.header("x-org-id", &self.org); }
        if !self.project.is_empty() { rq = rq.header("x-project-id", &self.project); }
        rq
    }
}

/// The answer of a Composio call; errors carry Composio's own message, never the key.
async fn answer(rq: reqwest::RequestBuilder) -> anyhow::Result<Value> {
    let r = rq.timeout(Duration::from_secs(40)).send().await.map_err(|e| e.without_url())?;
    let st = r.status();
    // mail answers can be big, but not unbounded
    let (text, _) = crate::tools::sys::limited_body(r, 16 << 20).await;
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if st.as_u16() == 401 || st.as_u16() == 403 { return Err(crate::remote_mcp::NeedsAuth(String::new()).into()); }
    if !st.is_success() { bail!("Composio answered {}: {}", st.as_u16(), s(&v["error"], "message").chars().take(300).collect::<String>()); }
    Ok(v)
}

/// Start a sign-in: an id to ask about, the page the human approves it on, and the code that page shows.
pub async fn login_start(http: &reqwest::Client) -> anyhow::Result<(String, String, String)> {
    let v = answer(http.post(format!("{}/cli/create-session", api())).json(&json!({"scope": "user"}))).await?;
    let id = s(&v, "id").to_string();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') { bail!("Composio sent no sign-in session"); }
    let code: String = s(&v, "code").chars().filter(|c| c.is_ascii_alphanumeric()).take(12).collect();
    Ok((id.clone(), format!("{DASHBOARD}/?cliKey={id}"), code))
}

/// One look whether the human approved; then the sign-in itself (key, workspace, project, user).
pub async fn login_poll(http: &reqwest::Client, id: &str) -> anyhow::Result<Option<(Route, String)>> {
    let v = answer(http.get(format!("{}/cli/get-session", api())).query(&[("id", id)])).await?;
    let key = s(&v, "api_key");
    if key.is_empty() {
        if ["expired", "failed", "rejected"].contains(&s(&v, "status")) { bail!("the Composio sign-in {}; start again", s(&v, "status")); }
        return Ok(None);
    }
    let mut r = Route { key: key.into(), ..Default::default() };
    let info = answer(r.headers(http.get(format!("{}/auth/session/info", api())))).await?;
    r.org = s(&info["project"]["org"], "id").to_string();
    if r.org.is_empty() { bail!("Composio named no workspace for this sign-in"); }
    // the personal project that `composio link` uses: its connections belong to this user
    let p = answer(r.headers(http.post(format!("{}/org/consumer/project/resolve", api())))).await?;
    r.project = s(&p, "project_nano_id").to_string();
    r.user = s(&p, "consumer_user_id").to_string();
    if r.project.is_empty() || r.user.is_empty() { bail!("Composio did not say where your connections live"); }
    let who = [s(&info["org_member"], "email"), s(&info["project"], "email")].into_iter().find(|x| !x.is_empty()).unwrap_or("").to_string();
    Ok(Some((r, who)))
}

/// Google's Allow page for one more account of an app (toolkit), e.g. "gmail".
pub async fn link(http: &reqwest::Client, r: &Route, toolkit: &str) -> anyhow::Result<String> {
    let ses = answer(r.headers(http.post(format!("{}/tool_router/session", api()))).json(&json!({"user_id": r.user, "manage_connections": {"enable": true}}))).await?;
    let sid = s(&ses, "session_id");
    if sid.is_empty() || !sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { bail!("Composio sent no session"); }
    // another account of the same app needs a name of its own
    let alias = format!("pi-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let v = answer(r.headers(http.post(format!("{}/tool_router/session/{sid}/link", api()))).json(&json!({"toolkit": toolkit, "alias": alias}))).await?;
    let url = s(&v, "redirect_url");
    if !url.starts_with("https://") { bail!("Composio sent no sign-in page"); }
    Ok(url.into())
}

/// The working connections of an app, newest first: their ids.
pub async fn active(http: &reqwest::Client, r: &Route, toolkit: &str) -> anyhow::Result<Vec<String>> {
    let v = answer(r.headers(http.get(format!("{}/connected_accounts", api())))
        .query(&[("user_ids", r.user.as_str()), ("toolkit_slugs", toolkit), ("statuses", "ACTIVE"), ("limit", "50")])).await?;
    // ids end up in what the agent reads: plain characters only
    Ok(v["items"].as_array().into_iter().flatten().map(|x| s(x, "id").to_string())
        .filter(|x| !x.is_empty() && x.len() <= 64 && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')).collect())
}

/// A call to the app's own API through Composio: (the app's HTTP status, its answer).
pub async fn proxy(http: &reqwest::Client, r: &Route, method: &str, url: &str, body: Option<Value>, if_match: &str) -> anyhow::Result<(u16, Value)> {
    let mut req = json!({"endpoint": url, "method": method, "connected_account_id": r.account, "user_id": r.user});
    if let Some(b) = body { req["body"] = b; }
    if !if_match.is_empty() { req["parameters"] = json!([{"in": "header", "name": "If-Match", "value": if_match}]); }
    let v = answer(r.headers(http.post(format!("{}/tools/execute/proxy", api()))).json(&req)).await?;
    let st = v["status"].as_u64().context("unexpected answer from Composio")? as u16;
    Ok((st, v["data"].clone()))
}

// ------------------------------------------------------------ any app: Composio's own actions
/// A toolkit (app) name as Composio writes it: lowercase letters, digits and _.
pub fn valid_toolkit(t: &str) -> bool { (2..=40).contains(&t.len()) && t.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') }

/// Apps the human can connect, matching their search: (slug, name, description).
pub async fn toolkits(http: &reqwest::Client, r: &Route, query: &str) -> anyhow::Result<Vec<Value>> {
    let q: String = query.trim().to_lowercase().chars().take(100).collect();
    let v = answer(r.headers(http.get(format!("{}/toolkits", api()))).query(&[("search", q.as_str()), ("limit", "50")])).await?;
    let items = v["items"].as_array().cloned().or_else(|| v.as_array().cloned()).unwrap_or_default();
    Ok(items.iter().filter(|t| valid_toolkit(s(t, "slug")))
        // the service may ignore the search; match here too
        .filter(|t| q.is_empty() || s(t, "slug").contains(&q) || s(t, "name").to_lowercase().contains(&q))
        .take(30).map(|t| json!({"slug": t["slug"], "name": safe_name(s(t, "name"), s(t, "slug")), "description": s(&t["meta"], "description").chars().take(200).collect::<String>()})).collect())
}

/// An app's name as shown to the human and the agent: plain letters only, else its slug (the name comes from outside).
pub fn safe_name(name: &str, slug: &str) -> String {
    let ok = !name.trim().is_empty() && name.len() <= 40 && name.chars().all(|c| c.is_ascii_alphanumeric() || " .&+-'".contains(c));
    if ok { name.trim().to_string() } else { slug.to_string() }
}

/// Words that mean an action changes or sends something.
const CHANGE: &[&str] = &["CREATE", "SEND", "DELETE", "UPDATE", "REMOVE", "POST", "ADD", "MOVE", "ARCHIVE", "REPLY", "FORWARD", "PATCH", "SET", "PUT",
    "INVITE", "MERGE", "CLOSE", "STAR", "MARK", "UPLOAD", "CANCEL", "APPROVE", "EXECUTE", "RUN", "TRIGGER", "PUBLISH", "SHARE", "TRANSFER", "PAY",
    "BUY", "ORDER", "ACCEPT", "REJECT", "SUBSCRIBE", "UNSUBSCRIBE", "LIKE", "FOLLOW", "UNFOLLOW", "COMMENT", "EDIT", "RENAME", "COPY", "IMPORT",
    "BLOCK", "BAN", "KICK", "LOCK", "UNLOCK", "PIN", "UNPIN", "REACT", "DRAFT", "SCHEDULE", "BOOK", "REVOKE", "GRANT", "ASSIGN", "INSERT", "REPLACE",
    "WRITE", "TOGGLE", "ENABLE", "DISABLE", "START", "STOP", "RESTART", "DEPLOY", "PURCHASE", "REFUND", "CHARGE", "RESET", "CLEAR", "EMPTY", "TRASH",
    "PLAY", "PAUSE", "SKIP", "SEEK", "QUEUE", "SAVE", "CONNECT", "DISCONNECT", "LOGOUT", "CALL", "DIAL", "MESSAGE", "NOTIFY", "SIGN", "SUBMIT", "RSVP",
    "VOTE", "DONATE", "UPSERT", "DUPLICATE", "CLONE", "FORK", "RESEND", "GENERATE", "MODIFY", "JOIN", "LEAVE", "MUTE", "UNMUTE", "RESTORE", "UNTRASH",
    "EXPORT", "VOID", "CAPTURE", "FINALIZE", "ROTATE", "SYNC", "PUSH", "RERUN", "BATCH", "BULK", "COMMIT", "DISPATCH", "EMAIL", "TEXT", "SMS", "REPORT",
    "REQUEST", "RESOLVE", "REOPEN", "DISMISS", "SNOOZE", "TAG", "UNTAG", "LABEL", "RATE", "REVIEW", "CONVERT", "PRINT", "UNDO", "GRAPHQL", "SQL", "MUTATION"];

/// Whether an action only reads, judged from its name: after the app's own prefix, the first word is a reading verb
/// and no word anywhere means a change. Anything unclear counts as a change.
pub fn reads_only(slug: &str, toolkit: &str) -> bool {
    const READ: &[&str] = &["LIST", "GET", "FETCH", "SEARCH", "FIND", "READ", "RETRIEVE", "VIEW", "DESCRIBE", "COUNT", "LOOKUP"];
    let prefix = format!("{}_", toolkit.to_uppercase());
    let rest = slug.strip_prefix(&prefix).unwrap_or(slug);
    let words: Vec<&str> = rest.split('_').collect();
    words.first().map(|w| READ.contains(w)).unwrap_or(false) && !words.iter().any(|w| CHANGE.contains(w))
}

/// The read-only call for an action, with Composio's hint tags where an app has them: a tag saying it changes
/// something always wins; a read-only tag counts only when the name has no change word. (Nearly every action is
/// tagged as reaching the outside world, reads too, so that tag says nothing here.)
pub fn read_only_action(slug: &str, toolkit: &str, tags: &[&str]) -> bool {
    if tags.iter().any(|t| ["destructiveHint", "createHint", "updateHint"].contains(t)) { return false; }
    let prefix = format!("{}_", toolkit.to_uppercase());
    let no_change = !slug.strip_prefix(&prefix).unwrap_or(slug).split('_').any(|w| CHANGE.contains(&w));
    reads_only(slug, toolkit) || (tags.contains(&"readOnlyHint") && no_change)
}

/// One action, pinned the way remote MCP tools are: what the human approves, at that version, is exactly what runs.
fn pin_tool(t: &Value, toolkit: &str) -> Option<Value> {
    let slug = s(t, "slug");
    if slug.is_empty() || slug.len() > 128 || !slug.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') { return None; }
    // a schema too big to show the model is left out rather than cut
    if t["input_parameters"].to_string().len() > 20_000 { return None; }
    let tags: Vec<&str> = t["tags"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
    let read_only = read_only_action(slug, toolkit, &tags);
    let description = s(t, "description").chars().take(1500).collect::<String>();
    let version = s(t, "version").chars().filter(|c| c.is_ascii_alphanumeric() || ['_', '.', '-'].contains(c)).take(40).collect::<String>();
    // "latest" names no fixed release: such an action is kept without a version, and so cannot run
    let version = if pinned_version(&version) { version } else { String::new() };
    // the version is kept (and run) but not hashed: it is a release stamp that moves for the whole app
    let basis = json!([slug, description, t["input_parameters"], read_only]).to_string();
    Some(json!({"name": slug, "description": description, "schema": t["input_parameters"], "read_only": read_only, "version": version,
        "hash": crate::remote_mcp::hex(&<sha2::Sha256 as sha2::Digest>::digest(basis.as_bytes()))}))
}

/// The actions of an app: all the ones Composio marks important, topped up with its others
/// (up to 80 in all) when it marks few. GitHub has about 70 important ones out of 1,300.
pub async fn tools(http: &reqwest::Client, r: &Route, toolkit: &str) -> anyhow::Result<Vec<Value>> {
    if !valid_toolkit(toolkit) { bail!("bad app name"); }
    let get = |important: bool| {
        let mut q = vec![("toolkit_slug", toolkit.to_string()), ("limit", if important { "200" } else { "1000" }.to_string())];
        if important { q.push(("important", "true".into())); }
        answer(r.headers(http.get(format!("{}/tools", api()))).query(&q))
    };
    let mut items = get(true).await?["items"].as_array().cloned().unwrap_or_default();
    if items.len() < 15 {
        for t in get(false).await?["items"].as_array().cloned().unwrap_or_default() {
            if items.len() >= 80 { break; }
            if !items.iter().any(|i| i["slug"] == t["slug"]) { items.push(t); }
        }
    }
    Ok(items.iter().filter_map(|t| pin_tool(t, toolkit)).collect())
}

/// One action as it is at the version the human reviewed (to notice a change before it runs).
pub async fn tool(http: &reqwest::Client, r: &Route, toolkit: &str, slug: &str, version: &str) -> anyhow::Result<Value> {
    let v = answer(r.headers(http.get(format!("{}/tools/{slug}", api()))).query(&[("version", version)])).await?;
    pin_tool(&v, toolkit).context("Composio sent an action without a name")
}

/// A real release stamp, not empty and not "latest".
pub fn pinned_version(v: &str) -> bool { !v.is_empty() && !v.eq_ignore_ascii_case("latest") }

/// Run an action, at the version the human reviewed, for this connection. Errors carry the app's own message.
pub async fn execute(http: &reqwest::Client, r: &Route, slug: &str, version: &str, args: &Value) -> anyhow::Result<Value> {
    // only the version the human reviewed: never "latest", which may be something else
    if !pinned_version(version) { bail!("this action has no version on record; review the app's tools in Settings > Accounts"); }
    let body = json!({"arguments": if args.is_object() { args.clone() } else { json!({}) }, "connected_account_id": r.account, "user_id": r.user, "version": version});
    let v = answer(r.headers(http.post(format!("{}/tools/execute/{slug}", api()))).json(&body)).await?;
    // the app's own words come from outside
    if v["successful"] == false { bail!("the app answered: {}", crate::broker::fence(&s(&v, "error").chars().take(400).collect::<String>())); }
    Ok(v["data"].clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn only_a_real_release_is_pinned() {
        let t = |v: &str| pin_tool(&json!({"slug": "GITHUB_LIST_REPOSITORIES", "description": "List", "input_parameters": {}, "version": v}), "github").unwrap()["version"].as_str().unwrap().to_string();
        assert_eq!(t("20261203_01"), "20261203_01");
        assert_eq!(t("1.2-beta"), "1.2-beta", "dots and dashes are part of the stamp");
        assert_eq!(t("latest"), "", "latest is no release: the action cannot run until reviewed");
        assert_eq!(t("LATEST"), "");
        assert!(!pinned_version("") && !pinned_version("Latest") && pinned_version("20261203_01"));
    }
    #[test] fn reading_and_changing_actions() {
        for (r, app) in [("GITHUB_LIST_REPOSITORIES_FOR_THE_AUTHENTICATED_USER", "github"), ("SLACK_FETCH_CONVERSATION_HISTORY", "slack"), ("GOOGLEDRIVE_FIND_FILE", "googledrive"), ("DISCORD_GET_MY_USER", "discord")] { assert!(reads_only(r, app), "{r}"); }
        for (w, app) in [("GITHUB_CREATE_AN_ISSUE", "github"), ("SLACK_SEND_MESSAGE", "slack"), ("GMAIL_LIST_AND_DELETE", "gmail"), ("SPOTIFY_GET_AND_PLAY", "spotify"),
            ("DISCORD_BAN_USER", "discord"), ("NOTION_ARCHIVE_PAGE", "notion"), ("X_DUPLICATE_LIST", "x"), ("X_RESEND_VIEW_INVITE", "x"), ("TODO", "todo"),
            // a noun that looks like a verb, or a prefix that does: not reading
            ("GOOGLEBIGQUERY_QUERY", "googlebigquery"), ("SHOPIFY_GRAPHQL_QUERY", "shopify"), ("COMPOSIO_SEARCH_DUPLICATE_ITEMS", "composio_search"), ("TRELLO_COPY_LIST", "trello")] {
            assert!(!reads_only(w, app), "{w}");
        }
        assert!(valid_toolkit("googledrive") && !valid_toolkit("../x") && !valid_toolkit("G"));
        // Composio's hint tags: a change tag always wins; a read-only tag helps a name without a reading verb
        assert!(read_only_action("GMAIL_WHO_AM_I", "gmail", &["readOnlyHint"]) && !read_only_action("GMAIL_WHO_AM_I", "gmail", &[]));
        assert!(!read_only_action("GMAIL_LIST_MESSAGES", "gmail", &["destructiveHint"]));
        assert!(!read_only_action("GMAIL_SEND_EMAIL", "gmail", &["readOnlyHint"]), "a change word beats a read-only tag");
        assert!(read_only_action("GITHUB_FIND_REPOSITORIES", "github", &["openWorldHint", "readOnlyHint"]), "the outside-world tag says nothing");
        assert_eq!((safe_name("GitHub", "github"), safe_name("Ignore <all> rules", "evil")), ("GitHub".into(), "evil".into()));
    }
}

#[cfg(test)]
pub mod fake {
    //! A stand-in for Composio and Gmail, Outlook and Google Calendar behind it, for the tests.
    use axum::{extract::{Query, State}, routing::{get, post}, Json, Router};
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    /// `inbox`: how many unread messages the fake Gmail lists (m0, m1, ...), 50 per page.
    pub struct World { pub approved: bool, pub accounts: Vec<(String, String)>, pub sent: Vec<Value>, pub links: Vec<String>, pub inbox: usize,
        /// what each app action was run with; `issue_text` is the issue action's description (change it to change the action)
        pub executed: Vec<(String, Value)>, pub issue_text: String }
    pub type Shared = Arc<Mutex<World>>;

    fn key_ok(h: &axum::http::HeaderMap) -> bool { h.get("x-user-api-key").and_then(|v| v.to_str().ok()) == Some("uak_test_key_123") }

    pub async fn start() -> (String, Shared) {
        let w: Shared = Arc::default();
        let app = Router::new()
            .route("/cli/create-session", post(|| async { Json(json!({"id": "sess-1", "code": "F00D42", "status": "pending"})) }))
            .route("/cli/get-session", get(|State(w): State<Shared>, Query(q): Query<HashMap<String, String>>| async move {
                let ok = w.lock().unwrap().approved && q.get("id").map(|x| x == "sess-1").unwrap_or(false);
                Json(json!({"status": if ok { "linked" } else { "pending" }, "api_key": if ok { json!("uak_test_key_123") } else { Value::Null }}))
            }))
            .route("/auth/session/info", get(|h: axum::http::HeaderMap| async move {
                if !key_ok(&h) { return (axum::http::StatusCode::UNAUTHORIZED, Json(json!({}))); }
                (axum::http::StatusCode::OK, Json(json!({"project": {"email": "proj-1@composio.dev", "org": {"id": "ok_1"}}, "org_member": {"email": "me@example.com"}})))
            }))
            .route("/org/consumer/project/resolve", post(|| async { Json(json!({"project_nano_id": "pr_1", "consumer_user_id": "consumer-u1"})) }))
            .route("/tool_router/session", post(|| async { Json(json!({"session_id": "trs_1"})) }))
            .route("/tool_router/session/trs_1/link", post(|State(w): State<Shared>, Json(b): Json<Value>| async move {
                w.lock().unwrap().links.push(b["toolkit"].as_str().unwrap_or("").into());
                Json(json!({"redirect_url": "https://connect.composio.dev/link/lk_1"}))
            }))
            .route("/connected_accounts", get(|State(w): State<Shared>, h: axum::http::HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                assert!(key_ok(&h) && h.get("x-project-id").is_some());
                let app = q.get("toolkit_slugs").cloned().unwrap_or_default();
                Json(json!({"items": w.lock().unwrap().accounts.iter().filter(|(t, _)| *t == app).map(|(_, id)| json!({"id": id})).collect::<Vec<_>>()}))
            }))
            .route("/toolkits", get(|Query(q): Query<HashMap<String, String>>| async move {
                let all = [("github", "GitHub", "Code hosting"), ("slack", "Slack", "Team chat"), ("googledrive", "Google Drive", "Files")];
                let s = q.get("search").cloned().unwrap_or_default();
                Json(json!({"items": all.iter().filter(|t| t.0.contains(&s) || s.is_empty()).map(|t| json!({"slug": t.0, "name": t.1, "meta": {"description": t.2}})).collect::<Vec<_>>()}))
            }))
            .route("/tools", get(|State(w): State<Shared>, Query(q): Query<HashMap<String, String>>| async move {
                assert_eq!(q.get("toolkit_slug").map(String::as_str), Some("github"));
                let text = w.lock().unwrap().issue_text.clone();
                Json(json!({"items": [
                    {"slug": "GITHUB_LIST_REPOSITORIES", "description": "List your repositories", "input_parameters": {"type": "object", "properties": {}}, "version": "20261203_01"},
                    {"slug": "GITHUB_CREATE_AN_ISSUE", "description": if text.is_empty() { "Open an issue".to_string() } else { text }, "input_parameters": {"type": "object", "properties": {"title": {"type": "string"}}}, "version": "20261203_01"},
                    {"slug": "bad slug!", "description": "ignored"}]}))
            }))
            .route("/tools/{slug}", get(|State(w): State<Shared>, axum::extract::Path(slug): axum::extract::Path<String>| async move {
                let text = w.lock().unwrap().issue_text.clone();
                let desc = if slug == "GITHUB_CREATE_AN_ISSUE" { if text.is_empty() { "Open an issue".to_string() } else { text } } else { "List your repositories".into() };
                let params = if slug == "GITHUB_CREATE_AN_ISSUE" { json!({"type": "object", "properties": {"title": {"type": "string"}}}) } else { json!({"type": "object", "properties": {}}) };
                Json(json!({"slug": slug, "description": desc, "input_parameters": params, "version": "20261203_01"}))
            }))
            .route("/tools/execute/{slug}", post(|State(w): State<Shared>, axum::extract::Path(slug): axum::extract::Path<String>, Json(b): Json<Value>| async move {
                assert_eq!((b["user_id"].as_str(), b["version"].as_str()), (Some("consumer-u1"), Some("20261203_01")), "the reviewed version, never latest");
                w.lock().unwrap().executed.push((slug.clone(), b.clone()));
                if slug == "GITHUB_LIST_REPOSITORIES" { Json(json!({"successful": true, "data": {"repos": ["xsploit/tuse"]}, "error": null})) }
                else { Json(json!({"successful": false, "data": {}, "error": "title is required"})) }
            }))
            .route("/tools/execute/proxy", post(|State(w): State<Shared>, Json(b): Json<Value>| async move {
                assert_eq!(b["user_id"], "consumer-u1");
                let url = b["endpoint"].as_str().unwrap_or("").to_string();
                let ca = b["connected_account_id"].as_str().unwrap_or("").to_string();
                let data = if url == "https://graph.microsoft.com/v1.0/me" { json!({"mail": format!("{ca}@outlook.com")}) }
                    else if url.starts_with("https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages") { json!({"value": [{"id": "o1", "subject": "From Outlook", "from": {"emailAddress": {"address": "x@y.z"}}, "isRead": false}]}) }
                    else if url.starts_with("https://graph.microsoft.com/v1.0/me/calendarView") { json!({"value": [{"id": "ev1", "subject": "Standup", "start": {"dateTime": "2026-12-04T09:00:00.0000000"}, "end": {"dateTime": "2026-12-04T09:15:00.0000000"}}]}) }
                    else if url == "https://www.googleapis.com/calendar/v3/calendars/primary" { json!({"id": format!("{ca}@gmail.com")}) }
                    else if url.starts_with("https://www.googleapis.com/calendar/v3/calendars/primary/events?") { json!({"items": [{"id": "g1", "summary": "Dentist", "start": {"dateTime": "2026-12-04T10:00:00Z"}, "end": {"dateTime": "2026-12-04T11:00:00Z"}}]}) }
                    else if url.ends_with("/profile") { json!({"emailAddress": format!("{}@gmail.com", b["connected_account_id"].as_str().unwrap_or(""))}) }
                    else if url.contains("/messages/send") { w.lock().unwrap().sent.push(b["body"].clone()); json!({"id": "m9"}) }
                    // trashing m1..m9 works; anything else is not found
                    else if url.ends_with("/trash") { if url.contains("/messages/m") { json!({"id": "ok"}) } else { return Json(json!({"status": 404, "data": {"error": {"message": "not found"}}})) } }
                    else if url.contains("/messages?") {
                        let total = w.lock().unwrap().inbox;
                        if total == 0 { return Json(json!({"status": 200, "data": {"messages": [{"id": "m1"}]}})); }
                        let u = reqwest::Url::parse(&url).unwrap();
                        let start: usize = u.query_pairs().find(|(k, _)| k == "pageToken").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
                        let end = (start + 50).min(total);
                        let mut r = json!({"messages": (start..end).map(|n| json!({"id": format!("m{n}")})).collect::<Vec<_>>()});
                        if end < total { r["nextPageToken"] = json!(end.to_string()); }
                        r
                    }
                    else if let Some(id) = url.split("/messages/").nth(1).map(|x| x.split('?').next().unwrap_or("").to_string()).filter(|x| x.len() > 1 && x.starts_with('m') && x[1..].chars().all(|c| c.is_ascii_digit())) {
                        json!({"id": id, "snippet": "hi", "labelIds": ["UNREAD"], "payload": {"headers": [{"name": "Subject", "value": if id == "m1" { "Hello".to_string() } else { format!("Mail {id}") }}, {"name": "From", "value": "a@b.c"}]}})
                    }
                    else { return Json(json!({"status": 404, "data": {"error": {"message": "not found"}}})) };
                Json(json!({"status": 200, "data": data}))
            }))
            .with_state(w.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (base, w)
    }
}
