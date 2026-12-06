//! Shell, files, system administration, Pi hardware.
use super::{private_path, Ctx, ToolOut};
use crate::config::lookup_user;
use anyhow::{bail, Context};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const MAX_OUT: usize = 30_000;

pub fn is_root() -> bool { unsafe { libc::geteuid() == 0 } }

pub fn clip(s: &str) -> String {
    if s.len() <= MAX_OUT { return s.to_string(); }
    let head: String = s.chars().take(MAX_OUT / 2).collect();
    let tail: String = s.chars().rev().take(MAX_OUT / 2).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{head}\n…[{} bytes cut]…\n{tail}", s.len() - MAX_OUT)
}

/// Resolve 'agent' | 'user' | 'root' to a login name.
pub fn who_name(ctx: &Ctx, who: &str) -> String {
    match who {
        "user" => ctx.cfg.s("general.session_user"),
        "root" => "root".into(),
        _ => ctx.cfg.s("general.agent_user"),
    }
}

/// Environment of a user's graphical session (Wayland first, X11 fallback).
pub fn session_env(uid: u32, home: &str, name: &str) -> Vec<(String, String)> {
    let rt = format!("/run/user/{uid}");
    let mut env = vec![
        ("HOME".into(), home.to_string()), ("USER".into(), name.to_string()), ("LOGNAME".into(), name.to_string()),
        ("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()),
        ("XDG_RUNTIME_DIR".into(), rt.clone()), ("DBUS_SESSION_BUS_ADDRESS".into(), format!("unix:path={rt}/bus")),
        ("LANG".into(), "C.UTF-8".into()),
    ];
    if let Ok(rd) = std::fs::read_dir(&rt) {
        let mut socks: Vec<String> = rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("wayland-") && !n.ends_with(".lock")).collect();
        socks.sort();
        if let Some(s) = socks.first() { env.push(("WAYLAND_DISPLAY".into(), s.clone())); }
    }
    env.push(("DISPLAY".into(), ":0".into()));
    env
}

/// A command that runs as `who` with that user's session environment. When
/// the broker is not root (development), it runs as the current user.
pub fn user_cmd(ctx: &Ctx, who: &str, program: &str, args: &[&str]) -> Command { user_cmd_net(ctx, who, program, args, Net::On) }

/// How much a command can reach. Off: its own empty network. Sealed: also no session or system
/// bus, because through them it could start another program outside. Both need a booted systemd
/// device; development containers run without this box.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Net { On, Off, Sealed }
const OFF: &[&str] = &["unshare", "-n", "--", "sh", "-c", "ip link set lo up 2>/dev/null; exec \"$@\"", "offline"];
const SEALED: &[&str] = &["unshare", "-n", "-m", "--", "sh", "-c",
    "ip link set lo up 2>/dev/null; for d in /run/user/*; do [ ! -d \"$d\" ] || mount -t tmpfs tmpfs \"$d\" || exit 126; done; mount --bind /dev/null /run/dbus/system_bus_socket 2>/dev/null || [ ! -e /run/dbus/system_bus_socket ] || exit 126; exec \"$@\"", "offline"];

pub fn user_cmd_net(ctx: &Ctx, who: &str, program: &str, args: &[&str], net: Net) -> Command { user_cmd_scoped(ctx, who, program, args, net, None) }

/// The scope a task's shell command runs in: named after the task and how far it can reach,
/// so everything it left behind can be stopped together (`stop_online_jobs`).
pub fn job_scope(task: &str, net: Net) -> Option<String> {
    let n = match net { Net::On => "on", Net::Off => "off", Net::Sealed => "sealed" };
    scope_prefix(task).map(|t| format!("{t}-{n}-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]))
}
fn scope_prefix(task: &str) -> Option<String> {
    let t: String = task.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(60).collect();
    (!t.is_empty()).then(|| format!("pj-{t}"))
}

pub fn user_cmd_scoped(ctx: &Ctx, who: &str, program: &str, args: &[&str], net: Net, unit: Option<&str>) -> Command {
    let unit_arg = unit.map(|u| format!("--unit={u}"));
    let boxed: &[&str] = match net { Net::On => &[], Net::Off => OFF, Net::Sealed => SEALED };
    let name = who_name(ctx, who);
    if !is_root() || name == "root" {
        let mut c = if is_root() && std::path::Path::new("/run/systemd/system").exists() {
            let mut c = Command::new("systemd-run");
            c.args(["--scope", "--quiet", "--collect", "--slice=piagent-tools.slice"]).args(&unit_arg).arg("--");
            c.args(boxed).arg(program);
            c
        } else { Command::new(program) };
        c.args(args);
        if is_root() {
            if let Some((uid, _, home)) = lookup_user(&ctx.cfg.s("general.session_user")) {
                // root still needs a display to reach for desktop tools
                for (k, v) in session_env(uid, &home, "root") { if k.contains("WAYLAND") || k == "XDG_RUNTIME_DIR" || k == "DISPLAY" { c.env(k, v); } }
            }
        }
        return c;
    }
    let (uid, gid, home) = lookup_user(&name).unwrap_or((65534, 65534, "/nonexistent".into()));
    // Run inside a transient scope in piagent-tools.slice: the broker uses that
    // cgroup to recognise agent-side processes (even ones running as the human,
    // even after setsid), so they can never act as the human on its APIs.
    let mut c = if std::path::Path::new("/run/systemd/system").exists() {
        let mut c = Command::new("systemd-run");
        c.args(["--scope", "--quiet", "--collect", "--slice=piagent-tools.slice"]).args(&unit_arg).arg("--");
        c.args(boxed).arg("setpriv");
        c
    } else { Command::new("setpriv") };
    c.arg(format!("--reuid={uid}")).arg(format!("--regid={gid}")).arg("--init-groups").arg("--").arg(program).args(args);
    c.env_clear();
    for (k, v) in session_env(uid, &home, &name) { c.env(k, v); }
    c.current_dir(&home);
    c
}

/// Run to completion with a timeout; returns (exit code, combined output).
pub async fn run(mut c: Command, timeout: Duration) -> anyhow::Result<(i32, String)> {
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let child = c.spawn().context("spawn")?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(o)) => {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            let e = String::from_utf8_lossy(&o.stderr);
            if !e.trim().is_empty() { if !s.is_empty() { s.push('\n'); } s.push_str(&e); }
            Ok((o.status.code().unwrap_or(-1), clip(&s)))
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => bail!("timed out after {}s", timeout.as_secs()),
    }
}
/// Like `run`, feeding `input` on stdin.
pub async fn run_input(mut c: Command, input: &[u8], timeout: Duration) -> anyhow::Result<(i32, String)> {
    use tokio::io::AsyncWriteExt;
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = c.spawn().context("spawn")?;
    let mut stdin = child.stdin.take().context("stdin")?;
    let data = input.to_vec();
    let w = tokio::spawn(async move { let _ = stdin.write_all(&data).await; });
    let o = tokio::time::timeout(timeout, child.wait_with_output()).await.context("timed out")??;
    let _ = w.await;
    let mut s = String::from_utf8_lossy(&o.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&o.stderr));
    Ok((o.status.code().unwrap_or(-1), clip(&s)))
}

fn abs_path(p: &str) -> anyhow::Result<&str> {
    if !p.starts_with('/') { bail!("path must be absolute: {p}"); }
    Ok(p)
}

pub async fn run_simple(program: &str, args: &[&str]) -> String {
    let mut c = Command::new(program);
    c.args(args);
    match run(c, Duration::from_secs(20)).await { Ok((_, s)) => s.trim().to_string(), Err(e) => format!("({program}: {e})") }
}

// ------------------------------------------------------------- shell + jobs
#[derive(Default)]
pub struct JobState { pub out: String, pub code: Option<i32>, pub pid: u32, pub command: String, pub ended: Option<std::time::Instant>,
                      /// the task that started it, and whether it can reach the internet
                      pub task: String, pub net: Option<Net>,
                      /// approved by the human, or started while the task already held private data: left running
                      pub keep: bool }
#[derive(Default, Clone)]
pub struct Jobs(pub Arc<Mutex<HashMap<String, Arc<Mutex<JobState>>>>>);

pub async fn shell(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let cmd = a["command"].as_str().context("command required")?;
    let who = a["run_as"].as_str().unwrap_or("agent");
    let net = match a["_net"].as_str() { Some("off") => Net::Off, Some("sealed") => Net::Sealed, _ => Net::On };
    let keep = a["_keep"] == true;
    // a kept command's scope is labelled so the task's stop patterns never match it
    let scope = job_scope(a["_task"].as_str().unwrap_or(""), if keep { Net::Sealed } else { net }).map(|s| if keep { s.replacen("-sealed-", "-ok-", 1) } else { s });
    let mut c = user_cmd_scoped(ctx, who, "bash", &["-lc", cmd], net, scope.as_deref());
    if let Some(d) = a["cwd"].as_str() { c.current_dir(d); }
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().context("spawn bash")?;
    let st = Arc::new(Mutex::new(JobState { pid: child.id().unwrap_or(0), command: cmd.into(), task: a["_task"].as_str().unwrap_or("").into(),
                                            net: Some(net), keep, ..Default::default() }));
    for pipe in [child.stdout.take().map(|p| Box::new(p) as Box<dyn tokio::io::AsyncRead + Unpin + Send>),
                 child.stderr.take().map(|p| Box::new(p) as Box<dyn tokio::io::AsyncRead + Unpin + Send>)].into_iter().flatten() {
        let st = st.clone();
        tokio::spawn(async move {
            let mut pipe = pipe; let mut buf = [0u8; 8192];
            while let Ok(n) = pipe.read(&mut buf).await {
                if n == 0 { break; }
                let mut s = st.lock().unwrap();
                s.out.push_str(&String::from_utf8_lossy(&buf[..n]));
                if s.out.len() > 4 * MAX_OUT {
                    let mut cut = s.out.len() - 2 * MAX_OUT;
                    while !s.out.is_char_boundary(cut) { cut += 1; }
                    s.out.drain(..cut);
                }
            }
        });
    }
    let hard = Duration::from_secs(a["timeout_s"].as_u64().unwrap_or(1800).clamp(1, 7200));
    let st2 = st.clone();
    let waiter = tokio::spawn(async move {
        let code = match tokio::time::timeout(hard, child.wait()).await {
            Ok(Ok(s)) => s.code().unwrap_or(-1),
            _ => { let _ = child.kill().await; -9 }
        };
        // reaped: the number may now belong to another process, so it is never signalled again
        st2.lock().unwrap().pid = 0;
        tokio::time::sleep(Duration::from_millis(50)).await; // let readers drain
        { let mut s = st2.lock().unwrap(); s.code = Some(code); s.ended = Some(std::time::Instant::now()); }
    });
    let yield_s = a["yield_s"].as_u64().unwrap_or(10).min(600);
    let _ = tokio::time::timeout(Duration::from_secs(yield_s), async {
        loop { if st.lock().unwrap().code.is_some() { break; } tokio::time::sleep(Duration::from_millis(40)).await; }
    }).await;
    let s = st.lock().unwrap();
    if let Some(code) = s.code {
        // a command's output can carry anything it fetched or read: it is data, not instructions
        return Ok(ToolOut::ext(format!("exit {code}\n{}", clip(&s.out))));
    }
    drop(s);
    let id = crate::store::new_id("job");
    {
        // finished jobs are kept to be read, but not for ever: each holds its output in memory
        let mut jobs = ctx.jobs.0.lock().unwrap();
        // the ones that finished longest ago go first, so output that just arrived can still be read
        if jobs.len() >= 32 {
            let mut done: Vec<(std::time::Instant, String)> = jobs.iter()
                .filter_map(|(k, j)| { let j = j.lock().unwrap(); j.code.map(|_| (j.ended.unwrap_or_else(std::time::Instant::now), k.clone())) }).collect();
            done.sort();
            for (_, k) in done.into_iter().take(jobs.len() + 1 - 24) { jobs.remove(&k); }
        }
        jobs.insert(id.clone(), st.clone());
    }
    std::mem::drop(waiter);
    let out = st.lock().unwrap().out.clone();
    Ok(ToolOut::ext(format!("still running after {yield_s}s; job id {id}. Output so far:\n{}", clip(&out))))
}

/// Stop the task's commands that can reach the internet: it now holds private data. Offline ones go too
/// unless sealed (they still have the session bus, through which a program can be started online).
/// On a booted device every process left in the task's scopes is stopped, also ones whose shell has
/// already exited (`nohup ... &`); the job list catches the rest.
pub fn stop_online_jobs(ctx: &Ctx, task: &str) -> usize {
    if task.is_empty() { return 0; }
    if let Some(t) = scope_prefix(task) {
        if is_root() && std::path::Path::new("/run/systemd/system").exists() {
            let _ = std::process::Command::new("systemctl").args(["kill", "--signal=SIGKILL", &format!("{t}-on-*.scope"), &format!("{t}-off-*.scope")])
                .stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }
    let jobs = ctx.jobs.0.lock().unwrap();
    let mut n = 0;
    for j in jobs.values() {
        let s = j.lock().unwrap();
        // only one still running under our own unreaped child: its number cannot have been reused
        if s.task == task && s.net != Some(Net::Sealed) && !s.keep && s.code.is_none() && s.pid > 0 {
            kill_tree(s.pid as i32);
            n += 1;
        }
    }
    n
}

/// SIGKILL a process and everything it started (a shell's children are not in a group of their own).
fn kill_tree(root: i32) {
    let mut parent_of: Vec<(i32, i32)> = vec![];
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
        // /proc/<pid>/stat: "pid (name) state ppid ...", and the name may hold spaces or parentheses
        let stat = std::fs::read_to_string(e.path().join("stat")).unwrap_or_default();
        if let Some(ppid) = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(1)).and_then(|x| x.parse().ok()) { parent_of.push((pid, ppid)); }
    }
    let mut doomed = vec![root];
    let mut i = 0;
    while i < doomed.len() {
        let p = doomed[i];
        doomed.extend(parent_of.iter().filter(|(_, pp)| *pp == p).map(|(c, _)| *c));
        i += 1;
    }
    // stop the parent first so it cannot start more, then the rest
    for pid in doomed { unsafe { libc::kill(pid, libc::SIGKILL); } }
}

pub async fn job(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let id = a["id"].as_str().context("id")?;
    let st = ctx.jobs.0.lock().unwrap().get(id).cloned().context("no such job")?;
    if a["kill"].as_bool().unwrap_or(false) {
        let s = st.lock().unwrap();
        // only a job still running under our own unreaped child: its number cannot have been reused
        if s.code.is_none() && s.pid > 0 { unsafe { libc::kill(-(s.pid as i32), libc::SIGTERM); libc::kill(s.pid as i32, libc::SIGTERM); } }
    }
    let s = st.lock().unwrap();
    let mut r = ToolOut::json(json!({"id": id, "command": s.command, "running": s.code.is_none(), "exit": s.code, "output": clip(&s.out)}));
    r.external = true;
    Ok(r)
}

// ------------------------------------------------------------- files
// File tools run with the permissions of `run_as` (default: the agent user),
// so the kernel - not just policy - keeps keys and tokens out of reach.
fn file_who(a: &Value) -> &str { match a["run_as"].as_str() { Some("root") => "root", Some("user") => "user", _ => "agent" } }

pub async fn read_file(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let p = abs_path(a["path"].as_str().context("path")?)?;
    let off = a["offset"].as_u64().unwrap_or(1).max(1);
    let lim = a["limit"].as_u64().unwrap_or(2000).clamp(1, 100_000);
    // the reader picks and numbers the lines itself, so shortening a long answer never shifts them
    let prog = format!("NR>={off}{{printf \"%5d\\t%s\\n\", NR, $0}} NR>={}{{exit}}", off + lim - 1);
    let (code, text) = run(user_cmd(ctx, file_who(a), "awk", &[&prog, p]), Duration::from_secs(30)).await?;
    if code != 0 { bail!("cannot read {p}: {}", text.trim()); }
    Ok(ToolOut::ext(text.trim_end_matches('\n').to_string()))
}

pub async fn write_file(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let p = abs_path(a["path"].as_str().context("path")?)?;
    let content = a["content"].as_str().unwrap_or("");
    let op = if a["append"].as_bool().unwrap_or(false) { ">>" } else { ">" };
    let script = format!("mkdir -p -- \"$(dirname -- \"$1\")\" && cat {op} \"$1\"");
    let (code, out) = run_input(user_cmd(ctx, file_who(a), "bash", &["-c", &script, "_", p]), content.as_bytes(), Duration::from_secs(60)).await?;
    if code != 0 { bail!("cannot write {p}: {}", out.trim()); }
    Ok(ToolOut::text(format!("wrote {} bytes to {p}", content.len())))
}

pub async fn list_dir(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let p = abs_path(a["path"].as_str().context("path")?)?;
    let (code, out) = run(user_cmd(ctx, file_who(a), "ls", &["-la", "--time-style=+%F %R", "--", p]), Duration::from_secs(30)).await?;
    if code != 0 { bail!("cannot list {p}: {}", out.trim()); }
    Ok(ToolOut::text(clip(&out)))
}

pub async fn find_files(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let root = abs_path(a["root"].as_str().context("root")?)?;
    let name = a["name"].as_str().unwrap_or("*");
    // find takes the path first; abs_path guarantees it cannot be parsed as an option
    let mut args = vec![root, "-xdev", "-type", "f", "-iname", name];
    let contains = a["contains"].as_str().unwrap_or("");
    let script;
    let (_, out) = if contains.is_empty() {
        args.extend(["-print"]);
        run(user_cmd(ctx, file_who(a), "find", &args), Duration::from_secs(60)).await?
    } else {
        script = "find \"$1\" -xdev -type f -iname \"$2\" -print0 2>/dev/null | head -z -n 5000 | xargs -0 -r grep -l -I -F -e \"$3\" --".to_string();
        run(user_cmd(ctx, file_who(a), "bash", &["-c", &script, "_", root, name, contains]), Duration::from_secs(90)).await?
    };
    let lines: Vec<&str> = out.lines().filter(|l| !l.contains("Permission denied")).take(500).collect();
    Ok(ToolOut::text(format!("{} matches\n{}", lines.len(), lines.join("\n"))))
}

pub async fn system_info(_ctx: &Ctx) -> anyhow::Result<ToolOut> {
    let model = std::fs::read_to_string("/proc/device-tree/model").unwrap_or_default().trim_matches('\0').to_string();
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default().lines()
        .find(|l| l.starts_with("PRETTY_NAME=")).unwrap_or("").replace("PRETTY_NAME=", "").replace('"', "");
    Ok(ToolOut::json(json!({
        "model": model, "os": os, "kernel": run_simple("uname", &["-r"]).await,
        "uptime": run_simple("uptime", &["-p"]).await,
        "temp": run_simple("vcgencmd", &["measure_temp"]).await,
        "throttled": run_simple("vcgencmd", &["get_throttled"]).await,
        "memory": run_simple("free", &["-h"]).await, "disk": run_simple("df", &["-h", "/", "/boot/firmware"]).await,
        "ips": run_simple("hostname", &["-I"]).await, "sessions": run_simple("loginctl", &["list-sessions", "--no-legend"]).await,
    })))
}

const MAX_BODY: usize = 2 << 20;
/// At most `max` bytes of an answer, read piece by piece: a huge answer must not fill the Pi's memory.
pub async fn limited_body(mut r: reqwest::Response, max: usize) -> (String, bool) {
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(c)) = r.chunk().await {
        if buf.len() + c.len() > max { buf.extend_from_slice(&c[..max - buf.len()]); return (String::from_utf8_lossy(&buf).into_owned(), true); }
        buf.extend_from_slice(&c);
    }
    (String::from_utf8_lossy(&buf).into_owned(), false)
}

/// An address on the public internet (names are checked again when they resolve).
pub fn public_url(u: &reqwest::Url) -> bool {
    use url::Host;
    ["http", "https"].contains(&u.scheme()) && u.username().is_empty() && u.password().is_none() && match u.host() {
        Some(Host::Ipv4(a)) => crate::accounts::public_ip(a.into()),
        Some(Host::Ipv6(a)) => crate::accounts::public_ip(a.into()),
        Some(Host::Domain(d)) => !d.is_empty() && d != "localhost" && !d.ends_with(".localhost"),
        None => false,
    }
}
/// The client http_request uses: the broker is root, so it must not reach this device or the home network.
pub fn web_client(follow: bool) -> reqwest::Client {
    let policy = if follow {
        reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() >= 5 { a.error("too many redirects") }
            else if !public_url(a.url()) { a.error("it redirects to an address that is not on the public internet") }
            else { a.follow() }
        })
    } else { reqwest::redirect::Policy::none() };
    reqwest::Client::builder().user_agent("tuse/0.1").redirect(policy).no_proxy().dns_resolver(std::sync::Arc::new(crate::accounts::PublicOnly)).build().expect("http client")
}
/// host:port of a URL, for the owner's list of private addresses the agent may reach.
fn host_port(u: &reqwest::Url) -> String { format!("{}:{}", u.host_str().unwrap_or("").trim_matches(['[', ']']).to_lowercase(), u.port_or_known_default().unwrap_or(0)) }

pub async fn http_request(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let url = reqwest::Url::parse(a["url"].as_str().context("url")?).context("not a web address")?;
    if !["http", "https"].contains(&url.scheme()) || !url.username().is_empty() || url.password().is_some() { bail!("only plain http(s) addresses, without a user name or password in them"); }
    let method = reqwest::Method::from_bytes(a["method"].as_str().unwrap_or("GET").to_uppercase().as_bytes())?;
    // headers may carry credentials, and a redirect would hand them to another host
    let creds = a["headers"].as_object().map(|h| !h.is_empty()).unwrap_or(false);
    let local = ctx.cfg.get("general.local_hosts").and_then(|v| v.as_array()).map(|l| l.iter().any(|x| x.as_str().map(|x| x.to_lowercase()) == Some(host_port(&url)))).unwrap_or(false);
    let client = match (local, creds) {
        (true, true) => &ctx.http_no_redirect,
        (true, false) => &ctx.http,
        (false, _) if !public_url(&url) => bail!("{} is not on the public internet; the owner can allow it under general.local_hosts", host_port(&url)),
        (false, true) => &ctx.web_no_redirect,
        (false, false) => &ctx.web,
    };
    let mut rq = client.request(method, url).timeout(Duration::from_secs(60));
    if let Some(h) = a["headers"].as_object() { for (k, v) in h { rq = rq.header(k, v.as_str().unwrap_or("")); } }
    if let Some(b) = a["body"].as_str() { rq = rq.body(b.to_string()); }
    let r = rq.send().await?;
    let status = r.status();
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let to = r.headers().get("location").and_then(|v| v.to_str().ok()).map(|l| format!("\nredirects to {l}")).unwrap_or_default();
    let (body, cut) = limited_body(r, MAX_BODY).await;
    Ok(ToolOut::ext(format!("HTTP {status} ({ct}){to}{}\n{}", if cut { " [answer longer than 2 MB: only its start was read]" } else { "" }, clip(&body))))
}

// ------------------------------------------------------------- admin
pub async fn processes(a: &Value) -> anyhow::Result<ToolOut> {
    let out = run_simple("ps", &["-eo", "pid,user,%cpu,%mem,etime,comm,args", "--sort=-%cpu"]).await;
    let f = a["filter"].as_str().unwrap_or("").to_lowercase();
    let rows: Vec<&str> = out.lines().enumerate().filter(|(i, l)| *i == 0 || f.is_empty() || l.to_lowercase().contains(&f))
        .map(|(_, l)| l).take(60).collect();
    Ok(ToolOut::text(rows.join("\n")))
}
pub async fn kill_process(a: &Value) -> anyhow::Result<ToolOut> {
    let pid = a["pid"].as_i64().context("pid")?;
    if pid <= 1 { bail!("refusing to signal pid {pid}"); }
    let sig = a["signal"].as_str().unwrap_or("TERM").to_uppercase();
    if !["TERM", "KILL", "INT", "HUP", "STOP", "CONT", "USR1", "USR2"].contains(&sig.as_str()) { bail!("signal not allowed: {sig}"); }
    let sig = format!("-{sig}");
    Ok(ToolOut::text(run_simple("kill", &[&sig, &pid.to_string()]).await))
}
/// A change that exited with an error is a failure, not a done action: its receipt must let a
/// restarted task try it again. Reading commands just report their exit code.
fn finished(code: i32, out: &str, changes: bool) -> anyhow::Result<ToolOut> {
    if changes && code != 0 { bail!("it failed (exit {code}); nothing says it took effect:\n{out}"); }
    Ok(ToolOut::text(format!("exit {code}\n{out}")))
}
pub async fn service(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let name = a["name"].as_str().context("name")?;
    if name.is_empty() || name.starts_with('-') || !name.chars().all(|c| c.is_ascii_alphanumeric() || "@._-:".contains(c)) {
        bail!("invalid unit name {name:?}");
    }
    let act = a["action"].as_str().unwrap_or("status");
    if !["status", "logs", "start", "restart", "stop", "enable", "disable"].contains(&act) { bail!("bad action {act}"); }
    let user = a["user"].as_bool().unwrap_or(false);
    let c = if act == "logs" {
        let mut v = vec!["-n", "120", "--no-pager"];
        if user { v.push("--user"); }
        v.extend(["-u", name]);
        if user { user_cmd(ctx, "user", "journalctl", &v) } else { let mut c = Command::new("journalctl"); c.args(&v); c }
    } else {
        let mut v = vec![act, name, "--no-pager"];
        if user { v.insert(0, "--user"); }
        if user { user_cmd(ctx, "user", "systemctl", &v) } else { let mut c = Command::new("systemctl"); c.args(&v); c }
    };
    let (code, out) = run(c, Duration::from_secs(60)).await?;
    finished(code, &out, !["status", "logs"].contains(&act))
}
pub async fn packages(a: &Value) -> anyhow::Result<ToolOut> {
    let names: Vec<String> = a["names"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    if names.iter().any(|n| n.is_empty() || !n.chars().next().unwrap().is_ascii_alphanumeric()
        || !n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-:".contains(c))) {
        bail!("invalid package name (repository packages only)");
    }
    let mut c = Command::new("apt-get");
    c.env("DEBIAN_FRONTEND", "noninteractive");
    match a["action"].as_str().unwrap_or("") {
        "search" => { c = Command::new("apt-cache"); c.arg("search").args(&names); }
        "show" => { c = Command::new("apt-cache"); c.arg("show").args(&names); }
        "list_installed" => { c = Command::new("dpkg-query"); c.args(["-W", "-f", "${Package} ${Version}\n"]).args(&names); }
        "install" => { c.args(["install", "-y"]).args(&names); }
        "remove" => { c.args(["remove", "-y"]).args(&names); }
        "upgrade" => { c = Command::new("bash"); c.args(["-c", "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade"]); }
        x => bail!("bad action {x}"),
    }
    let (code, out) = run(c, Duration::from_secs(1800)).await?;
    finished(code, &out, matches!(a["action"].as_str().unwrap_or(""), "install" | "remove" | "upgrade"))
}
pub async fn network(a: &Value) -> anyhow::Result<ToolOut> {
    let ssid = a["ssid"].as_str().unwrap_or("");
    let pw = a["password"].as_str().unwrap_or("");
    let args: Vec<&str> = match a["action"].as_str().unwrap_or("status") {
        "status" => vec!["-t", "device", "status"],
        "wifi_list" => vec!["-t", "-f", "SSID,SIGNAL,SECURITY", "device", "wifi", "list", "--rescan", "auto"],
        "wifi_connect" if pw.is_empty() => vec!["device", "wifi", "connect", ssid],
        "wifi_connect" => vec!["device", "wifi", "connect", ssid, "password", pw],
        "wifi_off" => vec!["radio", "wifi", "off"],
        "wifi_on" => vec!["radio", "wifi", "on"],
        x => bail!("bad action {x}"),
    };
    let mut c = Command::new("nmcli");
    c.args(&args);
    let (code, out) = run(c, Duration::from_secs(60)).await?;
    finished(code, &out, !matches!(a["action"].as_str().unwrap_or("status"), "status" | "wifi_list"))
}
pub async fn audio(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let v = format!("{}%", a["value"].as_u64().unwrap_or(50).min(150));
    let (prog, args): (&str, Vec<&str>) = match a["action"].as_str().unwrap_or("status") {
        "status" => ("wpctl", vec!["status"]),
        "volume" => ("wpctl", vec!["set-volume", "@DEFAULT_AUDIO_SINK@", &v]),
        "mute" => ("wpctl", vec!["set-mute", "@DEFAULT_AUDIO_SINK@", "1"]),
        "unmute" => ("wpctl", vec!["set-mute", "@DEFAULT_AUDIO_SINK@", "0"]),
        "play" => ("pw-play", vec![a["file"].as_str().unwrap_or("")]),
        x => bail!("bad action {x}"),
    };
    let (code, out) = run(user_cmd(ctx, "user", prog, &args), Duration::from_secs(120)).await?;
    finished(code, &out, a["action"].as_str().unwrap_or("status") != "status")
}
pub async fn power(a: &Value) -> anyhow::Result<ToolOut> {
    let act = match a["action"].as_str().unwrap_or("") { "reboot" => "reboot", "shutdown" => "poweroff", "suspend" => "suspend", x => bail!("bad action {x}") };
    Ok(ToolOut::text(run_simple("systemctl", &[act]).await))
}
pub async fn pi_hardware(ctx: &Ctx, a: &Value) -> anyhow::Result<ToolOut> {
    let pin = a["pin"].as_u64().unwrap_or(0).to_string();
    Ok(ToolOut::text(match a["action"].as_str().unwrap_or("temp") {
        "temp" => run_simple("vcgencmd", &["measure_temp"]).await,
        "throttled" => run_simple("vcgencmd", &["get_throttled"]).await,
        "gpio_get" => run_simple("pinctrl", &["get", &pin]).await,
        "gpio_set" => {
            let lvl = if a["value"].as_u64().unwrap_or(0) == 1 { "dh" } else { "dl" };
            run_simple("pinctrl", &["set", &pin, "op", lvl]).await
        }
        "camera_photo" => {
            let path = format!("/var/lib/piagent/media/photo-{}.jpg", crate::store::now() as u64);
            let _ = std::fs::create_dir_all("/var/lib/piagent/media");
            let mut c = Command::new("rpicam-still");
            c.args(["-n", "-t", "800", "-o", &path]);
            let (code, out) = run(c, Duration::from_secs(30)).await?;
            let _ = ctx;
            format!("exit {code} saved {path}\n{out}")
        }
        x => bail!("bad action {x}"),
    }))
}

pub fn taints(name: &str, a: &Value) -> bool {
    match name {
        "read_file" | "list_dir" | "find_files" => a["run_as"].is_string() && a["run_as"] != "agent"
            || ["path", "root"].iter().any(|k| a[*k].as_str().map(private_path).unwrap_or(false)),
        // the agent's own home is not private to the human, and it cannot read theirs as itself
        "shell" => a["run_as"].is_string() && a["run_as"] != "agent" || a["command"].as_str().map(|c| c.replace("/home/agent", "").contains("/home/")).unwrap_or(false),
        _ => super::spec(name).map(|s| s.taints).unwrap_or(false),
    }
}

#[cfg(test)]
mod web_tests {
    use super::*;
    #[test] fn only_the_public_internet() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        for ok in ["https://example.com/x", "http://8.8.8.8/", "https://[2606:4700::1111]/"] { assert!(public_url(&u(ok)), "{ok}"); }
        for bad in ["http://127.0.0.1:9222/json", "http://localhost/", "http://a.localhost/", "http://192.168.1.1/", "http://10.0.0.2/", "http://169.254.169.254/latest",
                    "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://100.100.100.100/", "http://0.0.0.0/", "https://user:pw@example.com/", "file:///etc/shadow", "ftp://example.com/"] {
            assert!(!public_url(&u(bad)), "{bad}");
        }
        assert_eq!(host_port(&u("https://Home.LOCAL:8123/api")), "home.local:8123");
        assert_eq!(host_port(&u("http://[::1]/")), "::1:80");
    }
    #[tokio::test] async fn a_huge_answer_is_read_only_up_to_the_limit() {
        let app = axum::Router::new().route("/big", axum::routing::get(|| async { "x".repeat(5 << 20) }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/big", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let r = reqwest::get(&url).await.unwrap();
        let (body, cut) = limited_body(r, 1 << 20).await;
        assert!(cut && body.len() == 1 << 20);
        let (small, cut) = limited_body(reqwest::get(&url).await.unwrap(), 8 << 20).await;
        assert!(!cut && small.len() == 5 << 20);
    }
    #[tokio::test] async fn a_request_to_this_device_is_refused_before_it_is_sent() {
        let b = crate::broker::test_broker();
        for url in ["http://127.0.0.1:47800/api/rpc", "http://localhost:9222/json/list", "http://192.168.1.1/"] {
            let e = http_request(&b.ctx, &json!({"url": url})).await.err().expect("refused").to_string();
            assert!(e.contains("not on the public internet"), "{url}: {e}");
        }
        assert!(http_request(&b.ctx, &json!({"url": "https://u:p@example.com/"})).await.is_err());
    }
}

#[cfg(test)]
mod job_tests {
    use super::*;
    #[tokio::test] async fn a_task_that_turns_private_loses_its_online_commands() {
        let b = crate::broker::test_broker();
        // one online and one offline background command of the task, and an online one of another task
        let start = |task: &str, net: Option<&str>| {
            let mut a = json!({"command": "sleep 30 & wait", "yield_s": 0, "_task": task, "run_as": "root"});
            if let Some(n) = net { a["_net"] = json!(n); }
            a
        };
        let job_id = |out: ToolOut| out.text.split("job id ").nth(1).unwrap().split('.').next().unwrap().to_string();
        let online = job_id(shell(&b.ctx, &start("t1", None)).await.unwrap());
        // offline still has the session bus, through which a program can be started online: it goes too
        let offline = job_id(shell(&b.ctx, &start("t1", Some("off"))).await.unwrap());
        let sealed = job_id(shell(&b.ctx, &start("t1", Some("sealed"))).await.unwrap());
        // one the human approved (an apt install, say) is never killed halfway
        let mut ok = start("t1", None);
        ok["_keep"] = json!(true);
        let approved = job_id(shell(&b.ctx, &ok).await.unwrap());
        let other = job_id(shell(&b.ctx, &start("t2", None)).await.unwrap());
        assert_eq!(stop_online_jobs(&b.ctx, "t1"), 2);
        let running = |id: &str| b.ctx.jobs.0.lock().unwrap()[id].lock().unwrap().code.is_none();
        for _ in 0..50 { if !running(&online) && !running(&offline) { break; } tokio::time::sleep(Duration::from_millis(50)).await; }
        assert!(!running(&online) && !running(&offline), "the private task's unsealed commands are stopped");
        assert!(running(&sealed), "a sealed command cannot reach out and keeps running");
        assert!(running(&approved), "an approved command keeps running");
        assert!(running(&other), "another task's command keeps running");
        assert_eq!(job_scope("task_1/../x", Net::Off).unwrap().len(), "pj-task_1x-off-".len() + 8);
        // tidy up the two still running
        for j in [&sealed, &other, &approved] { let pid = b.ctx.jobs.0.lock().unwrap()[j.as_str()].lock().unwrap().pid; if pid > 0 { kill_tree(pid as i32); } }
    }
    #[tokio::test] async fn a_finished_job_never_signals_whatever_process_has_its_number_now() {
        let b = crate::broker::test_broker();
        // a live process standing in for one that reused the finished job's number
        let mut other = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let st = Arc::new(Mutex::new(JobState { pid: other.id(), code: Some(0), command: "done long ago".into(), ..Default::default() }));
        b.ctx.jobs.0.lock().unwrap().insert("job_old".into(), st);
        job(&b.ctx, &json!({"id": "job_old", "kill": true})).await.ok().expect("job status");
        std::thread::sleep(Duration::from_millis(200));
        assert!(other.try_wait().unwrap().is_none(), "the other process was signalled");
        other.kill().unwrap();
        // and stopping a job is not a read
        let sp = crate::tools::spec("job").unwrap();
        assert_eq!(crate::tools::risk_for(&sp, &json!({"id": "x", "kill": true})), crate::policy::Risk::Act);
        assert_eq!(crate::tools::risk_for(&sp, &json!({"id": "x"})), crate::policy::Risk::Read);
    }
}

#[cfg(test)]
mod file_tests {
    use super::*;
    #[test] fn a_change_that_exits_with_an_error_is_not_done() {
        assert!(finished(1, "Failed to restart x.service", true).is_err());
        assert!(finished(0, "", true).is_ok());
        assert_eq!(finished(3, "inactive", false).ok().expect("status").text, "exit 3\ninactive");
    }
    #[tokio::test] async fn lines_from_the_middle_of_a_long_file_keep_their_numbers() {
        let b = crate::broker::test_broker();
        let path = std::env::temp_dir().join(format!("long-{}.log", uuid::Uuid::new_v4()));
        std::fs::write(&path, (1..=200_000).map(|n| format!("line {n}\n")).collect::<String>()).unwrap();
        let out = read_file(&b.ctx, &json!({"path": path.to_str().unwrap(), "offset": 150_000, "limit": 3, "run_as": "root"})).await.ok().expect("read").text;
        assert_eq!(out, "150000\tline 150000\n150001\tline 150001\n150002\tline 150002");
        let _ = std::fs::remove_file(path);
    }
}
