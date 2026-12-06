//! System D-Bus service org.piagent.Agent1 at /org/piagent/Agent1, so any app,
//! panel applet or script on the OS can talk to the agent natively.
//! Access is limited by /usr/share/dbus-1/system.d/org.piagent.Agent1.conf
//! (root + group agentctl) and every call is attributed by the caller's uid.
use crate::broker::{classify_peer, Broker, Caller};
use serde_json::{json, Value};
use std::sync::Arc;
use zbus::object_server::SignalEmitter;

pub struct Agent1 { b: Arc<Broker> }

async fn caller(conn: &zbus::Connection, hdr: &zbus::message::Header<'_>, b: &Broker) -> zbus::fdo::Result<Caller> {
    let sender = hdr.sender().ok_or_else(|| zbus::fdo::Error::AccessDenied("no sender".into()))?;
    let proxy = zbus::fdo::DBusProxy::new(conn).await?;
    let uid = proxy.get_connection_unix_user(sender.clone().into()).await?;
    let pid = proxy.get_connection_unix_process_id(sender.clone().into()).await.unwrap_or(0) as i32;
    if crate::broker::peer_refused(pid) { return Err(zbus::fdo::Error::AccessDenied("not from a program the agent started".into())); }
    Ok(match classify_peer(uid, pid, b.agent_uid) { Caller::Human(n) => Caller::Human(format!("dbus:{n}")), c => c })
}

impl Agent1 {
    async fn call(&self, conn: &zbus::Connection, hdr: &zbus::message::Header<'_>, method: &str, p: Value) -> zbus::fdo::Result<String> {
        let c = caller(conn, hdr, &self.b).await?;
        self.b.handle(&c, method, p).await.map(|v| v.to_string()).map_err(|e| zbus::fdo::Error::Failed(format!("{e:#}")))
    }
}

#[zbus::interface(name = "org.piagent.Agent1")]
impl Agent1 {
    /// Queue a task; returns the task JSON.
    async fn submit(&self, prompt: String, #[zbus(connection)] conn: &zbus::Connection, #[zbus(header)] hdr: zbus::message::Header<'_>) -> zbus::fdo::Result<String> {
        self.call(conn, &hdr, "task.submit", json!({"prompt": prompt, "source": "dbus"})).await
    }
    async fn status(&self, #[zbus(connection)] conn: &zbus::Connection, #[zbus(header)] hdr: zbus::message::Header<'_>) -> zbus::fdo::Result<String> {
        self.call(conn, &hdr, "status", json!({})).await
    }
    async fn get_task(&self, id: String, #[zbus(connection)] conn: &zbus::Connection, #[zbus(header)] hdr: zbus::message::Header<'_>) -> zbus::fdo::Result<String> {
        self.call(conn, &hdr, "task.get", json!({"id": id})).await
    }
    async fn list_approvals(&self, #[zbus(connection)] conn: &zbus::Connection, #[zbus(header)] hdr: zbus::message::Header<'_>) -> zbus::fdo::Result<String> {
        self.call(conn, &hdr, "approval.list", json!({})).await
    }
    async fn decide(&self, id: String, choice: String, requirement: String, feedback: String,
                    #[zbus(connection)] conn: &zbus::Connection, #[zbus(header)] hdr: zbus::message::Header<'_>) -> zbus::fdo::Result<String> {
        self.call(conn, &hdr, "approval.decide", json!({"id": id, "choice": choice, "requirement": requirement, "feedback": feedback})).await
    }
    /// Every broker event (task progress, approvals, OS events) as JSON.
    #[zbus(signal)]
    async fn event(emitter: &SignalEmitter<'_>, json: &str) -> zbus::Result<()>;
}

pub async fn serve(b: Arc<Broker>) -> anyhow::Result<()> {
    let conn = zbus::connection::Builder::system()?
        .name("org.piagent.Agent1")?
        .serve_at("/org/piagent/Agent1", Agent1 { b: b.clone() })?
        .build().await?;
    eprintln!("agentd: D-Bus org.piagent.Agent1 ready");
    let iface = conn.object_server().interface::<_, Agent1>("/org/piagent/Agent1").await?;
    let mut rx = b.events.subscribe();
    loop {
        match rx.recv().await {
            Ok(ev) => { let _ = Agent1::event(iface.signal_emitter(), &ev.to_string()).await; }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(_) => break,
        }
    }
    Ok(())
}
