//! Durable state in one SQLite file: tasks, goals, approvals, rules, inbox,
//! memory, audit. The brain cannot open it (owned by root, 0600).
use anyhow::Context;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;

const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, created REAL, updated REAL, source TEXT,
  prompt TEXT, role TEXT, status TEXT, result TEXT DEFAULT '', proactive INTEGER DEFAULT 0,
  allow_actions INTEGER DEFAULT 0, goal_id TEXT DEFAULT '', parent TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS task_log(task_id TEXT, ts REAL, kind TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS goals(id TEXT PRIMARY KEY, created REAL, text TEXT, status TEXT,
  every_s INTEGER DEFAULT 0, at_hhmm TEXT DEFAULT '', last_run REAL DEFAULT 0,
  allow_actions INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, created REAL, task_id TEXT, tool TEXT,
  args TEXT, reason TEXT, review TEXT DEFAULT '', status TEXT, choice TEXT DEFAULT '', risk TEXT DEFAULT '',
  feedback TEXT DEFAULT '', requirement TEXT);
CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY, created REAL, tool TEXT, key TEXT, decision TEXT);
CREATE TABLE IF NOT EXISTS inbox(id TEXT PRIMARY KEY, created REAL, kind TEXT, text TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS memory(key TEXT PRIMARY KEY, updated REAL, value TEXT);
CREATE TABLE IF NOT EXISTS chats(id TEXT PRIMARY KEY, created REAL, title TEXT, archived INTEGER DEFAULT 0);
INSERT OR IGNORE INTO chats(id,created,title,archived) VALUES('main', 0, 'Chat', 0);
-- running notes of a chat's older part and the newest turn they cover (a table of its own:
-- an older version, after a rollback, still inserts into `chats` by position)
CREATE TABLE IF NOT EXISTS chat_notes(chat_id TEXT PRIMARY KEY, summary TEXT DEFAULT '', through REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY, created REAL, updated REAL, kind TEXT, title TEXT, body TEXT,
  data TEXT DEFAULT '{}', status TEXT);
CREATE INDEX IF NOT EXISTS items_kind ON items(kind, created);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, enabled INTEGER DEFAULT 1, last_run REAL DEFAULT 0,
  last_status TEXT DEFAULT '', summary TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS audit(ts REAL, task_id TEXT, caller TEXT, tool TEXT, args TEXT,
  decision TEXT, ok INTEGER, summary TEXT);
-- one row per action a task took, written before the action and finished after it, so a run
-- restarted by a crash knows what already happened (status: started, done, failed, warned)
CREATE TABLE IF NOT EXISTS receipts(task_id TEXT, run INTEGER, key TEXT, tool TEXT, args TEXT,
  status TEXT, result TEXT DEFAULT '', ts REAL);
CREATE INDEX IF NOT EXISTS receipts_task ON receipts(task_id, key);
-- phones and browsers that get notifications (push.rs): the push service address and the keys to encrypt to
CREATE TABLE IF NOT EXISTS push_subs(endpoint TEXT PRIMARY KEY, created REAL, who TEXT, name TEXT, p256dh TEXT, auth TEXT,
  last_ok REAL DEFAULT 0, last_error TEXT DEFAULT '');
"#;

/// Background agents: unfinished per chat, and running at once on the whole machine.
pub const MAX_CHILDREN: i64 = 6;
pub const MAX_BACKGROUND: i64 = 2;
/// Messages marked urgent skip the daily limit, but not without end.
pub const MAX_URGENT: i64 = 5;

/// What the agent may say unasked right now (see Broker::limits).
pub struct Limits { pub quiet: bool, pub urgent: bool, pub daily: i64, pub day_start: f64 }

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}
pub fn new_id(prefix: &str) -> String {
    format!("{}_{}", prefix, &uuid::Uuid::new_v4().simple().to_string()[..12])
}

/// Columns added after the first release; adding one that exists is a harmless error.
/// Add the columns newer versions need. A column that is already there is fine; any other failure
/// stops the broker, so a broken update fails its health check and is rolled back.
fn migrate(db: &Connection) -> anyhow::Result<()> {
    for c in ["approvals ADD COLUMN risk TEXT DEFAULT ''", "tasks ADD COLUMN chat_id TEXT DEFAULT 'main'",
              "tasks ADD COLUMN attachments TEXT DEFAULT '[]'", "tasks ADD COLUMN reaction TEXT DEFAULT ''",
              "goals ADD COLUMN parent TEXT DEFAULT ''", "goals ADD COLUMN once_at REAL DEFAULT 0", "goals ADD COLUMN note TEXT DEFAULT ''",
              // handoff: '' = not delivered yet, 'none' = never will be, else the id of the handoff turn
              "tasks ADD COLUMN tainted INTEGER DEFAULT 0", "tasks ADD COLUMN handoff TEXT DEFAULT ''",
              // when the agent speaks first: 'shown', 'urgent', 'held', or the id of the digest that delivered it
              "tasks ADD COLUMN delivery TEXT DEFAULT ''", "approvals ADD COLUMN pre INTEGER DEFAULT 0",
              // how many times the task was claimed: more than one means an earlier run was interrupted
              "tasks ADD COLUMN runs INTEGER DEFAULT 0",
              // when the human answered an approval (or it expired): the wait is not the task's time
              "approvals ADD COLUMN resolved REAL DEFAULT 0",
              // set by a task holding private data: its runs hold that data too
              "goals ADD COLUMN tainted INTEGER DEFAULT 0"] {
        let mut w = c.split_whitespace();
        let (table, column) = (w.next().unwrap_or(""), w.nth(2).unwrap_or(""));
        let have: i64 = db.query_row("SELECT count(*) FROM pragma_table_info(?1) WHERE name=?2", params![table, column], |r| r.get(0))?;
        if have == 0 { db.execute(&format!("ALTER TABLE {c}"), []).with_context(|| format!("database upgrade failed: {c}"))?; }
    }
    db.execute("CREATE INDEX IF NOT EXISTS tasks_children ON tasks(parent) WHERE parent<>''", [])?;
    Ok(())
}

static SQL_ERRORS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LAST_SQL_ERROR: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
/// A failed statement. Callers get an empty answer, so it must never pass unseen: tests stop on it,
/// and the running broker logs it, counts it and shows the last one in status.
fn sql_failed(e: &str, sql: &str, on_purpose: bool) {
    let first = sql.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(160).collect::<String>();
    if cfg!(test) && !on_purpose { panic!("sql failed: {e}: {first}"); }
    eprintln!("agentd: sql failed: {e}: {first}");
    SQL_ERRORS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    *LAST_SQL_ERROR.lock().unwrap() = format!("{e}: {first}");
}

pub struct Store { db: Mutex<Connection>, broken_on_purpose: std::sync::atomic::AtomicBool }

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(p) = path.parent() { std::fs::create_dir_all(p)?; }
        let db = Connection::open(path)?;
        db.execute_batch(SCHEMA)?;
        migrate(&db)?;
        Ok(Store { db: Mutex::new(db), broken_on_purpose: Default::default() })
    }
    pub fn memory() -> anyhow::Result<Self> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        migrate(&db)?;
        Ok(Store { db: Mutex::new(db), broken_on_purpose: Default::default() })
    }

    /// Run a query and return rows as JSON objects.
    pub fn q(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Vec<Value> {
        let mut errors: Vec<String> = vec![];
        // the lock is let go before a failure is reported, so a failing test does not poison it for the next one
        let rows = {
            let db = self.db.lock().unwrap();
            let out = match db.prepare(sql) {
                Err(e) => { errors.push(e.to_string()); vec![] }
                Ok(mut st) => {
                    let names: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
                    let mapped = st.query_map(args, |r| {
                        let mut o = serde_json::Map::new();
                        for (i, n) in names.iter().enumerate() {
                            let v: rusqlite::types::Value = r.get(i)?;
                            o.insert(n.clone(), match v {
                                rusqlite::types::Value::Null => Value::Null,
                                rusqlite::types::Value::Integer(i) => json!(i),
                                rusqlite::types::Value::Real(f) => json!(f),
                                rusqlite::types::Value::Text(t) => json!(t),
                                rusqlite::types::Value::Blob(_) => Value::Null,
                            });
                        }
                        Ok(Value::Object(o))
                    });
                    match mapped {
                        // a row that cannot be read is an error too, not a row that is quietly left out
                        Ok(it) => it.filter_map(|r| r.map_err(|e| errors.push(e.to_string())).ok()).collect(),
                        Err(e) => { errors.push(e.to_string()); vec![] }
                    }
                }
            };
            out
        };
        let on_purpose = self.broken_on_purpose.load(std::sync::atomic::Ordering::Relaxed);
        for e in &errors { sql_failed(e, sql, on_purpose); }
        rows
    }
    pub fn one(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Option<Value> {
        self.q(sql, args).into_iter().next()
    }
    pub fn exec(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> usize {
        let result = { let db = self.db.lock().unwrap(); db.execute(sql, args) };
        result.unwrap_or_else(|e| { sql_failed(&e.to_string(), sql, self.broken_on_purpose.load(std::sync::atomic::Ordering::Relaxed)); 0 })
    }
    /// For a test that breaks the database on purpose (to check what happens when storage fails).
    #[cfg(test)]
    pub fn break_on_purpose(&self) { self.broken_on_purpose.store(true, std::sync::atomic::Ordering::Relaxed); }
    /// How many statements have failed since the broker started, and the last one: shown in status.
    pub fn errors(&self) -> Value {
        let last = LAST_SQL_ERROR.lock().unwrap().clone();
        json!({"count": SQL_ERRORS.load(std::sync::atomic::Ordering::Relaxed), "last": last})
    }

    // ---- tasks
    #[allow(clippy::too_many_arguments)]
    pub fn add_task(&self, prompt: &str, source: &str, role: &str, proactive: bool,
                    allow_actions: bool, goal_id: &str, parent: &str, chat: &str, attachments: &str) -> Value {
        self.add_task_marked(prompt, source, role, proactive, allow_actions, goal_id, parent, chat, attachments, false)
    }
    /// `add_task`, marked from the start as holding private data when `private_data` is set.
    #[allow(clippy::too_many_arguments)]
    pub fn add_task_marked(&self, prompt: &str, source: &str, role: &str, proactive: bool, allow_actions: bool,
                           goal_id: &str, parent: &str, chat: &str, attachments: &str, private_data: bool) -> Value {
        let id = new_id("task");
        let t = now();
        // a mail turn starts out holding private data, and so does one with the human's files attached;
        // a voice request was worded by another model. An agent task with no running parent behind it
        // cannot say what it carries, so it counts as private too.
        let private = private_data || ["mail", "voice"].contains(&source) || !matches!(attachments.trim(), "" | "[]")
            || (source == "agent" && parent.is_empty());
        self.exec("INSERT INTO tasks(id,created,updated,source,prompt,role,status,proactive,allow_actions,goal_id,parent,chat_id,attachments,tainted)
                   VALUES(?,?,?,?,?,?,'queued',?,?,?,?,?,?,?)",
                  params![id, t, t, source, prompt, role, proactive as i64, allow_actions as i64, goal_id, parent, chat, attachments, private as i64]);
        // a full SD card must not bring the broker down (panics abort): the task is reported as not saved
        self.task(&id).unwrap_or_else(|| json!({"id": id, "status": "failed", "prompt": prompt, "source": source, "error": "the task could not be saved (is the disk full?)"}))
    }
    pub fn task(&self, id: &str) -> Option<Value> { self.one("SELECT * FROM tasks WHERE id=?", params![id]) }
    pub fn log(&self, task_id: &str, kind: &str, data: &Value) {
        self.exec("INSERT INTO task_log VALUES(?,?,?,?)", params![task_id, now(), kind, data.to_string()]);
    }
    /// Atomically claim the oldest queued task: agent-created ones (background = true),
    /// all others (false) or either (None). At most MAX_BACKGROUND agent-created tasks run.
    pub fn claim(&self, background: Option<bool>) -> Option<Value> {
        let db = self.db.lock().unwrap();
        let id: Option<String> = db.query_row(
            "UPDATE tasks SET status='running', updated=?1, runs=runs+1 WHERE id=(SELECT id FROM tasks WHERE status='queued'
               AND (?2 IS NULL OR (source='agent')=?2)
               AND (source<>'agent' OR (SELECT count(*) FROM tasks WHERE source='agent' AND status='running')<?3)
             ORDER BY created LIMIT 1) RETURNING id",
            params![now(), background, MAX_BACKGROUND], |r| r.get(0)).optional().ok().flatten();
        drop(db);
        id.and_then(|i| self.task(&i))
    }

    // ---- background children: tasks with a parent. Each step is one transaction, so
    // a concurrent cancel or a crash can neither lose nor repeat anything.
    /// Queue a child with exactly its parent's rights, chat and taint. None when the parent is
    /// not running, may not have children, or the chat has MAX_CHILDREN unfinished ones.
    pub fn add_child(&self, parent: &str, prompt: &str, role: &str) -> Option<Value> {
        let id = new_id("task");
        let n = self.exec("INSERT INTO tasks(id,created,updated,source,prompt,role,status,proactive,allow_actions,parent,chat_id,tainted)
            SELECT ?1,?2,?2,'agent',?3,?4,'queued',p.proactive,p.allow_actions,p.id,p.chat_id,p.tainted FROM tasks p
            WHERE p.id=?5 AND p.status='running' AND p.source NOT IN ('agent','handoff')
              AND (SELECT count(*) FROM tasks c WHERE c.parent<>'' AND c.chat_id=p.chat_id AND c.status IN ('queued','running'))<?6",
            params![id, now(), prompt, role, parent, MAX_CHILDREN]);
        if n == 1 { self.task(&id) } else { None }
    }
    /// Cancel a task and its unfinished children; its children will not be reported.
    /// Finished tasks keep their result. Returns the ids that were cancelled.
    pub fn cancel(&self, id: &str) -> rusqlite::Result<Vec<String>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let ids = tx.prepare("UPDATE tasks SET status='cancelled', updated=?2 WHERE (id=?1 OR (parent<>'' AND parent=?1)) AND status IN ('queued','running') RETURNING id")?
            .query_map(params![id, now()], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        tx.execute("UPDATE tasks SET handoff='none' WHERE parent<>'' AND parent=?1 AND handoff=''", params![id])?;
        tx.commit()?;
        Ok(ids)
    }
    /// Parents that ended, whose children all ended, with reports still to deliver.
    pub fn undelivered(&self) -> Vec<String> {
        self.q("SELECT DISTINCT c.parent FROM tasks c WHERE c.parent<>'' AND c.handoff='' AND c.status IN ('done','failed')
                AND NOT EXISTS (SELECT 1 FROM tasks p WHERE p.id=c.parent AND p.status IN ('queued','running'))
                AND NOT EXISTS (SELECT 1 FROM tasks x WHERE x.parent<>'' AND x.parent=c.parent AND x.status IN ('queued','running'))", params![])
            .iter().filter_map(|r| r["parent"].as_str().map(String::from)).collect()
    }
    /// Queue the read-only handoff turn and mark its `n` children delivered, or do neither
    /// (None) when they were delivered or cancelled meanwhile.
    pub fn add_handoff(&self, parent: &str, n: usize, prompt: &str) -> rusqlite::Result<Option<Value>> {
        let id = new_id("task");
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        if tx.execute("UPDATE tasks SET handoff=?1 WHERE parent<>'' AND parent=?2 AND handoff='' AND status IN ('done','failed')", params![id, parent])? != n { return Ok(None); }
        tx.execute("INSERT INTO tasks(id,created,updated,source,prompt,role,status,proactive,allow_actions,chat_id,tainted)
            SELECT ?1,?2,?2,'handoff',?3,'','queued',1,0,chat_id,max(tainted) FROM tasks WHERE handoff=?1", params![id, now(), prompt])?;
        tx.commit()?;
        drop(db);
        Ok(self.task(&id))
    }
    /// End a task. One statement: a cancel that just slipped in stays a cancel, and two
    /// turns ending together cannot both take the last message of the day.
    /// The result and the receipts go together: if the result cannot be saved (a full SD card),
    /// the receipts stay, so a rerun after a restart still knows what this task already did.
    pub fn finish(&self, id: &str, status: &str, result: &str, speaks: Option<&Limits>) -> bool {
        let r = self.finish_tx(id, status, result, speaks);
        if let Err(e) = &r { sql_failed(&e.to_string(), "finish task", self.broken_on_purpose.load(std::sync::atomic::Ordering::Relaxed)); }
        r.is_ok()
    }
    fn finish_tx(&self, id: &str, status: &str, result: &str, speaks: Option<&Limits>) -> rusqlite::Result<()> {
        let l = speaks.unwrap_or(&Limits { quiet: false, urgent: false, daily: 0, day_start: 0.0 });
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute("UPDATE tasks SET status=CASE status WHEN 'cancelled' THEN status ELSE ?2 END, result=?3, updated=?4,
              delivery=CASE WHEN NOT ?5 OR ?2<>'done' OR status='cancelled' THEN ''
                WHEN ?6 THEN 'held'
                WHEN ?7 AND (SELECT count(*) FROM tasks WHERE delivery='urgent' AND updated>=?9)<?10 THEN 'urgent'
                WHEN (SELECT count(*) FROM tasks WHERE delivery='shown' AND updated>=?9)<?8 THEN 'shown'
                ELSE 'held' END WHERE id=?1",
            params![id, status, result, now(), speaks.is_some(), l.quiet, l.urgent, l.daily, l.day_start, MAX_URGENT])?;
        // a finished task never runs again; the audit log keeps what it did
        tx.execute("DELETE FROM receipts WHERE task_id=?", params![id])?;
        tx.commit()
    }
    /// Deliver every held message as one, or nothing when there is none. `text` joins the rows.
    pub fn release_held(&self, text: impl Fn(&[(f64, String)]) -> String) -> rusqlite::Result<Option<Value>> {
        let id = new_id("task");
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let rows = tx.prepare("SELECT updated,result FROM tasks WHERE delivery='held' ORDER BY updated")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<Vec<(f64, String)>>>()?;
        if rows.is_empty() { return Ok(None); }
        tx.execute("INSERT INTO tasks(id,created,updated,source,prompt,role,status,result,proactive,allow_actions,chat_id,tainted,delivery)
            SELECT ?1,?2,?2,'digest','','','done',?3,1,0,'main',max(tainted),'shown' FROM tasks WHERE delivery='held'", params![id, now(), text(&rows)])?;
        tx.execute("UPDATE tasks SET delivery=?1 WHERE delivery='held'", params![id])?;
        tx.commit()?;
        drop(db);
        Ok(self.task(&id))
    }
    pub fn requeue_running(&self) -> usize {
        self.exec("UPDATE tasks SET status='queued' WHERE status='running'", params![])
    }

    // ---- audit / memory
    pub fn audit(&self, task_id: &str, caller: &str, tool: &str, args: &Value, decision: &str, ok: bool, summary: &str) {
        let a: String = args.to_string().chars().take(4000).collect();
        let s: String = summary.chars().take(1000).collect();
        self.exec("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?)", params![now(), task_id, caller, tool, a, decision, ok as i64, s]);
    }
    // ---- action receipts
    /// What an interrupted earlier run of this task did with exactly this action, if anything:
    /// (row, "done", its result) or (row, "started", "") when it never finished.
    pub fn receipt_before(&self, task_id: &str, run: i64, key: &str) -> Option<(i64, String, String)> {
        self.one("SELECT rowid AS row, status, result FROM receipts WHERE task_id=? AND key=? AND run<? AND status IN ('done','started','unknown')
                  ORDER BY status='done' DESC, ts DESC LIMIT 1", params![task_id, key, run])
            .map(|r| (r["row"].as_i64().unwrap_or(0), r["status"].as_str().unwrap_or("").into(), r["result"].as_str().unwrap_or("").into()))
    }
    /// Remember that this run was told about an action cut off midway; the next try goes ahead.
    pub fn receipt_warn(&self, task_id: &str, run: i64, key: &str, tool: &str) -> bool {
        if self.one("SELECT 1 FROM receipts WHERE task_id=? AND run=? AND key=? AND status='warned'", params![task_id, run, key]).is_some() { return false; }
        self.exec("INSERT INTO receipts(task_id,run,key,tool,args,status,ts) VALUES(?,?,?,?,'','warned',?)", params![task_id, run, key, tool, now()]);
        true
    }
    /// The row of this action's receipt. An action whose start could not be written does not run:
    /// after a restart nobody would know it may have happened.
    pub fn receipt_start(&self, task_id: &str, run: i64, key: &str, tool: &str, args: &Value) -> anyhow::Result<i64> {
        let db = self.db.lock().unwrap();
        let a: String = args.to_string().chars().take(2000).collect();
        db.execute("INSERT INTO receipts(task_id,run,key,tool,args,status,ts) VALUES(?,?,?,?,?,'started',?)", params![task_id, run, key, tool, a, now()])?;
        Ok(db.last_insert_rowid())
    }
    /// `unknown`: the service may have acted even though the call failed (a lost answer to a send).
    pub fn receipt_end(&self, row: i64, ok: bool, unknown: bool, result: &str) {
        let r: String = result.chars().take(3000).collect();
        self.exec("UPDATE receipts SET status=?, result=? WHERE rowid=?", params![if ok { "done" } else if unknown { "unknown" } else { "failed" }, r, row]);
    }
    /// For a restarted run: what the earlier runs already did, oldest first. `busy` says whether
    /// an unfinished one is still running (only the brain restarted, not this process).
    pub fn receipts_summary(&self, task_id: &str, run: i64, busy: impl Fn(i64) -> bool) -> String {
        let rows = self.q("SELECT rowid AS row, tool, args, status, result FROM receipts WHERE task_id=? AND run<? AND status IN ('done','started','unknown') ORDER BY ts LIMIT 40", params![task_id, run]);
        rows.iter().map(|r| {
            let s = |k: &str| r[k].as_str().unwrap_or("").chars().take(160).collect::<String>();
            if r["status"] == "done" { format!("- done: {} {} -> {}", s("tool"), s("args"), s("result").replace('\n', " ")) }
            else if r["status"] == "started" && busy(r["row"].as_i64().unwrap_or(0)) { format!("- still running, asking for it again waits for its result: {} {}", s("tool"), s("args")) }
            else { format!("- cut off midway, may or may not have happened: {} {}", s("tool"), s("args")) }
        }).collect::<Vec<_>>().join("\n")
    }
    pub fn mem_set(&self, key: &str, value: &str) {
        self.exec("INSERT INTO memory VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET updated=excluded.updated, value=excluded.value",
                  params![key, now(), value]);
    }
    pub fn mem_del(&self, key: &str) { self.exec("DELETE FROM memory WHERE key=?", params![key]); }
    pub fn mem_all(&self) -> Value {
        let mut o = serde_json::Map::new();
        for r in self.q("SELECT key,value FROM memory ORDER BY key", params![]) {
            o.insert(r["key"].as_str().unwrap_or("").into(), r["value"].clone());
        }
        Value::Object(o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn upgrades_run_twice_and_a_real_failure_stops_startup() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        migrate(&db).unwrap();
        migrate(&db).unwrap();
        // a table the upgrade cannot change (here: missing) is an error, not a silent skip
        let empty = Connection::open_in_memory().unwrap();
        assert!(migrate(&empty).unwrap_err().to_string().contains("database upgrade failed"));
    }
    #[test] fn a_result_that_cannot_be_saved_keeps_the_receipts() {
        let s = Store::memory().unwrap();
        let t = s.add_task("send the mail", "human", "", false, true, "", "", "main", "[]");
        let id = t["id"].as_str().unwrap();
        s.claim(None).unwrap();
        s.receipt_start(id, 1, "k", "email", &json!({})).unwrap();
        // the result write fails (as on a full disk); deleting would still work
        s.exec("CREATE TRIGGER full BEFORE UPDATE OF result ON tasks BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END", params![]);
        s.break_on_purpose();
        assert!(!s.finish(id, "done", "sent", None));
        let left = s.one("SELECT count(*) n FROM receipts WHERE task_id=?", params![id]).unwrap();
        assert_eq!(left["n"], 1, "the receipt must survive so a rerun does not send twice");
        assert_eq!(s.task(id).unwrap()["status"], "running");
        s.exec("DROP TRIGGER full", params![]);
        assert!(s.finish(id, "done", "sent", None));
        assert_eq!(s.one("SELECT count(*) n FROM receipts WHERE task_id=?", params![id]).unwrap()["n"], 0);
    }
}
