//! Model client, used only inside the broker (it holds the keys).
//! Internal message format = OpenAI chat format (what Vercel AI Gateway,
//! OpenAI and Ollama speak). Anthropic's native API is translated, and its
//! raw content blocks are kept on assistant messages (`_anthropic`) so thinking
//! blocks are replayed unchanged on the next turn.
use crate::config::Config;
use anyhow::{bail, Context};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;

/// `speed`: for the gateway a provider preference (cost, ttft, tps); for the ChatGPT plan "priority".
pub struct Target { pub provider: String, pub kind: String, pub base: String, pub key: String, pub model: String, pub account: String, pub speed: String }
/// Thinking levels a role may be set to (each model supports only some of them).
pub const EFFORTS: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh", "max"];
/// Speeds per provider kind: (value sent, label).
pub fn speeds(kind: &str, gateway: bool) -> &'static [(&'static str, &'static str)] {
    if kind == "chatgpt" || kind == "codex" { &[("", "Standard"), ("priority", "Priority (faster, uses more of your plan)")] }
    else if gateway { &[("", "Gateway default"), ("cost", "Lowest cost"), ("ttft", "Fastest first reply"), ("tps", "Fastest output")] }
    else { &[("", "Default")] }
}

/// Resolve a team role to an endpoint; walks `fallback` when the provider has no key.
/// `chosen` is what the human picked for a role in Settings: (provider, model).
/// GPT and Claude never go through a paid gateway: GPT runs on the human's ChatGPT plan (or
/// their own OpenAI key), Claude straight at Anthropic. The gateway is for the other models.
pub fn gateway_forbidden(base: &str, model: &str) -> bool {
    let m = model.to_ascii_lowercase();
    base.contains("ai-gateway.vercel.sh") && (m.starts_with("openai/") || m.starts_with("anthropic/") || m.contains("gpt-") || m.contains("claude"))
}

pub fn resolve(cfg: &Config, keys: &HashMap<String, String>, role: &str, chosen: &dyn Fn(&str) -> Option<(String, String)>) -> anyhow::Result<Target> {
    let mut role = role.to_string();
    for _ in 0..4 {
        let mut r = cfg.get(&format!("roles.{role}")).with_context(|| format!("no role {role}"))?.clone();
        if let Some((p, m)) = chosen(&role) { r["provider"] = json!(p); r["model"] = json!(m); }
        let provider = r["provider"].as_str().unwrap_or("vercel").to_string();
        let p = cfg.get(&format!("providers.{provider}")).with_context(|| format!("no provider {provider}"))?.clone();
        if gateway_forbidden(p["base_url"].as_str().unwrap_or(""), r["model"].as_str().unwrap_or("")) {
            bail!("role {role}: {} is a GPT or Claude model; it runs on the ChatGPT plan or straight at Anthropic, never through the gateway", r["model"].as_str().unwrap_or(""));
        }
        let key_env = p["key_env"].as_str().unwrap_or("");
        let key = if key_env.is_empty() { String::new() } else { keys.get(key_env).cloned().unwrap_or_default() };
        if !key_env.is_empty() && key.is_empty() {
            if let Some(f) = r["fallback"].as_str() { role = f.into(); continue; }
            bail!("role {role}: provider {provider} has no key ({key_env} missing in /etc/piagent/keys.env)");
        }
        return Ok(Target { provider, kind: p["kind"].as_str().unwrap_or("openai").into(),
            base: p["base_url"].as_str().unwrap_or("").trim_end_matches('/').into(), key,
            model: r["model"].as_str().unwrap_or("").into(), account: String::new() , speed: String::new() });
    }
    bail!("fallback loop for role {role}")
}

/// ChatGPT turned the plan's sign-in away (an expired or ended token): worth renewing it and trying once more.
pub fn sign_in_expired(t: &Target, e: &anyhow::Error) -> bool {
    let text = format!("{e:#}");
    ["chatgpt", "codex"].contains(&t.kind.as_str()) && (text.starts_with("ChatGPT 401") || text.starts_with(&format!("{} 401", t.provider)))
}

pub async fn chat(http: &reqwest::Client, t: &Target, messages: &[Value], tools: &[Value], effort: Option<&str>) -> anyhow::Result<Value> {
    match t.kind.as_str() {
        "chatgpt" | "codex" => responses(http, t, messages, tools, effort).await,
        "anthropic" => anthropic(http, t, messages, tools, effort).await,
        _ => openai(http, t, messages, tools, effort).await,
    }
}

/// Messages for an OpenAI-style server: Claude's own fields removed, and system messages in a row joined into one
/// (some local chat templates take only one; the fixed part stays first, so prefix caching still works).
fn openai_messages(messages: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = vec![];
    for m in messages {
        let mut m = m.clone();
        if let Some(o) = m.as_object_mut() { o.remove("_anthropic"); o.remove("_anthropic_for"); }
        if let Some(last) = out.last_mut() {
            if last["role"] == "system" && m["role"] == "system" && last["content"].is_string() && m["content"].is_string() {
                last["content"] = json!(format!("{}\n\n{}", last["content"].as_str().unwrap_or(""), m["content"].as_str().unwrap_or("")));
                continue;
            }
        }
        out.push(m);
    }
    out
}

async fn openai(http: &reqwest::Client, t: &Target, messages: &[Value], tools: &[Value], effort: Option<&str>) -> anyhow::Result<Value> {
    let msgs = openai_messages(messages);
    let mut body = json!({"model": t.model, "messages": msgs});
    if !tools.is_empty() { body["tools"] = json!(tools); body["tool_choice"] = json!("auto"); }
    if let Some(e) = effort { if t.provider != "local" { body["reasoning_effort"] = json!(e); } }
    // the gateway picks among the providers that serve this model by cost or speed
    if ["cost", "ttft", "tps"].contains(&t.speed.as_str()) && t.base.contains("ai-gateway.vercel.sh") { body["providerOptions"] = json!({"gateway": {"sort": t.speed}}); }
    let mut rq = http.post(format!("{}/chat/completions", t.base)).json(&body).timeout(Duration::from_secs(600));
    if !t.key.is_empty() { rq = rq.bearer_auth(&t.key); }
    let r = rq.send().await.context("model request failed")?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if !status.is_success() { bail!("{} {}: {}", t.provider, status, v["error"].to_string().chars().take(600).collect::<String>()); }
    let mut msg = v["choices"][0]["message"].clone();
    if !msg.is_object() { bail!("no message in response: {}", v.to_string().chars().take(400).collect::<String>()); }
    msg["role"] = json!("assistant");
    Ok(json!({"message": msg, "usage": v["usage"], "model": t.model}))
}

/// "anthropic/claude-opus-5.5" (gateway slug) -> "claude-opus-5-5" (direct API id).
pub fn anthropic_id(m: &str) -> String { m.trim_start_matches("anthropic/").replace('.', "-") }

/// What a thinking block is bound to: Anthropic refuses a replayed thinking block when the model
/// or the tools list differs from the call that made it (a helper hand-off narrows the tools).
fn thinking_binding(model: &str, tools: &[Value]) -> String {
    use sha2::{Digest, Sha256};
    crate::remote_mcp::hex(&Sha256::digest(format!("{model}\n{}", Value::from(tools.to_vec())).as_bytes()))
}

/// Raw assistant blocks to replay: thinking made under another model or tools list is left out
/// (the text and tool calls stay), instead of the whole call failing.
fn replay_blocks(m: &Value, binding: Option<&str>) -> Vec<Value> {
    let raw = m["_anthropic"].as_array().cloned().unwrap_or_default();
    let same = match binding { None => true, Some(b) => m["_anthropic_for"].as_str() == Some(b) };
    if same { return raw; }
    raw.into_iter().filter(|b| !["thinking", "redacted_thinking"].contains(&b["type"].as_str().unwrap_or(""))).collect()
}

fn to_anthropic(messages: &[Value]) -> (Vec<String>, Vec<Value>) { to_anthropic_for(messages, None) }

fn to_anthropic_for(messages: &[Value], binding: Option<&str>) -> (Vec<String>, Vec<Value>) {
    let mut system: Vec<String> = vec![];
    let mut out: Vec<Value> = vec![];
    let push = |out: &mut Vec<Value>, role: &str, blocks: Vec<Value>| {
        if let Some(last) = out.last_mut() {
            if last["role"] == role { last["content"].as_array_mut().unwrap().extend(blocks); return; }
        }
        out.push(json!({"role": role, "content": blocks}));
    };
    for m in messages {
        match m["role"].as_str().unwrap_or("") {
            // each system message stays its own block: the first is the part that does not change between calls
            "system" => system.push(m["content"].as_str().unwrap_or("").to_string()),
            "assistant" => {
                if m.get("_anthropic").is_some() { push(&mut out, "assistant", replay_blocks(m, binding)); continue; }
                let mut b = vec![];
                if let Some(t) = m["content"].as_str() { if !t.is_empty() { b.push(json!({"type": "text", "text": t})); } }
                for tc in m["tool_calls"].as_array().cloned().unwrap_or_default() {
                    let input: Value = serde_json::from_str(tc["function"]["arguments"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                    b.push(json!({"type": "tool_use", "id": tc["id"], "name": tc["function"]["name"], "input": input}));
                }
                push(&mut out, "assistant", b);
            }
            "tool" => push(&mut out, "user", vec![json!({"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]})]),
            _ => {
                let blocks = match &m["content"] {
                    Value::String(s) => vec![json!({"type": "text", "text": s})],
                    Value::Array(parts) => parts.iter().filter_map(|p| match p["type"].as_str() {
                        Some("text") => Some(json!({"type": "text", "text": p["text"]})),
                        Some("image_url") => {
                            let url = p["image_url"]["url"].as_str().unwrap_or("");
                            let (meta, data) = url.split_once(',')?;
                            let mime = meta.trim_start_matches("data:").trim_end_matches(";base64");
                            Some(json!({"type": "image", "source": {"type": "base64", "media_type": mime, "data": data}}))
                        }
                        _ => None }).collect(),
                    _ => vec![],
                };
                push(&mut out, "user", blocks);
            }
        }
    }
    (system, out)
}

async fn anthropic(http: &reqwest::Client, t: &Target, messages: &[Value], tools: &[Value], effort: Option<&str>) -> anyhow::Result<Value> {
    let model = anthropic_id(&t.model);
    let binding = thinking_binding(&model, tools);
    let (system, msgs) = to_anthropic_for(messages, Some(&binding));
    let atools: Vec<Value> = tools.iter().map(|x| json!({"name": x["function"]["name"], "description": x["function"]["description"],
        "input_schema": x["function"]["parameters"]})).collect();
    let mut body = json!({"model": model, "max_tokens": 16000, "messages": msgs, "thinking": {"type": "adaptive"}});
    if !system.is_empty() { body["system"] = anthropic_system(&system); }
    // the conversation so far, cached as it grows (each tool round resends it all)
    body["cache_control"] = json!({"type": "ephemeral"});
    if !atools.is_empty() { body["tools"] = json!(atools); }
    body["output_config"] = json!({"effort": effort.unwrap_or("high")});
    let mut rq = http.post(format!("{}/v1/messages", t.base)).json(&body).timeout(Duration::from_secs(900))
        .header("x-api-key", &t.key).header("anthropic-version", "2023-06-01");
    if model.contains("opus-5") || model.contains("fable-5") || model.contains("sonnet-5-5") {
        body["fallbacks"] = json!("default");
        rq = http.post(format!("{}/v1/messages", t.base)).json(&body).timeout(Duration::from_secs(900))
            .header("x-api-key", &t.key).header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", "server-side-fallback-2026-07-01");
    }
    let r = rq.send().await.context("anthropic request failed")?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if !status.is_success() { bail!("anthropic {status}: {}", v["error"].to_string().chars().take(600).collect::<String>()); }
    if v["stop_reason"] == "refusal" { bail!("model refused: {}", v["stop_details"]); }
    let content = v["content"].as_array().cloned().unwrap_or_default();
    let text: Vec<String> = content.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str().map(String::from)).collect();
    let calls: Vec<Value> = content.iter().filter(|b| b["type"] == "tool_use").map(|b| json!({"id": b["id"], "type": "function",
        "function": {"name": b["name"], "arguments": b["input"].to_string()}})).collect();
    let mut msg = json!({"role": "assistant", "content": text.join("\n"), "_anthropic": content, "_anthropic_for": binding});
    if !calls.is_empty() { msg["tool_calls"] = json!(calls); }
    let mut usage = v["usage"].clone();
    if let Some(cost) = anthropic_cost(&model, &usage) { usage["cost"] = json!(cost); }
    Ok(json!({"message": msg, "usage": usage, "model": model}))
}

/// System blocks for Claude. The tools and the first block (persona, rules, memory, skills: the same on every call
/// until the human changes them) get a cache mark; what changes per task (the clock, what is running) comes after it.
fn anthropic_system(parts: &[String]) -> Value {
    json!(parts.iter().filter(|p| !p.is_empty()).enumerate().map(|(i, p)| {
        let mut b = json!({"type": "text", "text": p});
        if i == 0 { b["cache_control"] = json!({"type": "ephemeral"}); }
        b
    }).collect::<Vec<_>>())
}

/// What a Claude call cost in dollars, from its token counts (Claude reports tokens, not prices), so task budgets see it.
/// Cached reads are cheap; 5-minute cache writes cost a quarter extra.
fn anthropic_cost(model: &str, u: &Value) -> Option<f64> {
    // $ per million tokens in and out, and a cached read's price as a share of the input price
    let (input, output, read) = match model {
        m if m.starts_with("claude-haiku-5-5") => (0.10, 0.50, 0.1),
        m if m.starts_with("claude-sonnet-5-5") => (2.0, 10.0, 0.05),
        m if m.starts_with("claude-opus-5-5") => (4.0, 20.0, 0.05),
        m if m.starts_with("claude-fable-5-2") => (8.0, 40.0, 0.025),
        _ => return None,
    };
    let n = |k: &str| u[k].as_f64().unwrap_or(0.0);
    let dollars = (n("input_tokens") * input + n("cache_creation_input_tokens") * input * 1.25 + n("cache_read_input_tokens") * input * read + n("output_tokens") * output) / 1e6;
    Some((dollars * 1e6).round() / 1e6)
}

/// Chat messages -> (instructions, Responses API input items).
fn to_responses(messages: &[Value]) -> (String, Vec<Value>) {
    let (mut sys, mut out) = (vec![], vec![]);
    for m in messages {
        match m["role"].as_str().unwrap_or("") {
            "system" => sys.push(m["content"].as_str().unwrap_or("").to_string()),
            "assistant" => {
                if let Some(t) = m["content"].as_str().filter(|t| !t.is_empty()) {
                    out.push(json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": t}]}));
                }
                for c in m["tool_calls"].as_array().into_iter().flatten() {
                    out.push(json!({"type": "function_call", "call_id": c["id"], "name": c["function"]["name"], "arguments": c["function"]["arguments"]}));
                }
            }
            "tool" => out.push(json!({"type": "function_call_output", "call_id": m["tool_call_id"], "output": m["content"]})),
            _ => {
                let parts: Vec<Value> = match &m["content"] {
                    Value::Array(p) => p.iter().map(|p| if p["type"] == "image_url" { json!({"type": "input_image", "image_url": p["image_url"]["url"]}) }
                        else { json!({"type": "input_text", "text": p["text"]}) }).collect(),
                    c => vec![json!({"type": "input_text", "text": c.as_str().unwrap_or("")})],
                };
                out.push(json!({"type": "message", "role": "user", "content": parts}));
            }
        }
    }
    (sys.join("\n\n"), out)
}

/// Collect a finished Responses event stream into one chat message.
fn from_responses(sse: &str) -> anyhow::Result<Value> {
    let (mut text, mut calls, mut usage) = (vec![], vec![], None);
    for d in sse.lines().filter_map(|l| l.strip_prefix("data:")) {
        let Ok(e) = serde_json::from_str::<Value>(d.trim()) else { continue };
        match e["type"].as_str().unwrap_or("") {
            "response.output_item.done" if e["item"]["type"] == "message" =>
                text.extend(e["item"]["content"].as_array().into_iter().flatten().filter_map(|c| c["text"].as_str().or(c["refusal"].as_str()).map(String::from))),
            "response.output_item.done" if e["item"]["type"] == "function_call" =>
                calls.push(json!({"id": e["item"]["call_id"], "type": "function", "function": {"name": e["item"]["name"], "arguments": e["item"]["arguments"]}})),
            "response.completed" => usage = Some(e["response"]["usage"].clone()),
            "response.failed" | "response.incomplete" | "error" =>
                bail!("ChatGPT: {}", explain(e["response"]["error"]["code"].as_str().or(e["code"].as_str()).unwrap_or("the answer was cut off"))),
            _ => {}
        }
    }
    let usage = usage.context("ChatGPT: the answer stopped before it was complete")?;
    let mut msg = json!({"role": "assistant", "content": text.join("\n")});
    if !calls.is_empty() { msg["tool_calls"] = json!(calls); }
    Ok(json!({"message": msg, "usage": usage}))
}

fn explain(code: &str) -> &str {
    match code {
        "subscription_sharing_usage_limit_exceeded" => "the plan's usage limit for this app is reached; see chatgpt.com/settings/usage",
        "subscription_sharing_user_not_eligible" => "plan use is not available for this ChatGPT account",
        "subscription_sharing_invalid_user" => "the human must sign in with ChatGPT again",
        c => c,
    }
}

/// Responses API with the human's ChatGPT plan (it requires store=false and streaming).
async fn responses(http: &reqwest::Client, t: &Target, messages: &[Value], tools: &[Value], effort: Option<&str>) -> anyhow::Result<Value> {
    let (sys, input) = to_responses(messages);
    let mut body = json!({"model": t.model, "input": input, "store": false, "stream": true});
    if !sys.is_empty() { body["instructions"] = json!(sys); }
    if !tools.is_empty() {
        body["tools"] = json!(tools.iter().map(|x| json!({"type": "function", "name": x["function"]["name"], "description": x["function"]["description"],
            "parameters": x["function"]["parameters"], "strict": false})).collect::<Vec<_>>());
    }
    if let Some(e) = effort { body["reasoning"] = json!({"effort": e}); }
    if t.speed == "priority" { body["service_tier"] = json!("priority"); }
    let mut rq = http.post(format!("{}/responses", t.base)).bearer_auth(&t.key);
    if t.kind == "codex" {
        // the plan signed in by code: ChatGPT's Codex endpoint wants the account and these headers
        rq = rq.header("chatgpt-account-id", &t.account).header("OpenAI-Beta", "responses=experimental").header("originator", "pi_agent_os").header("accept", "text/event-stream");
    }
    let r = rq.json(&body).timeout(Duration::from_secs(900)).send().await
        .map_err(|e| e.without_url()).context("ChatGPT request failed")?;
    let st = r.status();
    let text = r.text().await.context("ChatGPT: the connection broke during the answer")?;
    if !st.is_success() {
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let why = v["error"]["code"].as_str().map(explain).or(v["error"]["message"].as_str()).or(v["detail"].as_str()).unwrap_or("no reason given");
        bail!("ChatGPT {}: {}", st.as_u16(), why.chars().take(400).collect::<String>());
    }
    let mut out = from_responses(&text)?;
    out["model"] = json!(t.model);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test] async fn a_malformed_reply_is_an_error_not_a_crash() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let app = axum::Router::new().route("/chat/completions", axum::routing::post(|| async { axum::Json(json!({"choices": [{"message": "oops"}]})) }));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let t = Target { provider: "local".into(), kind: "openai".into(), base, key: String::new(), model: "m".into(), account: String::new(), speed: String::new() };
        let e = openai(&reqwest::Client::new(), &t, &[json!({"role": "user", "content": "hi"})], &[], None).await.unwrap_err();
        assert!(e.to_string().contains("no message in response"), "{e}");
    }
    #[test] fn ids() { assert_eq!(anthropic_id("anthropic/claude-opus-5.5"), "claude-opus-5-5"); assert_eq!(anthropic_id("anthropic/claude-fable-5.2"), "claude-fable-5-2"); }
    #[test] fn translate() {
        let m = vec![json!({"role": "system", "content": "sys"}), json!({"role": "user", "content": "hi"}),
            json!({"role": "assistant", "content": "", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "ls", "arguments": "{\"p\":1}"}}]}),
            json!({"role": "tool", "tool_call_id": "t1", "content": "out"}),
            json!({"role": "user", "content": [{"type": "text", "text": "see"}, {"type": "image_url", "image_url": {"url": "data:image/jpeg;base64,QUJD"}}]})];
        let (s, a) = to_anthropic(&m);
        assert_eq!(s, ["sys"]);
        assert_eq!(a.len(), 3);
        assert_eq!(a[1]["content"][0]["input"]["p"], 1);
        assert_eq!(a[2]["content"][0]["type"], "tool_result");
        assert_eq!(a[2]["content"][2]["source"]["media_type"], "image/jpeg");
    }
    #[test] fn thinking_is_replayed_only_to_the_tools_it_was_made_with() {
        // the 11 AM watcher: its helper hand-off narrowed the tools, and Claude refused the old thinking block
        let all = vec![json!({"function": {"name": "web_search"}}), json!({"function": {"name": "spawn_agent"}})];
        let narrowed = vec![json!({"function": {"name": "spawn_agent"}})];
        let made = thinking_binding("claude-haiku-5-5", &all);
        let m = vec![json!({"role": "user", "content": "check"}),
            json!({"role": "assistant", "content": "", "_anthropic_for": made, "_anthropic": [
                {"type": "thinking", "thinking": "...", "signature": "sig"},
                {"type": "tool_use", "id": "t1", "name": "web_search", "input": {}}]}),
            json!({"role": "tool", "tool_call_id": "t1", "content": "out"})];
        let kinds = |b: &str| { let (_, a) = to_anthropic_for(&m, Some(b)); a[1]["content"].as_array().unwrap().iter().map(|x| x["type"].as_str().unwrap().to_string()).collect::<Vec<_>>() };
        assert_eq!(kinds(&made), ["thinking", "tool_use"], "same tools: replayed as it was");
        assert_eq!(kinds(&thinking_binding("claude-haiku-5-5", &narrowed)), ["tool_use"], "other tools: the thinking is left out");
        assert_eq!(kinds(&thinking_binding("claude-sonnet-5-5", &all)), ["tool_use"], "another model: the thinking is left out");
    }
    #[test] fn claude_calls_are_cached_and_priced() {
        // the fixed part gets the cache mark, the per-task part comes after it
        let m = vec![json!({"role": "system", "content": "persona and rules"}), json!({"role": "system", "content": "Now: 9:41 AM"}), json!({"role": "user", "content": "hi"})];
        let (s, _) = to_anthropic(&m);
        let sys = anthropic_system(&s);
        assert_eq!(sys[0]["cache_control"]["type"], "ephemeral");
        assert!(sys[1].get("cache_control").is_none() && sys[1]["text"] == "Now: 9:41 AM");
        // 1M uncached in + 1M cached reads + 1M out on Haiku 5.5: 0.10 + 0.01 + 0.50
        let u = json!({"input_tokens": 1_000_000, "cache_read_input_tokens": 1_000_000, "cache_creation_input_tokens": 0, "output_tokens": 1_000_000});
        assert!((anthropic_cost("claude-haiku-5-5", &u).unwrap() - 0.61).abs() < 1e-9);
        assert!(anthropic_cost("claude-unknown", &u).is_none());
    }
    #[test] fn openai_servers_get_one_system_message() {
        let m = vec![json!({"role": "system", "content": "persona and rules"}), json!({"role": "system", "content": "Now: 9:41 AM"}),
                     json!({"role": "user", "content": "hi"}), json!({"role": "assistant", "content": "yo", "_anthropic_for": "x"})];
        let o = openai_messages(&m);
        assert_eq!(o.len(), 3);
        assert_eq!(o[0]["content"], "persona and rules\n\nNow: 9:41 AM");
        assert!(o[2].get("_anthropic_for").is_none());
    }
    #[test] fn a_turned_away_plan_sign_in_is_spotted() {
        let t = |kind: &str| Target { provider: "chatgpt".into(), kind: kind.into(), base: String::new(), key: String::new(), model: "m".into(), account: String::new(), speed: String::new() };
        assert!(sign_in_expired(&t("codex"), &anyhow::anyhow!("ChatGPT 401: token_expired")));
        assert!(sign_in_expired(&t("chatgpt"), &anyhow::anyhow!("chatgpt 401 Unauthorized: {{}}")));
        assert!(!sign_in_expired(&t("codex"), &anyhow::anyhow!("ChatGPT 429: slow down")));
        assert!(!sign_in_expired(&t("codex"), &anyhow::anyhow!("ChatGPT 400: at most 401 items")), "only the status counts");
        assert!(!sign_in_expired(&t("openai"), &anyhow::anyhow!("openai 401 Unauthorized: bad key")), "an API key is not renewed");
    }
    #[test] fn role_fallback() {
        let cfg = Config::from_str("").unwrap();
        let mut keys = HashMap::new();
        keys.insert("AI_GATEWAY_API_KEY".to_string(), "k".to_string());
        let t = resolve(&cfg, &keys, "watcher", &|_| None).unwrap(); // local needs no key
        assert_eq!(t.provider, "local");
        let t = resolve(&cfg, &keys, "hardest", &|_| None).unwrap();
        assert_eq!(t.model, "deepseek/deepseek-v4.1-flash-1017");
        // GPT or Claude through the gateway is refused, whoever asks for it
        for m in ["openai/gpt-6.2-sol", "anthropic/claude-opus-5.5", "gpt-6.2-sol", "Claude-Opus"] {
            assert!(resolve(&cfg, &keys, "operator", &|_| Some(("vercel".into(), m.into()))).is_err(), "{m}");
        }
        assert!(resolve(&cfg, &keys, "operator", &|_| Some(("vercel".into(), "google/gemini-4-neon".into()))).is_ok());
        assert!(resolve(&cfg, &HashMap::new(), "operator", &|_| None).is_err());
        let t = resolve(&cfg, &HashMap::new(), "operator", &|_| Some(("local".into(), "qwen3:4b".into()))).unwrap();
        assert_eq!((t.provider.as_str(), t.model.as_str()), ("local", "qwen3:4b"));
    }
    #[test] fn responses_translation() {
        let m = vec![json!({"role": "system", "content": "sys"}),
            json!({"role": "user", "content": [{"type": "text", "text": "see"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,QQ=="}}]}),
            json!({"role": "assistant", "content": "ok", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "ls", "arguments": "{}"}}]}),
            json!({"role": "tool", "tool_call_id": "c1", "content": "out"})];
        let (s, i) = to_responses(&m);
        assert_eq!(s, "sys");
        assert_eq!(i.iter().map(|x| x["type"].as_str().unwrap()).collect::<Vec<_>>(), ["message", "message", "function_call", "function_call_output"]);
        assert_eq!(i[0]["content"][1]["type"], "input_image");
    }
    #[test] fn responses_stream_must_complete() {
        let ev = |v: Value| format!("event: x\ndata: {v}\n\n");
        let body = ev(json!({"type": "response.output_item.done", "item": {"type": "message", "content": [{"type": "output_text", "text": "hi"}]}}))
            + &ev(json!({"type": "response.output_item.done", "item": {"type": "function_call", "call_id": "c2", "name": "ls", "arguments": "{}"}}));
        assert!(from_responses(&body).is_err());
        let r = from_responses(&(body + &ev(json!({"type": "response.completed", "response": {"usage": {"input_tokens": 3}}})))).unwrap();
        assert_eq!((r["message"]["content"].as_str(), r["message"]["tool_calls"][0]["id"].as_str()), (Some("hi"), Some("c2")));
        let e = from_responses(&ev(json!({"type": "response.failed", "response": {"error": {"code": "subscription_sharing_usage_limit_exceeded"}}}))).unwrap_err();
        assert!(e.to_string().contains("usage limit"));
    }
}
