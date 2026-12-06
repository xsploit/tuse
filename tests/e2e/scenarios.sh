# Sourced by entrypoint.sh in a fresh, network-isolated container.
submit() {
    id=$(pi ask -b "$1")
    test -n "$id"
}
is_done() { pi task "$id" | jq -e --arg answer "$1 complete" '.task.status == "done" and .task.result == $answer' >/dev/null; }
finish() { wait_for is_done "$1"; }
approval_id() {
    pi approvals | jq -er --arg task "$id" '.[] | select(.task_id == $task and (.review | startswith("LOOKS-RIGHT"))) | .id'
}
pending() { approval=$(approval_id); }
# Assert against the tool response in a subsequent model request, scoped to its call ID.
tool_text() {
    jq -ser --arg call "$1" '[.[].messages[] | select(.role == "tool" and .tool_call_id == $call)][-1].content // empty' "$state/requests.jsonl"
}
# jq: the request a model call is about = its last plain-text user message (chats are continuous).
current='def current: [.messages[] | select(.role == "user" and (.content|type) == "string") | .content][-1]; '
rpc() {
    curl -fsS --json "$(jq -nc --arg method "$1" --argjson params "$2" '{$method,$params}')"         -H "Authorization: Bearer $(as_user pi cat /var/lib/piagent/web.token)" http://127.0.0.1:47800/api/rpc | jq -e .result
}
audit() {
    pi audit 100 | awk -v tool="$1" -v decision="$2" '$3 == tool && $4 == decision {found=1} END {exit !found}'
    # CLI rows omit task IDs. Check that the matching record belongs to this task.
    test "$(sqlite3 /var/lib/piagent/state.db "SELECT count(*) FROM audit WHERE task_id='$id' AND tool='$1' AND decision='$2'")" = 1
}
happy() {
    pi happy | grep -Fx 'happy complete'
    id=$(pi tasks | awk '$NF == "happy" {print $1}')
    is_done happy
    test "$(stat -c %U /home/agent/e2e.txt)" = agent
    test "$(cat /home/agent/e2e.txt)" = ok
    audit system_info allow
    audit shell allow
}
block() {
    submit block
    finish block
    [[ $(tool_text block-0) == BLOCKED* ]]
    test -s /etc/debian_version
    test -x /usr/bin/agentd
    audit shell block
}
approvals() {
    submit allow
    wait_for pending
    test ! -e /home/agent/allow
    pi approve "$approval" once | jq -e '.status == "approved"'
    finish allow
    test "$(cat /home/agent/allow)" = ran
    audit shell ask:approved

    submit deny
    wait_for pending
    pi deny "$approval" 'keep it running' | jq -e '.status == "denied"'
    finish deny
    [[ $(tool_text deny-0) == 'DENIED by the human'*'keep it running'* ]]
    test ! -e /home/agent/deny
    audit shell ask:denied
}
preapproval() {
    submit in-advance
    wait_for pending
    test ! -e /home/agent/in-advance
    pi approvals | jq -e --arg a "$approval" '.[] | select(.id == $a) | .pre == 1 and [.choices[].id] == ["allow_once","deny"]'
    first=$approval
    pi approve "$approval" once | jq -e '.status == "approved"'
    # the exact action runs once without a question; repeating it asks again
    again() { pending && test "$approval" != "$first"; }
    wait_for again
    [[ $(tool_text in-advance-0) == 'APPROVED in advance'* ]]
    test "$(cat /home/agent/in-advance)" = ran
    audit shell ask:preapproved
    pi deny "$approval" enough >/dev/null
    finish in-advance
    [[ $(tool_text in-advance-2) == 'DENIED by the human'* ]]
}
proactive() { # source prompt: queue a background turn as the broker would, and wake the brain
    id=task_$2
    sqlite3 /var/lib/piagent/state.db "INSERT INTO tasks(id,created,updated,source,prompt,role,status,proactive,allow_actions,chat_id)
        VALUES('$id',strftime('%s','now'),strftime('%s','now'),'$1','$2','','queued',1,0,'main')"
    pi ask -b follow-up >/dev/null
    finish "$2"
}
spoke_first() { rpc chat.messages '{"limit":200}' | jq -ec '[.[] | select(.source == "goal" or .source == "mail" or .source == "digest") | .source]'; }
interruptions() {
    local at
    at() { date -d "$1" +%H:%M; }
    rpc prefs.set "$(jq -nc --arg f "$(at '-1 hour')" --arg t "$(at '+1 hour')" '{quiet_from:$f,quiet_to:$t}')"
    proactive goal quiet-goal
    proactive mail quiet-mail
    # a mail turn has one tool, and it is still policy that answers
    [[ $(tool_text quiet-mail-0) == BLOCKED* ]]
    jq -se "$current"'[.[] | select(current == "quiet-mail") | [.tools[].function.name]] | all(. == ["connector"]) and length == 2' "$state/requests.jsonl"
    test "$(spoke_first)" = '[]'
    rpc prefs.get '{}' | jq -e '.held == 2 and .quiet_now'
    # written before quiet hours ended, delivered as one message after
    sqlite3 /var/lib/piagent/state.db "UPDATE tasks SET updated=updated-7200 WHERE delivery='held'"
    rpc prefs.set "$(jq -nc --arg f "$(at '+1 hour')" --arg t "$(at '-1 hour')" '{quiet_from:$f,quiet_to:$t}')"
    test "$(spoke_first)" = '["digest"]'
    rpc chat.messages '{"limit":200}' | jq -e '.[] | select(.source == "digest") | .result | contains("quiet-goal complete") and contains("quiet-mail complete")'
    as_user agent python3 - <<'PY' | grep -F 'for the human only'
import json, socket
s = socket.socket(socket.AF_UNIX); s.connect("/run/piagent/broker.sock")
s.sendall(json.dumps({"id": 1, "method": "prefs.set", "params": {"daily_limit": 50}}).encode() + bytes([10]))
print(s.recv(4096).decode())
PY
}
identity() {
    submit identity
    wait_for pending
    if as_user agent agent approve "$approval" >"$state/forbidden" 2>&1; then return 1; fi
    grep -F 'not allowed' "$state/forbidden"
    if as_user agent cat /var/lib/piagent/web.token > /dev/null 2>"$state/forbidden"; then return 1; fi
    grep -Fi 'permission denied' "$state/forbidden"
    test "$(approval_id)" = "$approval"
    pi deny "$approval" cleanup >/dev/null
    finish identity
    test ! -e /home/agent/identity
}
sentinel() {
    submit sentinel
    finish sentinel
    test "$(cat "$state/received-header")" = 'Bearer dummy-e2e-sentinel'
    [[ $(tool_text sentinel-0) == '[BEGIN EXTERNAL CONTENT'*'Received Bearer {{secret:TEST}}'*'[END EXTERNAL CONTENT]'* ]]
    [[ $(tool_text sentinel-1) == 'BLOCKED by Sentinel'* ]]
    audit http_request allow
    audit shell secret-denied
}
browser() {
    submit browser
    finish browser
    test "$(cat "$state/form-receipt")" = 'value=chromium+proof'
    for tool in browser_open browser_type browser_click; do audit "$tool" allow; done
    [[ $(tool_text browser-0) == '[browser agent report]'*'form complete'* ]]
}
browser_secret() {
    submit browser-secret
    finish browser-secret
    # the page got the real value; the agent only ever saw the placeholder
    test "$(cat "$state/form-receipt")" = 'value=dummy-web-secret'
    audit browser_type allow
    # (a negated command does not stop the script, so test it explicitly)
    if grep -q 'dummy-web-secret' "$state/requests.jsonl"; then return 1; fi
}
desktop() {
    submit desktop
    finish desktop
    tool_text desktop-0 | sed '1d;$d' | jq -e '(.toplevels | type) == "array"'
    jq -ser "$current"'[.[] | select(current == "desktop") | .messages[] |
        select(.role == "user" and (.content|type) == "array") | .content[] |
        select(.type == "image_url") | .image_url.url][-1]' "$state/requests.jsonl" > "$state/image.url"
    cut -d, -f2 "$state/image.url" | base64 -d > "$state/screenshot"
    case "$(cut -d, -f1 "$state/image.url")" in
        data:image/png\;base64) test "$(od -An -tx1 -N8 "$state/screenshot" | xargs)" = '89 50 4e 47 0d 0a 1a 0a';;
        data:image/jpeg\;base64) test "$(od -An -tx1 -N3 "$state/screenshot" | xargs)" = 'ff d8 ff';;
        *) return 1;;
    esac
    audit list_windows allow
    audit screenshot allow
}
mcp_call() {
    curl -fsS --json "$(jq -nc --arg method "$1" --argjson params "$2" '{jsonrpc:"2.0",id:1,$method,$params}')" \
        -H "Authorization: Bearer $token" http://127.0.0.1:47800/mcp
}
mcp() {
    local token
    token=$(cat /var/lib/piagent/mcp.token)
    # the agent cannot read the shared token at all
    if as_user agent test -r /var/lib/piagent/mcp.token; then return 1; fi
    mcp_call initialize '{}' | jq -e '.result.serverInfo.name == "piagent"'
    mcp_call tools/list '{}' | jq -e 'any(.result.tools[]; .name == "shell")'
    mcp_call tools/call '{"name":"system_info","arguments":{}}' | jq -e '.result.content[0].text | fromjson | .os | contains("trixie")'
    test "$(curl -sS -o /dev/null -w '%{http_code}' --json '{"id":1,"method":"initialize"}' \
        -H 'Authorization: Bearer wrong' http://127.0.0.1:47800/mcp)" = 401
    # the agent's own programs cannot use the shared token: they get one bound to a running task
    test "$(as_user agent curl -sS -o /dev/null -w '%{http_code}' --json '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
        -H "Authorization: Bearer $token" http://127.0.0.1:47800/mcp)" = 403
}
dbus_rpc() {
    as_user pi busctl --json=short call org.piagent.Agent1 /org/piagent/Agent1 org.piagent.Agent1 "$@" | jq -er '.data[0] | fromjson'
}
dbus() {
    dbus_rpc Status | jq -e '.autonomy == "full"'
    id=$(dbus_rpc Submit s dbus | jq -er 'select(.source == "dbus") | .id')
    finish dbus
}
restart() {
    submit restart
    wait_for test -e "$state/interrupted"
    pi task "$id" | jq -e '.task.status == "running"'
    kill -KILL "$broker"
    wait_for test ! -e "/proc/$broker"
    start_broker
    finish restart
    grep -F 're-queued 1 interrupted task' "$state/broker.log"
    jq -se "$current"'[.[] | select(current == "restart")] | length == 2' "$state/requests.jsonl"
}
model_privacy() {
    test -s "$state/requests.jsonl"
    if grep -Eq 'dummy-e2e-(sentinel|gateway)' "$state/requests.jsonl"; then
        echo "Unexpected fixture credential in model body"; return 1
    fi
    jq -se 'any(.[]; .messages[0].content | contains("strict reviewer"))' "$state/requests.jsonl"
}
conversation() {
    local chat main side
    submit remember-me
    finish remember-me
    submit follow-up
    finish follow-up
    main=$(jq -sc "$current"'[.[] | select(current == "follow-up")][0].messages | map([.role, .content])' "$state/requests.jsonl")
    # the previous turn and its answer sit right before the new message
    jq -e '.[-3:] == [["user","remember-me"],["assistant","remember-me complete"],["user","follow-up"]]' <<<"$main"
    chat=$(rpc chat.create '{"title":"Side"}' | jq -er .id)
    id=$(rpc task.submit "$(jq -nc --arg chat "$chat" '{prompt:"side-chat",$chat}')" | jq -er .id)
    finish side-chat
    side=$(jq -sc "$current"'[.[] | select(current == "side-chat")][0].messages | map(.role)' "$state/requests.jsonl")
    # no history from other chats: the instructions (cached part first, joined into one system message for
    # OpenAI-style servers), then the message
    test "$side" = '["system","user"]'
}
screen() {
    # the live screen is token-gated and never serves files from outside the noVNC package
    local url=http://127.0.0.1:47800/screen/ws
    local -a ws=(-sS -o /dev/null -w '%{http_code}' --max-time 5 -H 'Connection: Upgrade' -H 'Upgrade: websocket'
        -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==')
    test "$(curl "${ws[@]}" "$url")" = 401
    test "$(curl "${ws[@]}" "$url?token=wrong")" = 401
    test "$(curl -sS -o /dev/null -w '%{http_code}' --path-as-is http://127.0.0.1:47800/screen/../../../etc/passwd.js)" = 404
}
child_is() {
    child=$(rpc task.list '{}' | jq -er --arg p "$parent" --arg s "$1" '.[] | select(.parent == $p and .status == $s) | .id')
}
handoff_shown() {
    rpc chat.messages '{}' | jq -e '[.[] | select(.source == "handoff")] | length == 1 and .[0].result == "handoff complete"'
}
background() {
    local parent child prompt
    submit background
    parent=$id
    finish background
    wait_for child_is running
    # the chat answers while the child is still working, and can see it
    submit meanwhile
    finish meanwhile
    child_is running
    tool_text meanwhile-0 | sed '1d;$d' | jq -e --arg c "$child" '.[0].id == $c and .[0].status == "running"'
    # interrupt the child; it runs again and is still reported exactly once
    broker=$(pgrep -x -f 'agentd broker')
    kill -KILL "$broker"
    wait_for test ! -e "/proc/$broker"
    start_broker
    wait_for child_is running
    test -z "$(sqlite3 /var/lib/piagent/state.db "SELECT id FROM tasks WHERE source='handoff'")"
    touch "$state/release"
    wait_for handoff_shown
    child_is done
    test "$(sqlite3 /var/lib/piagent/state.db "SELECT count(*), min(proactive), max(allow_actions), min(chat_id) FROM tasks WHERE source='handoff'")" = '1|1|0|main'
    prompt=$(jq -sr "$current"'[.[] | select(current | startswith("Background agents you started")) | current][0]' "$state/requests.jsonl")
    [[ $prompt == *'[BEGIN EXTERNAL CONTENT'*'report: slow-child complete'*'[END EXTERNAL CONTENT]' ]]
}
run_scenarios() {
    local result failed=0 scenario
    local -a table=()
    for scenario in happy block approvals preapproval identity sentinel browser browser_secret desktop mcp dbus restart conversation screen background interruptions model_privacy; do
        set +e
        (set -Eeuo pipefail; trap 'echo "Failure at line $LINENO: $BASH_COMMAND" >&2' ERR; "$scenario") > "$state/$scenario.log" 2>&1
        result=$?
        set -e
        if (( result )); then
            table+=("FAIL  $scenario"); failed=1
            cat "$state/$scenario.log" >&2
        else
            table+=("PASS  $scenario")
        fi
    done
    printf '%s\n' "${table[@]}"
    return "$failed"
}
