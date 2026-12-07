"""Loopback model, HTTP receiver and browser form for the offline e2e suite."""
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STATE = Path("/run/e2e")
BASE = "http://127.0.0.1:47801"
KEY = (Path("/etc/piagent/keys.env").read_text().strip().split("=", 1)[1])
LOCK = threading.Lock()


def shell(command):
    return ("shell", {"command": command})


def approval(marker):
    return shell(f"systemctl stop nonexistent.service; echo ran > /home/agent/{marker}")


SCRIPTS = {
    "happy": [("system_info", {}), shell("echo ok > /home/agent/e2e.txt")],
    "block": [shell("rm -rf /")],
    "allow": [approval("allow")],
    "deny": [approval("deny")],
    "identity": [approval("identity")],
    "in-advance": [("preapprove", {"tool": "shell", "args": approval("in-advance")[1]}),
                   approval("in-advance"), approval("in-advance")],
    "quiet-goal": [],
    "quiet-mail": [("connector", {"service": "none", "method": "read"})],
    "sentinel": [("http_request", {"url": BASE + "/secret",
                                   "headers": {"Authorization": "Bearer {{secret:TEST}}"}}),
                 shell("echo {{secret:TEST}}")],
    "browser": [("browse", {"assignment": "form"})],
    "form": [("browser_open", {"url": BASE + "/form"}),
             ("browser_type", {"ref": 1, "text": "chromium proof"}),
             ("browser_click", {"ref": 2})],
    "browser-secret": [("browse", {"assignment": "secretform"})],
    "secretform": [("browser_open", {"url": BASE + "/form"}),
                   ("browser_type", {"ref": 1, "text": "{{secret:WEB}}"}),
                   ("browser_click", {"ref": 2})],
    "desktop": [("list_windows", {}), ("screenshot", {})],
    "remember-me": [],
    "follow-up": [],
    "side-chat": [],
    "dbus": [],
    "background": [("spawn_agent", {"role": "researcher", "task": "slow-child", "background": True})],
    "slow-child": [],
    "meanwhile": [("agents", {"action": "list"})],
    "restart": [],
}


def reply(body):
    messages = body["messages"]
    system = messages[0]["content"]
    # chats are continuous: earlier turns come first, the current request is the last
    # plain-text user message (tool images arrive as a list)
    prompt = [m["content"] for m in messages if m["role"] == "user" and isinstance(m["content"], str)][-1]
    if "strict reviewer" in system:
        answer = json.dumps({"pass": True, "issues": ""})
    elif system.startswith("You keep running notes"):  # a long chat's notes, written in the background
        answer = "Human: asked for the fixture scenarios.\nAssistant: ran them."
    elif system.startswith("You review one risky action"):
        answer = "LOOKS-RIGHT harmless fixture action."
    else:
        if prompt.startswith("Background agents you started"):
            return {"role": "assistant", "content": "handoff complete"}
        index = sum(m["role"] == "tool" for m in messages)
        script = SCRIPTS[prompt]
        if prompt == "slow-child":  # holds its model call open until the scenario releases it
            deadline = time.time() + 60
            while not (STATE / "release").exists() and time.time() < deadline:
                time.sleep(0.1)
        if prompt == "restart":
            with LOCK:
                first = not (STATE / "interrupted").exists()
                (STATE / "interrupted").touch()
            if first:
                time.sleep(20)
        if index < len(script):
            tool, args = script[index]
            if prompt in ("form", "secretform") and index > 0:  # like a real model: the tab id comes from the page it opened
                seen = [m["content"] for m in messages if m["role"] == "tool" and isinstance(m["content"], str)]
                tab = re.search(r"tab (\S+)", seen[-1]) if seen else None
                args = {**args, "tab": tab.group(1) if tab else ""}
            if tool not in {t["function"]["name"] for t in body["tools"]}:
                raise ValueError(f"{tool} missing from advertised tools")
            return {"role": "assistant", "content": None, "tool_calls": [
                {"id": f"{prompt}-{index}", "type": "function",
                 "function": {"name": tool, "arguments": json.dumps(args)}}]}
        answer = prompt + " complete"
    return {"role": "assistant", "content": answer}


class Handler(BaseHTTPRequestHandler):
    def respond(self, data, kind="text/plain"):
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.end_headers()
        self.wfile.write(data.encode())

    def do_GET(self):
        if self.path == "/form":
            self.respond("""<form action="/receipt" method="post"><input name="value">
                         <button>Save</button></form>""", "text/html")
        elif self.path == "/secret":
            value = self.headers.get("Authorization", "")
            (STATE / "received-header").write_text(value)
            self.respond("Received " + value)  # Exercise redaction on the return path.
        elif self.path == "/ready":
            self.respond("ready")
        else:
            self.send_error(404)

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path == "/receipt":
            (STATE / "form-receipt").write_text(data)
            self.respond("saved")
        elif self.path == "/v1/chat/completions":
            body = json.loads(data)
            with LOCK, (STATE / "requests.jsonl").open("a") as log:
                print(json.dumps(body), file=log)
            if self.headers.get("Authorization") != "Bearer " + KEY:
                self.send_error(401)
                return
            self.respond(json.dumps({"choices": [{"message": reply(body)}]}), "application/json")
        else:
            self.send_error(404)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 47801), Handler).serve_forever()
