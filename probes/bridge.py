"""Install the real local plugin in a disposable Codex home. Send no model traffic externally."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
# Codex normalizes '-' to '_' in model-facing MCP tool names.
EXPECTED = {"guest_list_dir", "guest_search_files", "guest_apply_patch",
            "vm_status", "guest_write_file", "guest_read_file", "si_status", "si_catalog", "si_call",
            "guest_system_info", "guest_event_log", "guest_file_hash", "guest_process_snapshot",
            "exec_command", "exec_command_standard", "write_stdin",
            "vm_exec", "vm_exec_limited", "vm_snapshot_list", "ida_python"}


class LocalModel(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        namespaces = {t["name"]: {f["name"] for f in t["tools"]}
                      for t in request["tools"] if "tools" in t and "name" in t}
        ns = next((n for n, tools in namespaces.items() if tools == EXPECTED), None)
        if not ns:
            print("Unexpected catalog", namespaces)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()

        def emit(kind, **fields):
            packet = json.dumps(dict(type="response." + kind, **fields))
            self.wfile.write(f"data: {packet}\n\n".encode())

        emit("created", response={"id": "r1"})
        if ns and not self.server.sent:
            self.server.sent = True
            emit("output_item.done", item=dict(type="function_call", namespace=ns, name="vm_status",
                                              arguments="{}", call_id="c1", id="f1"))
        else:
            if ns and self.server.sent:
                reply = json.dumps(request["input"])
                self.server.received = "vmware-serial" in reply or "check VM power" in reply
                print("Readiness:", "connected" if "vmware-serial" in reply else "offline")
                if not self.server.received:
                    print("Unexpected reply", [x for x in request["input"] if x.get("call_id") == "c1"])
            emit("output_item.done", item=dict(type="message", role="assistant", id="m1",
                 content=[dict(type="output_text", text="End local test")]))
        emit("completed", response={"id": "r1", "status": "completed"})


def run(launcher):
    with tempfile.TemporaryDirectory() as home, http.server.HTTPServer(("127.0.0.1", 0), LocalModel) as srv:
        srv.sent = srv.received = False
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        env = dict(HOME=home, CODEX_HOME=home, TMPDIR=home, PATH=os.environ["PATH"])
        config = f"""
model_provider = "fixture"
model = "gpt-5"
sandbox_mode = "read-only"
approval_policy = "never"
web_search = "disabled"
mcp_optional_startup_grace_ms = 9000
[features]
shell_tool = false
unified_exec = false
view_image = false
apps = false
hooks = false
plugins = true
multi_agent_v2 = false
image_generation = false
[analytics]
enabled = false
[agents]
enabled = false
[model_providers.fixture]
name = "Fixture"
base_url = "http://127.0.0.1:{srv.server_port}/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
"""
        Path(home, "config.toml").write_text(config)
        execute = ["--strict-config", "--no-daemon", "exec", "--trust", "--ephemeral",
                   "--skip-git-repo-check", "Check the virtual machine status."]
        commands = [[ROOT / "codex-vm", *execute]] if launcher else [
            ["codex", "plugin", "marketplace", "add", str(ROOT)],
            ["codex", "plugin", "add", "vmtunnel@vm-lab"],
            ["codex", *execute],
        ]
        for cmd in commands:
            p = subprocess.run(cmd, cwd=home, env=env, capture_output=True,
                               stdin=subprocess.DEVNULL, text=True, timeout=45)
            if p.returncode:
                raise SystemExit(p.stderr[-1600:] or p.stdout[-500:])
        if not srv.received:
            raise SystemExit("Missing tool result: " + p.stderr[-1600:])
        print("PASS:", "launcher" if launcher else "local plugin", f"{len(EXPECTED)} tools and vm_status response")


if __name__ == "__main__":
    run(launcher=False)
    run(launcher=True)
