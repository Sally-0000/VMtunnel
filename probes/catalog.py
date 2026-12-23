"""Offline CLI experiment. Fake Responses endpoint and one fake MCP tool."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading


def mcp():
    for line in sys.stdin:
        req = json.loads(line)
        if 'id' not in req:
            continue
        method = req['method']
        if method == 'initialize':
            result = dict(protocolVersion=req['params']['protocolVersion'],
                          capabilities={'tools': {}}, serverInfo=dict(name='fixture', version='1'))
        elif method == 'tools/list':
            result = {'tools': [dict(name='vm_status', description='Offline fixture',
                                     inputSchema={'type': 'object', 'properties': {}})]}
        elif method == 'tools/call' and req['params']['name'] == 'vm_status':
            result = {'content': [dict(type='text', text='FIXTURE_OFFLINE')]}
        else:
            print(json.dumps(dict(jsonrpc='2.0', id=req['id'], error=dict(code=-32601, message='unsupported'))), flush=True)
            continue
        print(json.dumps(dict(jsonrpc='2.0', id=req['id'], result=result)), flush=True)


class Stub(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        names = [t.get('name', t['type']) for t in data['tools']]
        allowed = {'list_mcp_resources', 'list_mcp_resource_templates', 'read_mcp_resource',
                   'request_user_input', 'mcp__vmbridge', 'get_goal', 'create_goal', 'update_goal'}
        vm = [t for t in data['tools'] if t.get('name') == 'mcp__vmbridge']
        if set(names) - allowed or len(vm) != 1 or [t['name'] for t in vm[0].get('tools', [])] != ['vm_status']:
            self.server.unexpected = True
        print('catalog:', names, flush=True)
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()
        def emit(kind, **kw):
            event = json.dumps(dict(type='response.' + kind, **kw))
            self.wfile.write(f'data: {event}\n\n'.encode())
        emit('created', response={'id': 'r1'})
        if self.server.sent:
            self.server.received = 'FIXTURE_OFFLINE' in json.dumps(data['input'])
            emit('output_item.done', item=dict(type='message', role='assistant', id='m1',
                 content=[dict(type='output_text', text='fixture received')]))
        else:
            self.server.sent = True
            emit('output_item.done', item=dict(type='function_call', namespace='mcp__vmbridge', name='vm_status',
                                              arguments='{}', call_id='c1', id='f1'))
        emit('completed', response={'id': 'r1', 'status': 'completed'})


def run():
    with tempfile.TemporaryDirectory() as root, http.server.HTTPServer(('127.0.0.1', 0), Stub) as server:
        server.sent = server.received = server.unexpected = False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        config = f"""
model_provider = "fixture"
model = "gpt-5"
sandbox_mode = "read-only"
approval_policy = "never"
web_search = "disabled"
developer_instructions = "Use only vmbridge. Stop on disconnect."
[features]
shell_tool = false
unified_exec = false
view_image = false
apps = false
plugins = false
hooks = false
multi_agent_v2 = false
image_generation = false
[agents]
enabled = false
[model_providers.fixture]
name = "Fixture"
base_url = "http://127.0.0.1:{server.server_port}/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
[mcp_servers.vmbridge]
command = {json.dumps(sys.executable)}
args = ["-I", {json.dumps(str(Path(__file__).resolve()))}, "mcp"]
required = true
startup_readiness = "connection"
enabled_tools = ["vm_status"]
startup_timeout_sec = 5
tool_timeout_sec = 10
tools.vm_status.approval_mode = "approve"
"""
        offline = sys.argv[1:] == ['offline']
        if offline:
            config = config.replace('"mcp"]', '"unavailable"]')
        Path(root, 'config.toml').write_text(config)
        env = dict(PATH=os.environ['PATH'], HOME=root, CODEX_HOME=root, TMPDIR=root)
        proc = subprocess.run(['codex', '--strict-config', '--no-daemon', 'exec', '--trust',
                               '--ephemeral', '--skip-git-repo-check', 'Check fixture status'],
                              stdin=subprocess.DEVNULL, cwd=root, env=env, timeout=45, capture_output=True, text=True)
        if offline:
            if proc.returncode and not server.sent and 'vmbridge' in proc.stderr:
                print('PASS: required MCP unavailable, stopped before model request')
                return
            sys.exit('Startup gate failed or inconclusive: ' + proc.stderr[-800:])
        if server.unexpected:
            sys.exit('Unexpected tool catalog')
        if proc.returncode or not server.received:
            sys.exit(proc.stderr[-1500:] or 'No fixture result')
        print('PASS: synthetic MCP result returned to local stub')


if __name__ == '__main__':
    if sys.argv[1:] == ['unavailable']:
        sys.exit(1)
    elif sys.argv[1:] == ['mcp']:
        mcp()
    elif sys.argv[1:] in ([], ['offline']):
        run()
    else:
        sys.exit('Usage: python3 -I probes/catalog.py [offline]')
