package mcp

import (
	"bytes"
	"encoding/json"
	"testing"

	"vmtunnel/internal/api"
)

func TestStdio(t *testing.T) {
	input := bytes.NewBufferString(`{"jsonrpc":"2.0","id":"abc","method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vm_status","_meta":{"progressToken":1}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unknown"}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"guest_write_file","arguments":{"name":"../bad.txt","text":"x"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ida_python","arguments":{"database":"Notes/case.i64","code":"print(1)"}}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"si_catalog","arguments":{"kind":"tools","limit":5}}}
{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"si_call","arguments":{"kind":"tool","target":"list_processes","arguments":{"limit":5}}}}
{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"vm-exec-limited","arguments":{"command":"whoami /groups"}}}
{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"exec_command","arguments":{"cmd":"whoami"}}}
{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"exec_command_standard","arguments":{"cmd":"whoami"}}}
{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"write_stdin","arguments":{"session_id":"0123456789abcdef0123456789abcdef"}}}
`)
	var out bytes.Buffer
	called := 0
	err := Serve(input, &out, func(raw []byte) (api.Response, error) {
		called++
		return api.Response{Data: json.RawMessage(`{"ok":true}`)}, nil
	})
	if err != nil || called != 8 {
		t.Fatal(err, called)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	if len(lines) != 12 {
		t.Fatal(len(lines))
	}
	for i, s := range []string{`"protocolVersion":"2025-06-18"`, `"si_catalog"`, `"isError":false`, "-32602", "-32602", `"isError":false`, `"isError":false`, `"isError":false`, `"isError":false`, `"isError":false`, `"isError":false`, `"isError":false`} {
		if !bytes.Contains(lines[i], []byte(s)) {
			t.Fatal(string(lines[i]))
		}
	}
	if !bytes.Contains(lines[0], []byte(`NEVER launch malware or untrusted samples with SYSTEM or elevated privileges`)) ||
		!bytes.Contains(lines[0], []byte(`vm-exec-limited`)) || !bytes.Contains(lines[0], []byte(`si_catalog`)) {
		t.Fatal(string(lines[0]))
	}
	var initialize struct {
		Result struct {
			Instructions string `json:"instructions"`
		} `json:"result"`
	}
	if err := json.Unmarshal(lines[0], &initialize); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`Windows 恶意样本分析助手 v2.1`,
		`分析流程`, `静态分析`, `保护层与多映像研判`, `动态行为观测 v2.1`,
		`证据账本与分析状态`, `网络行为与 IOC 提取`, `逆向分析报告 v2.1`,
		`强制模板使用规则`, `必须遵循的报告模板`,
		`# <样本名称> 恶意代码分析报告`,
		`## 1. 样本概述`, `## 4. 核心功能逆向分析`, `## 5. 动态行为验证`,
		`## 6. IOC 汇总`, `## 8. 分析结论与限制`,
		`## 附录 A. 实验与时间线`, `## 附录 B. 关键函数与证据索引`,
		`## 附录 C. 分析产物及实验后状态`,
		`| 验证目标 | 实际观测 | 对应静态依据 | 结论 |`,
		`不得连接真实 C2`,
	} {
		if !bytes.Contains([]byte(initialize.Result.Instructions), []byte(want)) {
			t.Fatalf("initialize instructions missing %q", want)
		}
	}
	if !bytes.Contains(lines[1], []byte(`"si_catalog"`)) || !bytes.Contains(lines[1], []byte(`"si_call"`)) ||
		!bytes.Contains(lines[1], []byte(`"vm-exec-limited"`)) || bytes.Contains(lines[1], []byte(`"si_processes"`)) ||
		!bytes.Contains(lines[1], []byte(`"ida_python"`)) || !bytes.Contains(lines[1], []byte(`"exec_command_standard"`)) ||
		!bytes.Contains(lines[1], []byte(`"write_stdin"`)) || !bytes.Contains(lines[1], []byte(`"destructiveHint":true`)) {
		t.Fatal(string(lines[1]))
	}
}
