package guest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"vmtunnel/internal/api"
	"vmtunnel/internal/link"
)

const (
	brokerCallTimeout       = 70 * time.Second
	brokerLineLimit         = 16 << 20
	brokerResultHeadroom    = 1024
	catalogDescriptionRunes = 160
	catalogDefaultLimit     = 20
	catalogMaxLimit         = 50
)

type rpcResponseError struct {
	Code    int
	Message string
}

func (e *rpcResponseError) Error() string { return "simcp: " + e.Message }

// Broker serializes MCP traffic over one persistent simcp session. The guest
// enforces a small fixed tool surface, while si_catalog/si_call expose the
// complete live AgentTools catalog without mirroring every tool into vmbridge.
type Broker struct {
	Path   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Scanner
	next   int
}

func (b *Broker) Close() {
	if b.cmd == nil {
		return
	}
	b.stdin.Close()
	b.cmd.Process.Kill()
	b.cmd.Wait()
	b.cmd = nil
	b.stdin = nil
	b.stdout = nil
}

func (b *Broker) start() error {
	if !filepath.IsAbs(b.Path) {
		return errors.New("need absolute path to simcp.exe")
	}
	cmd := exec.Command(b.Path)
	cmd.Dir = filepath.Dir(b.Path)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	b.cmd, b.stdin, b.stdout = cmd, in, bufio.NewScanner(out)
	b.stdout.Buffer(make([]byte, 4096), brokerLineLimit)
	return nil
}

func (b *Broker) rpc(method string, params api.Object) (json.RawMessage, error) {
	b.next++
	req := api.Object{"jsonrpc": "2.0", "method": method, "params": params}
	notify := method == "notifications/initialized"
	if !notify {
		req["id"] = b.next
	}
	if err := json.NewEncoder(b.stdin).Encode(req); err != nil {
		return nil, err
	}
	if notify {
		return nil, nil
	}
	for b.stdout.Scan() {
		var reply struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
			Result json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(b.stdout.Bytes(), &reply); err != nil {
			return nil, err
		}
		if reply.Method != "" && reply.ID == nil {
			continue
		}
		if reply.Method != "" || string(reply.ID) != fmt.Sprint(b.next) {
			return nil, errors.New("unexpected broker request or id")
		}
		if reply.Error != nil {
			message := reply.Error.Message
			if message == "" {
				message = fmt.Sprintf("JSON-RPC error %d", reply.Error.Code)
			}
			return nil, &rpcResponseError{Code: reply.Error.Code, Message: message}
		}
		return reply.Result, nil
	}
	if err := b.stdout.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("simcp disconnected, check AgentTools and guest consent")
}

func (b *Broker) request(method string, params api.Object) (json.RawMessage, error) {
	fresh := b.cmd == nil
	if fresh {
		if err := b.start(); err != nil {
			return nil, err
		}
	}
	// Kill only our own child on stalled pipe I/O, including an unanswered prompt.
	p := b.cmd.Process
	timer := time.AfterFunc(brokerCallTimeout, func() { _ = p.Kill() })
	defer timer.Stop()
	if fresh {
		_, err := b.rpc("initialize", api.Object{"protocolVersion": "2025-11-25", "capabilities": api.Object{},
			"clientInfo": api.Object{"name": "vmguest", "version": api.Version}})
		if err == nil {
			_, err = b.rpc("notifications/initialized", api.Object{})
		}
		if err != nil {
			b.Close()
			return nil, err
		}
	}
	raw, err := b.rpc(method, params)
	if err != nil {
		var responseErr *rpcResponseError
		if !errors.As(err, &responseErr) {
			b.Close()
		}
		return nil, err
	}
	return raw, nil
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Error   bool            `json:"isError"`
	Content []toolContent   `json:"content"`
	Data    json.RawMessage `json:"structuredContent"`
}

// Call runs one tool and returns its structured content. It is used by the
// fixed si_status tool, whose cold-mode response must stay directly readable.
func (b *Broker) Call(name string, args api.Object) (json.RawMessage, error) {
	raw, err := b.request("tools/call", api.Object{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	var result toolCallResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	if result.Error || len(result.Data) == 0 {
		if len(result.Content) > 0 {
			return nil, fmt.Errorf("System Informer: %s", result.Content[0].Text)
		}
		return nil, errors.New("no System Informer result")
	}
	return result.Data, nil
}

func (b *Broker) Invoke(kind, target string, args api.Object) (json.RawMessage, error) {
	if kind == "" {
		kind = "tool"
	}
	if args == nil {
		args = api.Object{}
	}
	var raw json.RawMessage
	var err error
	switch kind {
	case "tool":
		raw, err = b.invokeTool(target, args)
	case "resource":
		if len(args) != 0 {
			return nil, errors.New("arguments are not supported for System Informer resource reads")
		}
		raw, err = b.invokeResource(target)
	case "prompt":
		raw, err = b.invokePrompt(target, args)
	default:
		return nil, fmt.Errorf("unknown System Informer call kind %q", kind)
	}
	if err != nil {
		return nil, err
	}
	return fitBrokerResponse(kind, target, raw)
}

func fitBrokerResponse(kind, target string, raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) <= link.MaxResponse-brokerResultHeadroom {
		return raw, nil
	}
	return json.Marshal(api.Object{
		"kind": kind, "target": target, "is_error": true,
		"error": api.Object{
			"error":        "result_too_large",
			"message":      fmt.Sprintf("System Informer returned %d UTF-8 bytes, beyond the %d-byte serial frame. Retry with narrower filters, a smaller limit, or smaller byte bounds from the tool schema.", len(raw), link.MaxResponse),
			"result_bytes": len(raw),
		},
	})
}

func (b *Broker) invokeTool(name string, args api.Object) (json.RawMessage, error) {
	raw, err := b.request("tools/call", api.Object{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	var result toolCallResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	out := api.Object{"kind": "tool", "target": name}
	if result.Error {
		out["is_error"] = true
		out["error"] = decodeSystemInformerError(result.Content)
		return json.Marshal(out)
	}
	out["is_error"] = false
	switch {
	case len(result.Data) > 0:
		out["result"] = result.Data
	case len(result.Content) > 0:
		out["result"] = api.Object{"content": result.Content}
	default:
		out["result"] = api.Object{}
	}
	return json.Marshal(out)
}

func decodeSystemInformerError(content []toolContent) any {
	if len(content) == 0 {
		return api.Object{"message": "System Informer returned no error details"}
	}
	var parsed any
	if json.Unmarshal([]byte(content[0].Text), &parsed) == nil {
		return parsed
	}
	return api.Object{"message": content[0].Text}
}

func (b *Broker) invokeResource(target string) (json.RawMessage, error) {
	uri, err := b.resolveResourceURI(target)
	if err != nil {
		return nil, err
	}
	raw, err := b.request("resources/read", api.Object{"uri": uri})
	if err != nil {
		return nil, err
	}
	var payload struct {
		Contents []struct {
			URI      string `json:"uri"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	contents := make([]api.Object, 0, len(payload.Contents))
	for _, entry := range payload.Contents {
		item := api.Object{"uri": entry.URI, "mime_type": entry.MimeType}
		var parsed any
		if entry.Text != "" && json.Unmarshal([]byte(entry.Text), &parsed) == nil {
			item["data"] = parsed
		} else {
			item["text"] = entry.Text
		}
		contents = append(contents, item)
	}
	return json.Marshal(api.Object{"kind": "resource", "target": uri, "is_error": false,
		"result": api.Object{"contents": contents}})
}

func (b *Broker) resolveResourceURI(target string) (string, error) {
	if strings.Contains(target, "://") {
		return target, nil
	}
	raw, err := b.request("resources/list", api.Object{})
	if err != nil {
		return "", err
	}
	var payload struct {
		Resources []json.RawMessage `json:"resources"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", err
	}
	for _, entry := range payload.Resources {
		meta, err := parseCatalogMeta("resources", entry)
		if err != nil {
			return "", err
		}
		if meta.URI == target || meta.Name == target {
			return meta.URI, nil
		}
	}
	return "", fmt.Errorf("unknown System Informer resource %q; use si_catalog to discover valid URIs", target)
}

func (b *Broker) invokePrompt(name string, args api.Object) (json.RawMessage, error) {
	params := api.Object{"name": name}
	if len(args) > 0 {
		params["arguments"] = args
	}
	raw, err := b.request("prompts/get", params)
	if err != nil {
		return nil, err
	}
	return json.Marshal(api.Object{"kind": "prompt", "target": name, "is_error": false, "result": json.RawMessage(raw)})
}

func (b *Broker) Catalog(kind, query, item string, offset, limit int) (json.RawMessage, error) {
	if kind == "" {
		kind = "tools"
	}
	method, key, singular, err := catalogRequest(kind)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = catalogDefaultLimit
	}
	if limit > catalogMaxLimit {
		limit = catalogMaxLimit
	}
	if offset < 0 {
		offset = 0
	}
	raw, err := b.request(method, api.Object{})
	if err != nil {
		return nil, err
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	entriesRaw, ok := payload[key]
	if !ok {
		return nil, fmt.Errorf("System Informer returned no %s list", key)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(entriesRaw, &entries); err != nil {
		return nil, fmt.Errorf("decode System Informer %s list: %w", key, err)
	}
	if item != "" {
		for _, entry := range entries {
			meta, err := parseCatalogMeta(kind, entry)
			if err != nil {
				return nil, err
			}
			if meta.matchesItem(kind, item) {
				return json.Marshal(api.Object{"kind": kind, "total": len(entries), "item": entry})
			}
		}
		return nil, fmt.Errorf("unknown System Informer %s %q; use si_catalog to discover valid names", singular, item)
	}
	query = strings.ToLower(strings.TrimSpace(query))
	filtered := make([]catalogMeta, 0, len(entries))
	for _, entry := range entries {
		meta, err := parseCatalogMeta(kind, entry)
		if err != nil {
			return nil, err
		}
		if query == "" || meta.matchesQuery(kind, query) {
			filtered = append(filtered, meta)
		}
	}
	total := len(filtered)
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	items := make([]api.Object, 0, end-offset)
	for _, meta := range filtered[offset:end] {
		items = append(items, meta.summary(kind))
	}
	out := api.Object{"kind": kind, "total": total, "offset": offset, "limit": limit,
		"count": len(items), "has_more": end < total, "items": items}
	if end < total {
		out["next_offset"] = end
	}
	return json.Marshal(out)
}

func catalogRequest(kind string) (method, key, singular string, err error) {
	switch kind {
	case "tools":
		return "tools/list", "tools", "tool", nil
	case "resources":
		return "resources/list", "resources", "resource", nil
	case "prompts":
		return "prompts/list", "prompts", "prompt", nil
	default:
		return "", "", "", fmt.Errorf("unknown System Informer catalog kind %q", kind)
	}
}

type catalogMeta struct {
	Name        string `json:"name"`
	URI         string `json:"uri"`
	Title       string `json:"title"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
	InputSchema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	} `json:"inputSchema"`
	Annotations struct {
		ReadOnly    bool `json:"readOnlyHint"`
		Destructive bool `json:"destructiveHint"`
		Idempotent  bool `json:"idempotentHint"`
		OpenWorld   bool `json:"openWorldHint"`
	} `json:"annotations"`
	Arguments json.RawMessage `json:"arguments"`
}

func parseCatalogMeta(kind string, raw json.RawMessage) (catalogMeta, error) {
	var meta catalogMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, fmt.Errorf("decode System Informer %s entry: %w", kind, err)
	}
	if (kind == "resources" && meta.URI == "") || (kind != "resources" && meta.Name == "") {
		return meta, fmt.Errorf("System Informer returned an unnamed %s entry", kind)
	}
	return meta, nil
}

func (m catalogMeta) matchesItem(kind, item string) bool {
	if kind == "resources" {
		return m.URI == item || m.Name == item
	}
	return m.Name == item
}

func (m catalogMeta) matchesQuery(kind, query string) bool {
	fields := []string{m.Name, m.URI, m.Title, m.Description}
	if kind == "tools" {
		for name := range m.InputSchema.Properties {
			fields = append(fields, name)
		}
	}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), query) {
			return true
		}
	}
	return false
}

func (m catalogMeta) summary(kind string) api.Object {
	out := api.Object{"description": compactDescription(m.Description)}
	switch kind {
	case "tools":
		parameters := make([]string, 0, len(m.InputSchema.Properties))
		for name := range m.InputSchema.Properties {
			parameters = append(parameters, name)
		}
		sort.Strings(parameters)
		required := append([]string{}, m.InputSchema.Required...)
		out["name"] = m.Name
		out["title"] = m.Title
		out["read_only"] = m.Annotations.ReadOnly
		out["destructive"] = m.Annotations.Destructive
		out["idempotent"] = m.Annotations.Idempotent
		out["open_world"] = m.Annotations.OpenWorld
		out["parameters"] = parameters
		out["required"] = required
	case "resources":
		out["uri"] = m.URI
		out["name"] = m.Name
		out["title"] = m.Title
		out["mime_type"] = m.MimeType
	case "prompts":
		out["name"] = m.Name
		out["title"] = m.Title
		if len(m.Arguments) > 0 {
			out["arguments"] = m.Arguments
		} else {
			out["arguments"] = []any{}
		}
	}
	return out
}

func compactDescription(text string) string {
	if utf8.RuneCountInString(text) <= catalogDescriptionRunes {
		return text
	}
	return string([]rune(text)[:catalogDescriptionRunes]) + "…"
}
