package guest

import (
	"encoding/json"
	"strings"
	"testing"

	"vmtunnel/internal/api"
	"vmtunnel/internal/link"
)

func TestCatalogMeta(t *testing.T) {
	toolRaw := json.RawMessage(`{"name":"list_processes","title":"List processes","description":"Lists processes from cache.","inputSchema":{"type":"object","properties":{"limit":{},"name_contains":{}},"required":["limit"]},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}`)
	tool, err := parseCatalogMeta("tools", toolRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !tool.matchesQuery("tools", "process") || !tool.matchesQuery("tools", "name_contains") || tool.matchesQuery("tools", "network") {
		t.Fatal("unexpected tool query matching")
	}
	summary := tool.summary("tools")
	if summary["name"] != "list_processes" || summary["read_only"] != true || summary["destructive"] != false {
		t.Fatal(summary)
	}
	if parameters := summary["parameters"].([]string); len(parameters) != 2 || parameters[0] != "limit" || parameters[1] != "name_contains" {
		t.Fatal(parameters)
	}

	resourceRaw := json.RawMessage(`{"uri":"si://network/listeners","name":"listeners","title":"Listening endpoints","description":"Listeners","mimeType":"application/json"}`)
	resource, err := parseCatalogMeta("resources", resourceRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !resource.matchesItem("resources", "si://network/listeners") || !resource.matchesItem("resources", "listeners") {
		t.Fatal("resource lookup by uri/name failed")
	}
	if summary := resource.summary("resources"); summary["uri"] != "si://network/listeners" || summary["mime_type"] != "application/json" {
		t.Fatal(summary)
	}

	promptRaw := json.RawMessage(`{"name":"triage_process","title":"Triage a process","description":"Triage","arguments":[{"name":"target"}]}`)
	prompt, err := parseCatalogMeta("prompts", promptRaw)
	if err != nil {
		t.Fatal(err)
	}
	summary = prompt.summary("prompts")
	if summary["name"] != "triage_process" || summary["arguments"] == nil {
		t.Fatal(summary)
	}
}

func TestCatalogRequest(t *testing.T) {
	for kind, want := range map[string]string{"tools": "tools/list", "resources": "resources/list", "prompts": "prompts/list"} {
		method, _, _, err := catalogRequest(kind)
		if err != nil || method != want {
			t.Fatalf("%s: method=%q err=%v", kind, method, err)
		}
	}
	if _, _, _, err := catalogRequest("tool"); err == nil {
		t.Fatal("accepted invalid catalog kind")
	}
}

func TestDecodeSystemInformerError(t *testing.T) {
	raw, err := json.Marshal(decodeSystemInformerError([]toolContent{{Type: "text",
		Text: `{"error":"access_denied","message":"denied","ntstatus":3221225506,"needs_elevation":true,"retryable":false}`}}))
	if err != nil {
		t.Fatal(err)
	}
	var value api.Object
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	if value["error"] != "access_denied" || value["needs_elevation"] != true || value["retryable"] != false {
		t.Fatalf("structured hints lost: %s", raw)
	}
	raw, err = json.Marshal(decodeSystemInformerError([]toolContent{{Type: "text", Text: "plain failure"}}))
	if err != nil || !strings.Contains(string(raw), "plain failure") {
		t.Fatalf("plain error lost: %s %v", raw, err)
	}
}

func TestFitBrokerResponse(t *testing.T) {
	small := json.RawMessage(`{"ok":true}`)
	fit, err := fitBrokerResponse("tool", "get_system_info", small)
	if err != nil || string(fit) != string(small) {
		t.Fatalf("small response changed: %s %v", fit, err)
	}
	huge := json.RawMessage(`{"data":"` + strings.Repeat("x", link.MaxResponse) + `"}`)
	fit, err = fitBrokerResponse("tool", "read_memory", huge)
	if err != nil || len(fit) > link.MaxResponse {
		t.Fatalf("oversized response was not replaced: %d %v", len(fit), err)
	}
	var value struct {
		IsError bool       `json:"is_error"`
		Error   api.Object `json:"error"`
	}
	if err := json.Unmarshal(fit, &value); err != nil {
		t.Fatal(err)
	}
	if !value.IsError || value.Error["error"] != "result_too_large" || value.Error["result_bytes"] != float64(len(huge)) {
		t.Fatalf("unexpected oversized response: %s", fit)
	}
}
