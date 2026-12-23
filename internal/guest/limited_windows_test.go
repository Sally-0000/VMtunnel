package guest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestIntegrityLabel(t *testing.T) {
	for rid, want := range map[uint32]string{
		0:                  "untrusted",
		integrityLowRID:    "low",
		integrityMediumRID: "medium",
		integrityHighRID:   "high",
		integritySystemRID: "system",
		0x5000:             "0x5000",
	} {
		if got := integrityLabel(rid); got != want {
			t.Fatalf("integrityLabel(0x%x) = %q, want %q", rid, got, want)
		}
	}
}

func TestFitLimitedResult(t *testing.T) {
	result := limitedResult{
		ExitCode:    3,
		Stdout:      strings.Repeat(`<&"中文`, 12000),
		Stderr:      strings.Repeat("x><&", 30000),
		TimedOut:    true,
		DurationMS:  1234,
		Privilege:   "limited",
		Integrity:   "medium",
		User:        "guest",
		UserSID:     "S-1-5-21-1",
		TokenSource: "restricted_token",
	}
	raw, err := fitLimitedResult(result)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > adminResultLimit || !json.Valid(raw) {
		t.Fatalf("invalid fitted result size %d", len(raw))
	}
	var got limitedResult
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.StdoutTruncated || !got.StderrTruncated || got.ExitCode != 3 || !got.TimedOut {
		t.Fatalf("unexpected flags: %+v", got)
	}
	if got.Privilege != "limited" || got.Elevated || got.Integrity != "medium" || got.TokenSource != "restricted_token" {
		t.Fatalf("metadata changed: %+v", got)
	}
}

func TestAcquireLimitedToken(t *testing.T) {
	current := windows.GetCurrentProcessToken()
	if tokenIsService(current) {
		t.Skip("test process runs as a service account")
	}
	token, identity, direct, err := acquireLimitedToken()
	if err != nil {
		t.Fatal(err)
	}
	if !direct {
		defer token.Close()
	}
	if identity.IntegrityRID > integrityMediumRID {
		t.Fatalf("limited token integrity is %s", identity.Integrity)
	}
	if identity.User == "" || identity.SID == "" || identity.Source == "" {
		t.Fatalf("incomplete limited identity: %+v", identity)
	}
}

func TestRestrictedLimitedCommand(t *testing.T) {
	source, err := openCurrentTokenForLimited()
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	restricted, err := createRestrictedLimitedToken(source)
	if err != nil {
		t.Fatal(err)
	}
	token, identity, err := prepareLimitedToken(restricted, "restricted_token")
	restricted.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if identity.IntegrityRID > integrityMediumRID {
		t.Fatalf("restricted token integrity is %s", identity.Integrity)
	}
	result, err := executeTokenCommand(token, `echo restricted-ok & whoami /groups /fo csv`, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 || result.TimedOut || !strings.Contains(result.Stdout, "restricted-ok") {
		t.Fatalf("restricted command failed: %+v", result)
	}
	if strings.Contains(result.Stdout, "S-1-16-12288") || strings.Contains(result.Stdout, "S-1-16-16384") {
		t.Fatalf("restricted command ran at elevated integrity: %q", result.Stdout)
	}
}

func TestExecuteLimitedCommand(t *testing.T) {
	result, err := executeLimitedCommand(`echo limited-ok & whoami /groups /fo csv`, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 || result.TimedOut || !strings.Contains(result.Stdout, "limited-ok") {
		t.Fatalf("limited command failed: %+v", result)
	}
	if result.Privilege != "limited" || result.Elevated {
		t.Fatalf("unexpected privilege metadata: %+v", result)
	}
	if result.Integrity != "low" && result.Integrity != "medium" {
		t.Fatalf("unexpected integrity: %+v", result)
	}
	if result.User == "" || result.UserSID == "" || result.TokenSource == "" {
		t.Fatalf("incomplete identity: %+v", result)
	}
	if strings.Contains(result.Stdout, "S-1-16-12288") || strings.Contains(result.Stdout, "S-1-16-16384") {
		t.Fatalf("limited command ran at elevated integrity: %q", result.Stdout)
	}
}

func TestLimitedCommandValidatesRequest(t *testing.T) {
	if _, err := (&Windows{}).LimitedCommand("", 5); err == nil {
		t.Fatal("accepted empty limited command")
	}
	if _, err := (&Windows{}).LimitedCommand("whoami", 61); err == nil {
		t.Fatal("accepted excessive limited command timeout")
	}
}
