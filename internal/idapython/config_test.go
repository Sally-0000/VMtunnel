package idapython

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func fakeIDA(t *testing.T) (idaDir, pythonPath, idatPath string) {
	t.Helper()
	idaDir = t.TempDir()
	pythonPath = filepath.Join(idaDir, "python311", "python.exe")
	idatPath = filepath.Join(idaDir, "idat.exe")
	for path, content := range map[string]string{
		filepath.Join(idaDir, "idalib.dll"):          "MZ",
		filepath.Join(idaDir, "python", "idaapi.py"): "# stub",
		filepath.Join(idaDir, "python", "idc.py"):    "# stub",
		pythonPath: "MZ",
		filepath.Join(idaDir, "python311", "Lib", "site-packages", "idapro", "__init__.py"): "# stub",
		idatPath: "MZ",
	} {
		writeTestFile(t, path, content)
	}
	return idaDir, pythonPath, idatPath
}

func TestResolveSelected(t *testing.T) {
	idaDir, pythonPath, idatPath := fakeIDA(t)
	for _, tc := range []struct {
		name string
		raw  string
		mode Mode
		path string
	}{
		{"python", pythonPath, ModeIDALib, pythonPath},
		{"idat", idatPath, ModeIDAT, idatPath},
		{"python directory", filepath.Join(idaDir, "python311"), ModeIDALib, pythonPath},
		{"ida directory", idaDir, ModeIDALib, pythonPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ResolveSelected(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Mode != tc.mode || cfg.Path != tc.path || cfg.IDADir != idaDir || cfg.Format != configFormat {
				t.Fatalf("unexpected config: %+v", cfg)
			}
		})
	}
	for _, raw := range []string{"", "relative.exe", filepath.Join(idaDir, "python", "idaapi.py")} {
		if _, err := ResolveSelected(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(idaDir, "linked.exe")
		if err := os.Symlink(pythonPath, link); err != nil {
			t.Skip(err)
		}
		if _, err := ResolveSelected(link); err == nil {
			t.Fatal("accepted symbolic link")
		}
	})
}

func TestConfigureAndLoad(t *testing.T) {
	_, pythonPath, _ := fakeIDA(t)
	home := t.TempDir()
	cfg, err := ConfigureFromPath(home, pythonPath)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(ConfigPath(home))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Format != configFormat || loaded.Path != cfg.Path || loaded.Mode != cfg.Mode || loaded.IDADir != cfg.IDADir || loaded.ConfiguredUTC.IsZero() {
		t.Fatalf("round trip mismatch: %+v", loaded)
	}
	if !(&Runner{Home: home}).Configured() {
		t.Fatal("runner did not report configured")
	}
	writeTestFile(t, ConfigPath(home), `{"format":"vmtunnel.idapython.v1","path":"x","mode":"idat","ida_dir":"x","extra":true}`)
	if _, err := LoadConfig(ConfigPath(home)); err == nil {
		t.Fatal("accepted unknown configuration field")
	}
	t.Run("home symlink", func(t *testing.T) {
		parent := t.TempDir()
		link := filepath.Join(parent, "home")
		if err := os.Symlink(home, link); err != nil {
			t.Skip(err)
		}
		if _, err := ConfigureFromPath(link, pythonPath); err == nil {
			t.Fatal("accepted symbolic link as VMtunnel home")
		}
	})
}

func TestConfigureInteractive(t *testing.T) {
	_, pythonPath, _ := fakeIDA(t)
	home := t.TempDir()
	cfg, err := ConfigureInteractive(home, func() (string, error) { return pythonPath, nil })
	if err != nil || cfg.Path != pythonPath {
		t.Fatalf("unexpected result: %+v %v", cfg, err)
	}
	other := t.TempDir()
	_, err = ConfigureInteractive(other, func() (string, error) { return "", ErrCancelled })
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if _, statErr := os.Stat(ConfigPath(other)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("configuration written after cancellation: %v", statErr)
	}
	if _, err := ConfigureInteractive(other, nil); err == nil {
		t.Fatal("accepted nil picker")
	}
	_, err = ConfigureInteractive(other, func() (string, error) { return filepath.Join(other, "missing.exe"), nil })
	if err == nil {
		t.Fatal("accepted missing executable")
	}
}

func TestValidateConfig(t *testing.T) {
	idaDir, pythonPath, idatPath := fakeIDA(t)
	valid := []Config{
		{Format: configFormat, Path: pythonPath, Mode: ModeIDALib, IDADir: idaDir},
		{Format: configFormat, Path: idatPath, Mode: ModeIDAT, IDADir: idaDir},
	}
	for _, cfg := range valid {
		if err := ValidateConfig(cfg); err != nil {
			t.Fatalf("rejected valid config %+v: %v", cfg, err)
		}
	}
	invalid := []Config{
		{Format: "other", Path: pythonPath, Mode: ModeIDALib, IDADir: idaDir},
		{Format: configFormat, Path: pythonPath, Mode: ModeIDAT, IDADir: idaDir},
		{Format: configFormat, Path: idatPath, Mode: ModeIDALib, IDADir: idaDir},
		{Format: configFormat, Path: pythonPath, Mode: ModeIDALib, IDADir: t.TempDir()},
		{Format: configFormat, Path: filepath.Join(idaDir, "python", "idc.py"), Mode: ModeIDALib, IDADir: idaDir},
	}
	for _, cfg := range invalid {
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("accepted invalid config %+v", cfg)
		}
	}
	noModule := t.TempDir()
	writeTestFile(t, filepath.Join(noModule, "idalib.dll"), "MZ")
	writeTestFile(t, filepath.Join(noModule, "python", "idaapi.py"), "# stub")
	writeTestFile(t, filepath.Join(noModule, "python311", "python.exe"), "MZ")
	if _, err := ResolveSelected(filepath.Join(noModule, "python311", "python.exe")); err == nil || !strings.Contains(err.Error(), "idapro") {
		t.Fatalf("expected missing idapro error, got %v", err)
	}
}

func TestResolveDatabase(t *testing.T) {
	home := t.TempDir()
	job := "ida-0123456789ab"
	for _, rel := range []string{
		"IdaReviews/" + job + "/review.i64",
		"IdaReviews/case.i64",
		"Notes/case.idb",
		"Notes/sub dir/case.I64",
	} {
		writeTestFile(t, filepath.Join(home, filepath.FromSlash(rel)), "data")
	}
	for _, tc := range []struct {
		value string
		rel   string
	}{
		{job, "IdaReviews/" + job + "/review.i64"},
		{"IdaReviews/case.i64", "IdaReviews/case.i64"},
		{"Notes/case.idb", "Notes/case.idb"},
		{"Notes/sub dir/case.I64", "Notes/sub dir/case.I64"},
	} {
		abs, rel, err := ResolveDatabase(home, tc.value)
		if err != nil {
			t.Fatalf("%s: %v", tc.value, err)
		}
		if rel != tc.rel || abs != filepath.Join(home, filepath.FromSlash(tc.rel)) {
			t.Fatalf("%s: got %q %q", tc.value, abs, rel)
		}
	}
	writeTestFile(t, filepath.Join(home, "Notes", "empty.i64"), "")
	for _, value := range []string{
		"", "../case.i64", "IdaReviews/../Notes/case.i64", "Notes/../case.i64",
		"/absolute.i64", "Samples/case.i64", "Notes/case.bin", "Notes/case.i64:ads",
		"Notes/CON.i64", "Notes/case .i64", `\\server\share\case.i64`, "Notes/missing.i64",
		"Notes/empty.i64", "ida-0123456789AB", "ida-123",
	} {
		if _, _, err := ResolveDatabase(home, value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(home, "Notes", "case.idb")
		link := filepath.Join(home, "Notes", "link.i64")
		if err := os.Symlink(target, link); err != nil {
			t.Skip(err)
		}
		if _, _, err := ResolveDatabase(home, "Notes/link.i64"); err == nil {
			t.Fatal("accepted symbolic link database")
		}
	})
}

func TestValidateCode(t *testing.T) {
	for _, code := range []string{"print('ok')", "a = 1\nb = 2\t# note\r\n"} {
		if err := ValidateCode(code); err != nil {
			t.Fatalf("rejected %q: %v", code, err)
		}
	}
	for _, code := range []string{"", " \n\t", strings.Repeat("x", codeLimit+1), string([]byte{0xff}), "print(1)\x00", "print(1)\x07"} {
		if err := ValidateCode(code); err == nil {
			t.Fatalf("accepted invalid code %q", code)
		}
	}
}

func TestFitResult(t *testing.T) {
	result := Result{
		Mode: string(ModeIDALib), Database: "Notes/case.i64", ExitCode: 2,
		Stdout: strings.Repeat("o", 100<<10), Stderr: strings.Repeat("e", 100<<10),
		TimedOut: true, DurationMS: 42,
	}
	raw, err := fitResult(result)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > resultLimit {
		t.Fatalf("result too large: %d", len(raw))
	}
	var got Result
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.StdoutTruncated || !got.StderrTruncated || got.ExitCode != 2 || !got.TimedOut || got.DurationMS != 42 {
		t.Fatalf("unexpected result: %+v", got)
	}
	if !json.Valid(raw) {
		t.Fatal("invalid JSON")
	}
}

func TestBoundedBuffer(t *testing.T) {
	buffer := boundedBuffer{limit: 5}
	if _, err := buffer.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.Write([]byte("defgh")); err != nil {
		t.Fatal(err)
	}
	if string(buffer.Bytes()) != "abcde" || !buffer.truncated {
		t.Fatalf("got %q truncated=%v", buffer.Bytes(), buffer.truncated)
	}
}
