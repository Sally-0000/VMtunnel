package idapython

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	configName   = "ida.json"
	configFormat = "vmtunnel.idapython.v1"
)

var ErrCancelled = errors.New("IDAPython configuration was cancelled")

type Mode string

const (
	ModeIDALib Mode = "idalib"
	ModeIDAT   Mode = "idat"
)

type Config struct {
	Format        string    `json:"format"`
	Path          string    `json:"path"`
	Mode          Mode      `json:"mode"`
	IDADir        string    `json:"ida_dir"`
	ConfiguredUTC time.Time `json:"configured_utc"`
}

var jobID = regexp.MustCompile(`^ida-[0-9a-f]{12}$`)
var reservedPart = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])([.]|$)`)

func ConfigPath(home string) string {
	return filepath.Join(home, configName)
}

func LoadConfig(path string) (Config, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Config{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 16384 {
		return Config{}, errors.New("invalid IDAPython configuration file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("invalid IDAPython configuration: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return Config{}, errors.New("invalid IDAPython configuration: trailing data")
	}
	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func SaveConfig(path string, cfg Config) error {
	_, err := saveConfig(path, cfg)
	return err
}

func saveConfig(path string, cfg Config) (Config, error) {
	cfg.Format = configFormat
	cfg.ConfiguredUTC = time.Now().UTC()
	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return Config{}, err
	}
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".ida-*.tmp")
	if err != nil {
		return Config{}, err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return Config{}, err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return Config{}, err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return Config{}, err
	}
	if err := temp.Close(); err != nil {
		return Config{}, err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func ConfigureFromPath(home, raw string) (Config, error) {
	home, err := prepareHome(home)
	if err != nil {
		return Config{}, err
	}
	cfg, err := ResolveSelected(raw)
	if err != nil {
		return Config{}, err
	}
	return saveConfig(ConfigPath(home), cfg)
}

func ConfigureInteractive(home string, pick func() (string, error)) (Config, error) {
	home, err := prepareHome(home)
	if err != nil {
		return Config{}, err
	}
	if pick == nil {
		return Config{}, errors.New("no IDAPython file picker configured")
	}
	selected, err := pick()
	if err != nil {
		return Config{}, err
	}
	return ConfigureFromPath(home, selected)
}

func prepareHome(home string) (string, error) {
	home, err := cleanLocalPath(home)
	if err != nil {
		return "", fmt.Errorf("invalid VMtunnel home: %w", err)
	}
	if err := os.MkdirAll(home, 0700); err != nil {
		return "", err
	}
	if !localDir(home) {
		return "", errors.New("VMtunnel home must be a local directory")
	}
	return home, nil
}

func ValidateConfig(cfg Config) error {
	if cfg.Format != configFormat {
		return errors.New("unsupported IDAPython configuration format")
	}
	path, err := cleanLocalPath(cfg.Path)
	if err != nil {
		return fmt.Errorf("invalid IDAPython path: %w", err)
	}
	idaDir, err := cleanLocalPath(cfg.IDADir)
	if err != nil {
		return fmt.Errorf("invalid IDA directory: %w", err)
	}
	if !regular(path) {
		return fmt.Errorf("IDAPython executable is unavailable: %s", path)
	}
	if !localDir(idaDir) {
		return fmt.Errorf("IDA directory is unavailable: %s", idaDir)
	}
	base := strings.ToLower(filepath.Base(path))
	switch cfg.Mode {
	case ModeIDALib:
		if base != "python.exe" && base != "pythonw.exe" {
			return errors.New("idalib mode requires a Python executable")
		}
		if !regular(filepath.Join(idaDir, "idalib.dll")) {
			return errors.New("IDA directory has no idalib.dll")
		}
		if !hasIDAPython(idaDir) {
			return errors.New("IDA directory has no IDAPython runtime")
		}
		if !hasIDALibModule(path, idaDir) {
			return errors.New("selected Python has no idapro module; use IDA's bundled python311\\python.exe or install idalib")
		}
	case ModeIDAT:
		if base != "idat.exe" && base != "idat64.exe" {
			return errors.New("idat mode requires idat.exe or idat64.exe")
		}
		if !hasIDAPython(idaDir) {
			return errors.New("IDA directory has no IDAPython runtime")
		}
	default:
		return errors.New("unsupported IDAPython mode")
	}
	return nil
}

func ResolveSelected(raw string) (Config, error) {
	raw = strings.TrimSpace(strings.Trim(raw, `"`))
	if raw == "" {
		return Config{}, errors.New("select IDA's python311\\python.exe or idat.exe")
	}
	path, err := cleanLocalPath(raw)
	if err != nil {
		return Config{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Config{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Config{}, errors.New("choose a local file, not a symbolic link")
	}
	if info.IsDir() {
		return resolveDirectory(path)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return Config{}, errors.New("selected path is not a regular executable")
	}
	return resolveFile(path)
}

func resolveDirectory(dir string) (Config, error) {
	var candidates []string
	base := strings.ToLower(filepath.Base(dir))
	if base == "python311" || base == "python" || base == "python3" {
		candidates = append(candidates, filepath.Join(dir, "python.exe"))
		if parent := filepath.Dir(dir); isDriveRoot(parent) || regular(filepath.Join(parent, "idalib.dll")) {
			candidates = append(candidates, filepath.Join(parent, "python311", "python.exe"))
			candidates = append(candidates, filepath.Join(parent, "idat64.exe"))
			candidates = append(candidates, filepath.Join(parent, "idat.exe"))
		}
	}
	candidates = append(candidates,
		filepath.Join(dir, "python311", "python.exe"),
		filepath.Join(dir, "python", "python.exe"),
		filepath.Join(dir, "idat64.exe"),
		filepath.Join(dir, "idat.exe"),
	)
	for _, candidate := range candidates {
		if regular(candidate) {
			return resolveFile(candidate)
		}
	}
	return Config{}, errors.New("directory does not contain IDA's python311\\python.exe or idat.exe")
}

func resolveFile(path string) (Config, error) {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "python.exe", "pythonw.exe":
		return resolvePython(path)
	case "ida.exe", "ida64.exe":
		idat := "idat.exe"
		if base == "ida64.exe" {
			idat = "idat64.exe"
		}
		sibling := filepath.Join(filepath.Dir(path), idat)
		if !regular(sibling) {
			return Config{}, fmt.Errorf("select IDA's %s or python311\\python.exe instead of %s", idat, base)
		}
		return resolveIDAT(sibling)
	case "idat.exe", "idat64.exe":
		return resolveIDAT(path)
	default:
		return Config{}, errors.New("select IDA's python311\\python.exe or idat.exe")
	}
}

func resolvePython(path string) (Config, error) {
	idaDir := findIDADirForPython(path)
	if idaDir == "" {
		return Config{}, errors.New("cannot locate idalib.dll near the selected Python; select IDA's python311\\python.exe")
	}
	cfg := Config{
		Format: configFormat,
		Path:   path,
		Mode:   ModeIDALib,
		IDADir: idaDir,
	}
	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func resolveIDAT(path string) (Config, error) {
	cfg := Config{
		Format: configFormat,
		Path:   path,
		Mode:   ModeIDAT,
		IDADir: filepath.Dir(path),
	}
	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func findIDADirForPython(pythonPath string) string {
	parent := filepath.Dir(pythonPath)
	candidates := []string{
		parent,
		filepath.Dir(parent),
		os.Getenv("IDADIR"),
		userIDADir(),
	}
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		candidate, err := cleanLocalPath(candidate)
		if err != nil {
			continue
		}
		if regular(filepath.Join(candidate, "idalib.dll")) {
			return candidate
		}
	}
	return ""
}

func userIDADir() string {
	appdata := os.Getenv("APPDATA")
	if appdata == "" {
		return ""
	}
	path := filepath.Join(appdata, "Hex-Rays", "IDA Pro", "ida-config.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 65536 {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var cfg struct {
		Paths struct {
			IDADir string `json:"ida-install-dir"`
		} `json:"Paths"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return ""
	}
	return strings.TrimSpace(cfg.Paths.IDADir)
}

func hasIDAPython(idaDir string) bool {
	for _, dir := range []string{filepath.Join(idaDir, "python"), filepath.Join(idaDir, "python", "3")} {
		for _, name := range []string{"idaapi.py", "idc.py"} {
			if regular(filepath.Join(dir, name)) {
				return true
			}
		}
	}
	return false
}

func hasIDALibModule(pythonPath, idaDir string) bool {
	pythonDir := filepath.Dir(pythonPath)
	for _, candidate := range []string{
		filepath.Join(pythonDir, "Lib", "site-packages", "idapro"),
		filepath.Join(pythonDir, "lib", "site-packages", "idapro"),
		filepath.Join(idaDir, "idalib", "python", "idapro"),
	} {
		if regular(filepath.Join(candidate, "__init__.py")) {
			return true
		}
	}
	return false
}

func ResolveDatabase(home, value string) (absolute, relative string, err error) {
	home, err = cleanLocalPath(home)
	if err != nil {
		return "", "", fmt.Errorf("invalid VMtunnel home: %w", err)
	}
	if !localDir(home) {
		return "", "", errors.New("VMtunnel home is unavailable")
	}
	var top, rel string
	if jobID.MatchString(value) {
		top = "IdaReviews"
		rel = value + "/review.i64"
	} else {
		var parts []string
		parts = strings.Split(value, "/")
		if len(parts) < 2 || (parts[0] != "IdaReviews" && parts[0] != "Notes") {
			return "", "", errors.New("database must be a job id or a path below IdaReviews/ or Notes/")
		}
		top = parts[0]
		rel = strings.Join(parts[1:], "/")
	}
	if !validDatabaseRelative(rel) {
		return "", "", errors.New("expected a relative .i64 or .idb database path")
	}
	rootDir := filepath.Join(home, top)
	info, err := os.Lstat(rootDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", "", fmt.Errorf("%s must be a local directory", top)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return "", "", err
	}
	defer root.Close()
	for i, c := range rel {
		if c != '/' {
			continue
		}
		parent, err := root.Lstat(rel[:i])
		if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("invalid database directory in %s", top)
		}
	}
	before, err := root.Lstat(rel)
	if err != nil {
		return "", "", err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() <= 0 {
		return "", "", errors.New("database must be a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return "", "", err
	}
	opened, statErr := f.Stat()
	f.Close()
	if statErr != nil || !os.SameFile(before, opened) {
		return "", "", errors.New("database changed while opening")
	}
	return filepath.Join(rootDir, filepath.FromSlash(rel)), top + "/" + rel, nil
}

func validDatabaseRelative(rel string) bool {
	if rel == "" || strings.ContainsAny(rel, `\:*?"<>|`) {
		return false
	}
	ext := strings.ToLower(filepath.Ext(rel))
	if ext != ".i64" && ext != ".idb" {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." || part == ".." || strings.TrimRight(part, ". ") != part || reservedPart.MatchString(part) {
			return false
		}
	}
	return true
}

func cleanLocalPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", errors.New("empty path")
	}
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, `//`) {
		return "", errors.New("network and device paths are not allowed")
	}
	path := filepath.Clean(raw)
	if !filepath.IsAbs(path) {
		return "", errors.New("path must be absolute")
	}
	if runtime.GOOS == "windows" && len(filepath.VolumeName(path)) != 2 {
		return "", errors.New("path must be on a local drive")
	}
	return path, nil
}

func isDriveRoot(path string) bool {
	volume := filepath.VolumeName(path)
	return volume != "" && filepath.Clean(path) == volume+string(filepath.Separator)
}

func regular(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 && info.Size() > 0
}

func localDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}
