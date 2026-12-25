package guest

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"vmtunnel/internal/api"
	"vmtunnel/internal/link"
)

type Inspector interface {
	SystemInfo() (api.Object, error)
	Processes() ([]Process, error)
	EventLog(api.Request) (api.Object, error)
	AdminCommand(string, int) (json.RawMessage, error)
	LimitedCommand(string, int) (json.RawMessage, error)
}

type IDAPython interface {
	Configured() bool
	Run(database, code string, timeout time.Duration, save bool) (json.RawMessage, error)
}

type Agent struct {
	OS      Inspector
	Samples *os.Root
	Notes   *os.Root
	SI      *Broker
	IDA     IDAPython

	noteMu    sync.Mutex
	noteCache map[string]noteCacheEntry

	commandMu sync.Mutex
	commands  *commandManager
}

func (a *Agent) Handle(raw []byte) []byte {
	req, t, err := api.Parse(raw)
	var result api.Response
	if err == nil {
		result.Data, err = a.run(req, t)
	}
	if err != nil {
		result = api.Response{Error: err.Error()}
	}
	out, e := json.Marshal(result)
	if e != nil || len(out) > link.MaxResponse {
		return []byte(`{"error":"reply too large or invalid, reduce limit"}`)
	}
	return out
}

func (a *Agent) run(req api.Request, t api.Tool) (json.RawMessage, error) {
	switch t.Name {
	case "vm_status":
		brokerInstalled := false
		if a.SI != nil {
			_, err := os.Stat(a.SI.Path)
			brokerInstalled = err == nil
		}
		return json.Marshal(api.Object{"vmguest": api.Version, "time_utc": time.Now().UTC(), "broker_installed": brokerInstalled, "ida_python_configured": a.IDA != nil && a.IDA.Configured(), "transport": "vmware-serial"})
	case "guest_file_hash":
		return a.fileHash(req.Args["path"].(string))
	case "guest_list_dir":
		return a.listNotes(req)
	case "guest_search_files", "guest_apply_patch":
		return a.noteOperation(req)
	case "guest_read_file":
		if req.Args["start_line"] != nil || req.Args["limit"] != nil {
			return a.noteOperation(req)
		}
		return a.readNote(req.Args["name"].(string), req.Int("byte_offset", 0))
	case "guest_write_file":
		result, err := a.save(req.Args["name"].(string), []byte(req.Args["text"].(string)))
		if err != nil {
			return nil, err
		}
		return json.Marshal(result)
	case "guest_process_snapshot", "guest_system_info", "guest_event_log":
		if a.OS == nil {
			return nil, errors.New("Windows diagnostics unavailable")
		}
		if t.Name == "guest_process_snapshot" {
			return a.saveProcesses(req)
		}
		var result api.Object
		var err error
		if t.Name == "guest_system_info" {
			result, err = a.OS.SystemInfo()
		} else {
			result, err = a.OS.EventLog(req)
		}
		if err != nil {
			return nil, err
		}
		return json.Marshal(result)
	case "exec_command":
		return a.execCommand(req, commandPrivilegeSystem)
	case "exec_command_standard":
		return a.execCommand(req, commandPrivilegeStandard)
	case "write_stdin":
		return a.writeStdin(req)
	case "vm-exec":
		if a.OS == nil {
			return nil, errors.New("Windows command runner unavailable")
		}
		return a.OS.AdminCommand(req.Args["command"].(string), req.Int("timeout_seconds", api.DefaultCommandTimeoutSeconds))
	case "vm-exec-limited":
		if a.OS == nil {
			return nil, errors.New("Windows limited-token command runner unavailable")
		}
		return a.OS.LimitedCommand(req.Args["command"].(string), req.Int("timeout_seconds", api.DefaultCommandTimeoutSeconds))
	case "ida_python":
		if a.IDA == nil {
			return nil, errors.New("IDAPython runner unavailable")
		}
		timeout := time.Duration(req.Int("timeout_seconds", api.DefaultIDATimeoutSeconds)) * time.Second
		save, _ := req.Args["save"].(bool)
		return a.IDA.Run(req.Args["database"].(string), req.Args["code"].(string), timeout, save)
	case "si_status":
		if a.SI == nil {
			return nil, errors.New("System Informer broker unavailable")
		}
		return a.SI.Call("system_informer_status", api.Object{})
	case "si_catalog":
		if a.SI == nil {
			return nil, errors.New("System Informer broker unavailable")
		}
		kind, _ := req.Args["kind"].(string)
		query, _ := req.Args["query"].(string)
		item, _ := req.Args["item"].(string)
		return a.SI.Catalog(kind, query, item, req.Int("offset", 0), req.Int("limit", 20))
	case "si_call":
		if a.SI == nil {
			return nil, errors.New("System Informer broker unavailable")
		}
		kind, _ := req.Args["kind"].(string)
		target := req.Args["target"].(string)
		args := api.Object{}
		if value, ok := req.Args["arguments"].(api.Object); ok {
			args = value
		}
		return a.SI.Invoke(kind, target, args)
	default:
		return nil, errors.New("unsupported tool")
	}
}
