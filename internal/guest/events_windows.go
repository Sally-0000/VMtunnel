package guest

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"vmtunnel/internal/api"
	"vmtunnel/internal/link"
)

var (
	eventAPI  = windows.NewLazySystemDLL("wevtapi.dll")
	evtQuery  = eventAPI.NewProc("EvtQuery")
	evtNext   = eventAPI.NewProc("EvtNext")
	evtRender = eventAPI.NewProc("EvtRender")
	evtClose  = eventAPI.NewProc("EvtClose")
)

func nextRecord(query uintptr, include bool) (event, error) {
	var handle uintptr
	var count uint32
	ok, _, err := evtNext.Call(query, 1, uintptr(unsafe.Pointer(&handle)), 1500, 0, uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return event{}, err
	}
	defer evtClose.Call(handle)
	const renderEventXML = 1
	var used, props uint32
	ok, _, err = evtRender.Call(0, handle, renderEventXML, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if ok == 0 && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return event{}, err
	}
	if used < 2 || used%2 != 0 || used > 2<<20 {
		return event{}, errors.New("unexpected event XML size")
	}
	buf := make([]uint16, used/2)
	ok, _, err = evtRender.Call(0, handle, renderEventXML, uintptr(used), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
	if ok == 0 {
		return event{}, err
	}
	return parseEvent(windows.UTF16ToString(buf), include)
}

func (Windows) EventLog(req api.Request) (api.Object, error) {
	channel, ok := req.Args["channel"].(string)
	if !ok {
		channel = "Application"
	}
	if channel != "Application" && channel != "System" {
		return nil, errors.New("unsupported event channel")
	}
	path, _ := windows.UTF16PtrFromString(channel)
	filter, _ := windows.UTF16PtrFromString(eventFilter(req))
	const channelPath = 0x1
	const newestFirst = 0x200
	// The Windows query handle stays on the thread on which it was created.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	q, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(filter)), channelPath|newestFirst)
	if q == 0 {
		return nil, fmt.Errorf("query %s: %w", channel, err)
	}
	defer evtClose.Call(q)
	limit := req.Int("limit", 10)
	include, _ := req.Args["include_data"].(bool)
	rows := make([]event, 0, limit)
	size := 0
	more := false
	deadline := time.Now().Add(15 * time.Second)
	for {
		if time.Now().After(deadline) {
			return nil, errors.New("event query timed out")
		}
		row, err := nextRecord(q, include)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read %s event: %w", channel, err)
		}
		encoded, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		size += len(encoded) + 1
		if len(rows) == limit || size > link.MaxResponse-1024 {
			if len(rows) == 0 {
				return nil, errors.New("event exceeds frame size")
			}
			more = true
			break
		}
		rows = append(rows, row)
	}
	out := api.Object{"channel": channel, "events": rows, "count": len(rows), "has_more": more}
	if more {
		out["next_before_record_id"] = rows[len(rows)-1].Record
	}
	return out, nil
}
