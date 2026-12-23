package guest

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"vmtunnel/internal/api"
)

// Only validated integers are used to construct filters. There is no user
// supplied query string, remote session, file path or command interpreter.
func eventFilter(req api.Request) string {
	var parts []string
	for _, f := range []struct{ key, expr string }{{"level", "Level="}, {"event_id", "EventID="}, {"before_record_id", "EventRecordID<"}} {
		if n := req.Int(f.key, -1); n >= 0 {
			parts = append(parts, fmt.Sprintf("%s%d", f.expr, n))
		}
	}
	if len(parts) == 0 {
		return "*"
	}
	return "*[System[" + strings.Join(parts, " and ") + "]]"
}

type eventValue struct {
	Name  string `xml:"Name,attr" json:"name,omitempty"`
	Value string `xml:",chardata" json:"value"`
}
type event struct {
	Record    uint64       `json:"record_id"`
	ID        uint32       `json:"event_id"`
	Provider  string       `json:"provider"`
	Time      string       `json:"time_utc"`
	Level     uint32       `json:"level"`
	Values    []eventValue `json:"data,omitempty"`
	Truncated bool         `json:"data_truncated,omitempty"`
}

func parseEvent(raw string, include bool) (event, error) {
	var doc struct {
		XMLName xml.Name `xml:"Event"`
		System  struct {
			Provider struct {
				Name string `xml:"Name,attr"`
			}
			TimeCreated struct {
				SystemTime string `xml:"SystemTime,attr"`
			}
			EventID, Level uint32
			EventRecordID  uint64
		}
		Values []eventValue `xml:"EventData>Data"`
	}
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil {
		return event{}, err
	}
	s := doc.System
	if s.EventRecordID == 0 || s.Provider.Name == "" {
		return event{}, errors.New("event is missing record id or provider")
	}
	e := event{Record: s.EventRecordID, ID: s.EventID, Provider: s.Provider.Name, Time: s.TimeCreated.SystemTime, Level: s.Level}
	if include {
		remaining := 1024
		for _, v := range doc.Values {
			if len(e.Values) == 12 || remaining <= len(v.Name) {
				e.Truncated = true
				break
			}
			remaining -= len(v.Name)
			if len(v.Value) > remaining {
				for remaining > 0 && !utf8.RuneStart(v.Value[remaining]) {
					remaining--
				}
				v.Value = v.Value[:remaining]
				e.Truncated = true
			}
			e.Values = append(e.Values, v)
			remaining -= len(v.Value)
		}
	}
	return e, nil
}
