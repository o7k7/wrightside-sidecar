package telemetry

import (
	"time"

	"github.com/o7k7/wrightside-sidecar/detect"
)

// Event is the wire format shipped to the control plane. TenantID is
// deliberately left unset here — the sidecar doesn't get to claim a
// tenant; the control plane resolves it server-side from the API key on
// the request and overwrites whatever (if anything) arrives in this field.
// See cmd/controlplane: that's the actual tenant-isolation enforcement
// point, not this struct.
type Event struct {
	TenantID  string    `json:"tenant_id,omitempty"`
	SessionID string    `json:"session_id"`
	Type      string    `json:"type"`
	Severity  string    `json:"severity"`
	Tool      string    `json:"tool,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

func eventFromFinding(f detect.Finding) Event {
	return Event{
		SessionID: f.SessionID,
		Type:      f.Type,
		Severity:  string(f.Severity),
		Tool:      f.Tool,
		Detail:    f.Detail,
		Timestamp: time.Now(),
	}
}
