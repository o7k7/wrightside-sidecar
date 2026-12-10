// Package telemetry decouples finding emission from the request path: it
// hands findings off through a buffered, non-blocking channel and ships
// batches to the control plane in the background. Nothing here may ever
// block a caller — backpressure means dropping, not waiting.
package telemetry

import "os"

// Config says where findings go. Endpoint is the control plane; File is a
// local file that gets one JSON line per finding. Either, both or neither
// may be set; with neither, findings appear in the sidecar's log only.
type Config struct {
	Endpoint string
	APIKey   string
	File     string
}

func LoadConfig() Config {
	return Config{
		Endpoint: os.Getenv("CONTROLPLANE_URL"),
		APIKey:   os.Getenv("CONTROLPLANE_API_KEY"),
		File:     os.Getenv("EVENTS_FILE"),
	}
}
