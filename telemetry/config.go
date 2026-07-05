// Package telemetry decouples finding emission from the request path: it
// hands findings off through a buffered, non-blocking channel and ships
// batches to the control plane in the background. Nothing here may ever
// block a caller — backpressure means dropping, not waiting.
package telemetry

import "os"

// Config points the sidecar at its control plane. Endpoint empty disables
// telemetry entirely (e.g. local dev with no control plane running).
type Config struct {
	Endpoint string
	APIKey   string
}

func LoadConfig() Config {
	return Config{
		Endpoint: os.Getenv("CONTROLPLANE_URL"),
		APIKey:   os.Getenv("CONTROLPLANE_API_KEY"),
	}
}
