package proxy

import (
	"net/url"
	"os"
	"time"
)

// Config holds the settings needed to stand up the reverse proxy.
type Config struct {
	// ListenAddr is the address the sidecar listens on for agent traffic.
	ListenAddr string
	// Upstream is the real provider the sidecar forwards requests to
	// (e.g. https://api.openai.com).
	Upstream *url.URL
	// DetectionTimeout bounds synchronous, in-path detection. Anything
	// that doesn't finish within this budget is skipped and the request
	// is forwarded anyway (fail-open).
	DetectionTimeout time.Duration
}

// LoadConfig reads sidecar configuration from the environment.
func LoadConfig() (Config, error) {
	addr := os.Getenv("SIDECAR_ADDR")
	if addr == "" {
		addr = ":8888"
	}

	upstreamRaw := os.Getenv("UPSTREAM_URL")
	if upstreamRaw == "" {
		upstreamRaw = "https://api.openai.com"
	}
	upstream, err := url.Parse(upstreamRaw)
	if err != nil {
		return Config{}, err
	}

	return Config{
		ListenAddr:       addr,
		Upstream:         upstream,
		DetectionTimeout: 8 * time.Millisecond,
	}, nil
}
