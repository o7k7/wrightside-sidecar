package main

import (
	"context"
	"log"
	"net/http"

	"github.com/o7k7/wrightside-sidecar/detect"
	"github.com/o7k7/wrightside-sidecar/proxy"
	"github.com/o7k7/wrightside-sidecar/telemetry"
	"github.com/o7k7/wrightside-sidecar/transport"
)

func main() {
	cfg, err := proxy.LoadConfig()
	if err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	policy := detect.NewPolicyStore(detect.LoadPolicy())
	provider := transport.DetectProvider(cfg.Upstream.Host)
	cost := detect.NewCostTracker()
	telemetryCfg := telemetry.LoadConfig()
	emitter := telemetry.NewEmitter(telemetryCfg)
	// tier2 (injection/escalation/exfiltration/chain detection) is nil here
	// — this is the open-source build, which runs tier1 checks only. A
	// proprietary build wires in the real detectpro.Plugin instead.
	detector := detect.NewProxyDetector(policy, provider, cost, emitter, nil)
	sink := detect.NewCostSink(cost, policy, emitter)

	// A control-plane-edited policy (web console) overrides the env-loaded
	// one once fetched; a failed/absent fetch leaves env defaults in place.
	detect.PollPolicy(context.Background(), policy, telemetryCfg.Endpoint, telemetryCfg.APIKey)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	mux.Handle("/", proxy.New(cfg, detector, sink, detector))

	log.Printf("wrightSide sidecar listening on %s, forwarding to %s", cfg.ListenAddr, cfg.Upstream)
	if err := http.ListenAndServe(cfg.ListenAddr, mux); err != nil {
		log.Fatal(err)
	}
}
