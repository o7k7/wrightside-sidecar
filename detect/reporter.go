package detect

// Reporter receives findings for async fan-out (telemetry, control plane)
// in addition to whatever a Detector/Sink already does with them locally
// (logging, blocking decisions). Implementations must not block — see
// internal/telemetry.Emitter, which satisfies this interface structurally.
type Reporter interface {
	Report(findings []Finding)
}

type noopReporter struct{}

func (noopReporter) Report([]Finding) {}
