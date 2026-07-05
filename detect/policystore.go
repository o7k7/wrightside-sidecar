package detect

import "sync/atomic"

// PolicyStore holds the policy ProxyDetector and CostSink consult,
// live-updatable so a control-plane poller can swap it without restarting
// the sidecar. Reads never block a writer and vice versa.
type PolicyStore struct {
	v atomic.Pointer[Policy]
}

func NewPolicyStore(initial Policy) *PolicyStore {
	s := &PolicyStore{}
	s.Set(initial)
	return s
}

func (s *PolicyStore) Get() Policy {
	return *s.v.Load()
}

func (s *PolicyStore) Set(p Policy) {
	s.v.Store(&p)
}
