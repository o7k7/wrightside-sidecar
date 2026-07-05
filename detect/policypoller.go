package detect

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"
)

const policyPollInterval = 30 * time.Second

// PollPolicy periodically fetches the tenant's policy from the control
// plane and swaps it into store. It's a fire-and-forget background
// goroutine: a failed fetch just logs and leaves the store's current
// value (last-known-good, or whatever LoadPolicy() set from env) in
// place — consistent with the rest of the sidecar's fail-open posture.
// Call with a nil/empty endpoint to no-op (e.g. local dev with no control
// plane configured).
func PollPolicy(ctx context.Context, store *PolicyStore, endpoint, apiKey string) {
	if endpoint == "" {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}

	fetch := func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/v1/policy", nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+apiKey)

		resp, err := client.Do(req)
		if err != nil {
			log.Printf("policy poll: fetch failed: %v", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			log.Printf("policy poll: unexpected status %d", resp.StatusCode)
			return
		}

		var dto PolicyDTO
		if err := json.NewDecoder(resp.Body).Decode(&dto); err != nil {
			log.Printf("policy poll: decode failed: %v", err)
			return
		}
		store.Set(dto.ToPolicy())
	}

	fetch()
	ticker := time.NewTicker(policyPollInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				fetch()
			}
		}
	}()
}
