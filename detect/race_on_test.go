//go:build race

package detect

// raceEnabled is true when the tests run under the race detector, which
// slows code down enough to make timing assertions meaningless.
const raceEnabled = true
