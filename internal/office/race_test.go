//go:build race

package office

// raceEnabled shortens the long simulations under the race detector to
// their first case: the others take the same code paths.
const raceEnabled = true
