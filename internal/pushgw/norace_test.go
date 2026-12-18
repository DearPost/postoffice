//go:build !race

package pushgw

// raceEnabled: the tests run with the race detector, which slows them
// tenfold or more.
const raceEnabled = false
