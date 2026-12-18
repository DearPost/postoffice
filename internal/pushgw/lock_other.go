//go:build !unix

package pushgw

// lockFile does nothing where flock is not available.
func lockFile(string, bool) (func(), error) { return func() {}, nil }
