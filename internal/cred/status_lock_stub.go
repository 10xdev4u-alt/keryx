//go:build !unix || aix || solaris

package cred

// The daemon is Unix-only (see lock_stub.go). Status still compiles and reads
// on other platforms, where there is no supported writer to race with.
type statusReadLock struct{}

func acquireStatusReadLock(string) (*statusReadLock, error) { return &statusReadLock{}, nil }
func (l *statusReadLock) stillValid(string) bool            { return l != nil }
func (l *statusReadLock) release()                          {}
