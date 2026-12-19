//go:build !unix || aix || solaris

package owner

// The daemon is Unix-only: its unit, its flock interoperability with Hermes, and
// its runbook are Unix. This file lets the package compile everywhere else —
// including aix and solaris, where `unix` is true but syscall.Flock does not
// exist — so a Windows or Solaris serve fails at the call instead of serving
// with no claim at all.
func Acquire(string) (*Lock, error) { return nil, ErrUnsupported }
