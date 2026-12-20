package main

import (
	"os"
	"testing"
)

// TestMain pins a dead environment proxy before any http.ProxyFromEnvironment
// call can cache the environment. The serve drill test relies on a real
// proxy-less client to tell drill clients from stock ones; without this the
// cache is warmed by earlier tests and the dead-proxy proof becomes vacuous.
func TestMain(m *testing.M) {
	os.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	os.Setenv("http_proxy", "http://127.0.0.1:1")
	os.Unsetenv("NO_PROXY")
	os.Unsetenv("no_proxy")
	os.Exit(m.Run())
}
