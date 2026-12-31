package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// unitDirective is one key=value line in a systemd unit file.
type unitDirective struct {
	section string
	key     string
	value   string
}

type unitFile struct {
	path  string
	lines []unitDirective
}

func parseUnit(t *testing.T, path string) unitFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	uf := unitFile{path: path}
	section := ""
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("%s:%d: not key=value: %q", path, i+1, raw)
		}
		uf.lines = append(uf.lines, unitDirective{
			section: section,
			key:     strings.TrimSpace(key),
			value:   strings.TrimSpace(value),
		})
	}
	return uf
}

func (u unitFile) values(section, key string) []string {
	var out []string
	for _, d := range u.lines {
		if d.section == section && d.key == key {
			out = append(out, d.value)
		}
	}
	return out
}

func (u unitFile) one(t *testing.T, section, key string) string {
	t.Helper()
	got := u.values(section, key)
	if len(got) != 1 {
		t.Fatalf("%s: [%s] %s appears %d times, want exactly once (%v)", u.path, section, key, len(got), got)
	}
	return got[0]
}

func (u unitFile) forbidden(t *testing.T, forbiddenKeys ...string) {
	t.Helper()
	for _, d := range u.lines {
		for _, key := range forbiddenKeys {
			if d.key == key {
				t.Errorf("%s: [%s] %s=%s is forbidden: the health units must not couple failure to the timer or daemon", u.path, d.section, d.key, d.value)
			}
		}
	}
}

func repoFile(t *testing.T, rel ...string) string {
	t.Helper()
	return filepath.Join(append([]string{"..", ".."}, rel...)...)
}

// TestSystemdUnitSandboxAndRestartPolicy pins the hardening and restart policy
// the issue requires. Dropping ProtectSystem, narrowing ReadWritePaths to a
// file, or removing RestartPreventExitStatus=2 fails here by name.
func TestSystemdUnitSandboxAndRestartPolicy(t *testing.T) {
	keryx := parseUnit(t, repoFile(t, "contrib", "systemd", "keryx.service"))

	if got := keryx.one(t, "Service", "Type"); got != "simple" {
		t.Errorf("keryx.service Type = %q, want simple", got)
	}
	if got := keryx.one(t, "Service", "ExecStart"); got != "%h/.local/bin/keryx serve" {
		t.Errorf("keryx.service ExecStart = %q, want %%h/.local/bin/keryx serve", got)
	}
	if got := keryx.one(t, "Service", "Restart"); got != "on-failure" {
		t.Errorf("keryx.service Restart = %q, want on-failure", got)
	}
	if got := keryx.one(t, "Service", "RestartSec"); got != "5" {
		t.Errorf("keryx.service RestartSec = %q, want 5", got)
	}
	if got := keryx.one(t, "Service", "RestartPreventExitStatus"); got != "2" {
		t.Errorf("keryx.service RestartPreventExitStatus = %q, want 2 (exit 2 must not restart-loop)", got)
	}
	if got := keryx.one(t, "Service", "TimeoutStopSec"); got != "110s" {
		t.Errorf("keryx.service TimeoutStopSec = %q, want 110s (10s drain + 75s refresh wait + margin)", got)
	}
	if got := keryx.one(t, "Service", "NoNewPrivileges"); got != "yes" {
		t.Errorf("keryx.service NoNewPrivileges = %q, want yes", got)
	}
	if got := keryx.one(t, "Service", "PrivateTmp"); got != "yes" {
		t.Errorf("keryx.service PrivateTmp = %q, want yes", got)
	}
	if got := keryx.one(t, "Service", "ProtectSystem"); got != "strict" {
		t.Errorf("keryx.service ProtectSystem = %q, want strict", got)
	}
	if got := keryx.one(t, "Service", "ProtectHome"); got != "read-only" {
		t.Errorf("keryx.service ProtectHome = %q, want read-only (ProtectSystem=strict does not cover a separate /home mount)", got)
	}

	// ReadWritePaths must name the two directories and only them. A file path
	// here breaks atomic temp+rename and every refresh becomes EROFS.
	gotPaths := strings.Fields(keryx.one(t, "Service", "ReadWritePaths"))
	wantPaths := []string{"%h/.hermes", "%h/.local/state/keryx"}
	sortedGot, sortedWant := append([]string(nil), gotPaths...), append([]string(nil), wantPaths...)
	sort.Strings(sortedGot)
	sort.Strings(sortedWant)
	if strings.Join(sortedGot, " ") != strings.Join(sortedWant, " ") {
		t.Errorf("keryx.service ReadWritePaths = %v, want exactly %v (directories, not files)", gotPaths, wantPaths)
	}
	for _, p := range gotPaths {
		for _, file := range []string{"auth.json", "auth.lock", "refresh-inflight.json", "credential-epoch", "credential-quarantine.json"} {
			if strings.HasSuffix(p, "/"+file) || strings.HasSuffix(p, file) {
				t.Errorf("keryx.service ReadWritePaths names file %q: atomic writes need the directory", p)
			}
		}
	}

	gotFamilies := strings.Fields(keryx.one(t, "Service", "RestrictAddressFamilies"))
	sort.Strings(gotFamilies)
	if strings.Join(gotFamilies, " ") != "AF_INET AF_INET6 AF_UNIX" {
		t.Errorf("keryx.service RestrictAddressFamilies = %v, want AF_INET AF_INET6 AF_UNIX", gotFamilies)
	}
	if got := keryx.one(t, "Install", "WantedBy"); got != "default.target" {
		t.Errorf("keryx.service WantedBy = %q, want default.target", got)
	}
	keryx.forbidden(t, "OnFailure", "BindsTo", "Requires", "PartOf", "Conflicts")
	for _, d := range keryx.lines {
		if strings.Contains(d.value, "keryx-health") {
			t.Errorf("keryx.service [%s] %s=%s couples the daemon to the health units", d.section, d.key, d.value)
		}
	}
}

// TestSystemdHealthServiceSandbox pins the health oneshot's own hardening. It
// executes a script and runs `keryx status --json` from the home directory, so
// it needs the same ProtectSystem/ProtectHome restrictions as the daemon but
// no ReadWritePaths carve-out.
func TestSystemdHealthServiceSandbox(t *testing.T) {
	health := parseUnit(t, repoFile(t, "contrib", "systemd", "keryx-health.service"))
	for _, want := range []struct{ key, value string }{
		{"NoNewPrivileges", "yes"},
		{"PrivateTmp", "yes"},
		{"ProtectSystem", "strict"},
		{"ProtectHome", "read-only"},
	} {
		if got := health.one(t, "Service", want.key); got != want.value {
			t.Errorf("keryx-health.service %s = %q, want %s", want.key, got, want.value)
		}
	}
	if got := health.values("Service", "ReadWritePaths"); len(got) != 0 {
		t.Errorf("keryx-health.service ReadWritePaths = %v, want none (status only reads)", got)
	}
}

// TestSystemdHealthUnitsKeepTimerIndependent pins that the health service and
// timer cannot stop or disable each other, and the timer runs every five
// minutes with Persistent=true.
func TestSystemdHealthUnitsKeepTimerIndependent(t *testing.T) {
	health := parseUnit(t, repoFile(t, "contrib", "systemd", "keryx-health.service"))
	timer := parseUnit(t, repoFile(t, "contrib", "systemd", "keryx-health.timer"))

	if got := health.one(t, "Service", "Type"); got != "oneshot" {
		t.Errorf("keryx-health.service Type = %q, want oneshot", got)
	}
	if got := health.one(t, "Service", "ExecStart"); got != "%h/.local/bin/keryx-healthcheck.sh" {
		t.Errorf("keryx-health.service ExecStart = %q, want %%h/.local/bin/keryx-healthcheck.sh", got)
	}
	// No Requires=/BindsTo=/PartOf=/OnFailure= and no reference to the timer in
	// the service: a failed check is only a failed oneshot, never a command to
	// stop the daemon or disable the watchdog.
	health.forbidden(t, "OnFailure", "BindsTo", "Requires", "PartOf", "Conflicts")
	for _, d := range health.lines {
		if strings.Contains(d.value, "keryx-health.timer") {
			t.Errorf("keryx-health.service [%s] %s=%s references the timer", d.section, d.key, d.value)
		}
	}

	if got := timer.one(t, "Timer", "OnCalendar"); got != "*:0/5" {
		t.Errorf("keryx-health.timer OnCalendar = %q, want *:0/5 (every five minutes)", got)
	}
	if got := timer.one(t, "Timer", "Persistent"); got != "true" {
		t.Errorf("keryx-health.timer Persistent = %q, want true", got)
	}
	if got := timer.one(t, "Timer", "Unit"); got != "keryx-health.service" {
		t.Errorf("keryx-health.timer Unit = %q, want keryx-health.service", got)
	}
	if got := timer.one(t, "Install", "WantedBy"); got != "timers.target" {
		t.Errorf("keryx-health.timer WantedBy = %q, want timers.target", got)
	}
	timer.forbidden(t, "OnFailure", "BindsTo", "Requires", "PartOf", "Conflicts")

	// The script the service runs must exist in the repo and be executable.
	script := repoFile(t, "scripts", "keryx-healthcheck.sh")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("%s is not executable (mode %v)", script, info.Mode())
	}
}

// healthcheckFixture builds a fake HOME with a fake keryx at the documented
// install path and fake curl/systemctl earlier on PATH. Every invocation is
// recorded in files the test reads, so decisions are asserted on calls rather
// than on stdout alone.
type healthcheckFixture struct {
	root       string
	home       string
	bin        string
	curlCalls  string
	keryxCalls string
	ctlCalls   string
	timerState string
	curlExit   string
	curlCode   string
	curlBody   string
	statusExit string
	statusJSON string
	service    string
	ctlExit    string
}

func newHealthcheckFixture(t *testing.T) *healthcheckFixture {
	t.Helper()
	root := t.TempDir()
	f := &healthcheckFixture{
		root:       root,
		home:       filepath.Join(root, "home"),
		bin:        filepath.Join(root, "bin"),
		curlCalls:  filepath.Join(root, "curl.calls"),
		keryxCalls: filepath.Join(root, "keryx.calls"),
		ctlCalls:   filepath.Join(root, "systemctl.calls"),
		timerState: filepath.Join(root, "timer.state"),
		curlExit:   "0",
		curlCode:   "200",
		curlBody:   `{"ok":true,"state":"OK","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`,
		statusExit: "0",
		statusJSON: `{"state":"OK","reason":"","journal_phase":"none"}`,
		service:    "active",
		ctlExit:    "0",
	}
	if err := os.MkdirAll(f.bin, 0o755); err != nil {
		t.Fatal(err)
	}
	keryxDir := filepath.Join(f.home, ".local", "bin")
	if err := os.MkdirAll(keryxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(keryxDir, "keryx"), `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_KERYX_CALLS"
if [ "${1:-}" = "status" ] && [ "${2:-}" = "--json" ]; then
    printf '%s\n' "$FAKE_STATUS_JSON"
    exit "${FAKE_STATUS_EXIT:-0}"
fi
exit 64
`)
	writeExecutable(t, filepath.Join(f.bin, "curl"), `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_CURL_CALLS"
if [ "${FAKE_CURL_EXIT:-0}" != "0" ]; then exit "$FAKE_CURL_EXIT"; fi
printf '%s\n' "$FAKE_CURL_BODY"
printf '%s\n' "$FAKE_CURL_CODE"
`)
	writeExecutable(t, filepath.Join(f.bin, "systemctl"), `#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_CTL_CALLS"
case " $* " in
    *" disable "*|*" stop "*|*" mask "*|*" kill "*)
        printf '%s\n' "TOUCHED" >> "$FAKE_TIMER_STATE"
        ;;
esac
for arg in "$@"; do
    case "$arg" in
        is-active)
            state="${FAKE_SERVICE_STATE:-active}"
            if [ "$state" = "active" ]; then
                printf '%s\n' "$state"
                exit 0
            fi
            printf '%s\n' "$state"
            exit 3
            ;;
    esac
done
exit "${FAKE_CTL_EXIT:-0}"
`)
	return f
}

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (f *healthcheckFixture) run(t *testing.T) (exitCode int, output string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell healthcheck test requires a POSIX /bin/sh")
	}
	script, err := filepath.Abs(repoFile(t, "scripts", "keryx-healthcheck.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", script)
	cmd.Env = []string{
		"HOME=" + f.home,
		"PATH=" + f.bin + ":/usr/bin:/bin",
		"FAKE_CURL_CALLS=" + f.curlCalls,
		"FAKE_KERYX_CALLS=" + f.keryxCalls,
		"FAKE_CTL_CALLS=" + f.ctlCalls,
		"FAKE_TIMER_STATE=" + f.timerState,
		"FAKE_CURL_EXIT=" + f.curlExit,
		"FAKE_CURL_CODE=" + f.curlCode,
		"FAKE_CURL_BODY=" + f.curlBody,
		"KERYX_CURL_TIMEOUT=5",
		"FAKE_STATUS_EXIT=" + f.statusExit,
		"FAKE_STATUS_JSON=" + f.statusJSON,
		"FAKE_SERVICE_STATE=" + f.service,
		"FAKE_CTL_EXIT=" + f.ctlExit,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run healthcheck: %v", err)
		}
		exitCode = exitErr.ExitCode()
	}
	return exitCode, string(out)
}

func (f *healthcheckFixture) lines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func (f *healthcheckFixture) assertTimerUntouched(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(f.timerState); !os.IsNotExist(err) {
		t.Fatalf("healthcheck touched the timer (disable/stop/mask recorded): calls=%v", f.lines(t, f.ctlCalls))
	}
	for _, call := range f.lines(t, f.ctlCalls) {
		for _, forbidden := range []string{"disable", "stop", "mask", "kill", "keryx-health.timer"} {
			if strings.Contains(call, forbidden) {
				t.Fatalf("systemctl call %q contains %q; a failed health check must never stop or disable the timer", call, forbidden)
			}
		}
	}
}

// TestHealthcheckBehavior drives scripts/keryx-healthcheck.sh with fake
// curl/keryx/systemctl binaries. It covers the acceptance condition that a
// failed /health does not disable the timer, and that the script restarts the
// daemon only when status is not exit 2 (human-required).
func TestHealthcheckBehavior(t *testing.T) {
	cases := []struct {
		name           string
		curlExit       string
		curlCode       string
		curlBody       string
		statusExit     string
		statusJSON     string
		service        string
		ctlExit        string
		wantExit       int
		wantCurl       bool
		wantStatusCall bool
		wantCtl        []string // exact systemctl calls after is-active
		wantOutput     []string
		forbidOutput   []string
	}{
		{
			name:     "healthy /health and active service exits 0 and touches nothing",
			curlExit: "0",
			wantExit: 0, wantCurl: true,
			wantCtl: []string{"--user is-active keryx.service"},
		},
		{
			name:           "redirect 302 with health-shaped body is failed and does not restart on exit 2",
			curlExit:       "0",
			curlCode:       "302",
			statusExit:     "2",
			statusJSON:     `{"state":"UNKNOWN","reason":"state_changing","journal_phase":"unknown"}`,
			service:        "active",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service"},
			wantOutput:     []string{"HTTP 302", "not restarting"},
		},
		{
			name:           "non-three-digit HTTP code is never echoed to the log",
			curlExit:       "0",
			curlCode:       "2000",
			statusExit:     "2",
			statusJSON:     `{"state":"UNKNOWN","reason":"state_changing","journal_phase":"unknown"}`,
			service:        "active",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service"},
			wantOutput:     []string{"HTTP none", "not restarting"},
			forbidOutput:   []string{"2000"},
		},
		{
			name:           "plain 200 from another local service is failed and restarts inactive keryx",
			curlExit:       "0",
			curlCode:       "200",
			curlBody:       "<html>not keryx</html>",
			statusExit:     "0",
			statusJSON:     `{"state":"OK","journal_phase":"none"}`,
			service:        "failed",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service", "--user restart keryx.service"},
			wantOutput:     []string{"HTTP 200", "restart"},
		},
		{
			name:           "keryx-shaped 200 with inactive service warns, exits 1 and does not restart a held port",
			curlExit:       "0",
			curlCode:       "200",
			statusExit:     "0",
			statusJSON:     `{"state":"OK","journal_phase":"none"}`,
			service:        "failed",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: false,
			wantCtl:        []string{"--user is-active keryx.service"},
			wantOutput:     []string{"returned keryx health 200", "keryx.service is failed", "not restarting", "holds the port"},
		},
		{
			name:           "keryx-shaped 200 with ok false is failed and restarts inactive keryx",
			curlExit:       "0",
			curlCode:       "200",
			curlBody:       `{"ok":false,"state":"UNKNOWN","reason":"authority_absent","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`,
			statusExit:     "0",
			statusJSON:     `{"state":"OK","journal_phase":"none"}`,
			service:        "failed",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service", "--user restart keryx.service"},
			wantOutput:     []string{"HTTP 200", "restart"},
		},
		{
			name:           "failed /health with status OK and active service try-restarts the daemon",
			curlExit:       "22",
			statusExit:     "0",
			statusJSON:     `{"state":"OK","journal_phase":"none"}`,
			service:        "active",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service", "--user try-restart keryx.service"},
			wantOutput:     []string{"try-restart", "state=OK"},
		},
		{
			name:           "failed /health with status EXPIRING and failed service restarts the daemon",
			curlExit:       "22",
			statusExit:     "0",
			statusJSON:     `{"state":"EXPIRING","journal_phase":"none"}`,
			service:        "failed",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service", "--user restart keryx.service"},
			wantOutput:     []string{"restart", "state=EXPIRING", "failed"},
		},
		{
			name:           "failed /health with status exit 2 quarantined does not restart",
			curlExit:       "22",
			statusExit:     "2",
			statusJSON:     `{"state":"QUARANTINED","secret_field":"SHOULD_NOT_APPEAR","journal_phase":"none"}`,
			service:        "active",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service"},
			wantOutput:     []string{"QUARANTINED", "not restarting", "human"},
			forbidOutput:   []string{"SHOULD_NOT_APPEAR"},
		},
		{
			name:           "failed /health with status exit 2 journal_sent does not restart",
			curlExit:       "22",
			statusExit:     "2",
			statusJSON:     `{"state":"UNKNOWN","reason":"journal_sent","journal_phase":"sent"}`,
			service:        "failed",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service"},
			wantOutput:     []string{"state=UNKNOWN", "reason=journal_sent", "not restarting"},
		},
		{
			name:           "failed /health with status exit 2 chain_unvouched does not restart",
			curlExit:       "22",
			statusExit:     "2",
			statusJSON:     `{"state":"UNKNOWN","reason":"chain_unvouched","journal_phase":"none"}`,
			service:        "failed",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service"},
			wantOutput:     []string{"state=UNKNOWN", "reason=chain_unvouched", "not restarting"},
		},
		{
			name:           "failed /health with status exit 4 does not restart blindly",
			curlExit:       "22",
			statusExit:     "4",
			statusJSON:     `{}`,
			service:        "failed",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service"},
			wantOutput:     []string{"exited 4", "not restarting"},
		},
		{
			name:           "failed restart is logged and the timer is still untouched",
			curlExit:       "22",
			statusExit:     "0",
			statusJSON:     `{"state":"OK","journal_phase":"none"}`,
			service:        "active",
			ctlExit:        "1",
			wantExit:       1,
			wantCurl:       true,
			wantStatusCall: true,
			wantCtl:        []string{"--user is-active keryx.service", "--user try-restart keryx.service"},
			wantOutput:     []string{"try-restart", "failed"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newHealthcheckFixture(t)
			f.curlExit = c.curlExit
			if c.curlCode != "" {
				f.curlCode = c.curlCode
			}
			if c.curlBody != "" {
				f.curlBody = c.curlBody
			}
			f.statusExit = c.statusExit
			f.statusJSON = c.statusJSON
			f.service = c.service
			f.ctlExit = c.ctlExit

			code, output := f.run(t)
			if code != c.wantExit {
				t.Fatalf("exit = %d, want %d\noutput:\n%s", code, c.wantExit, output)
			}
			curlCalls := f.lines(t, f.curlCalls)
			if (len(curlCalls) > 0) != c.wantCurl {
				t.Fatalf("curl calls = %v, want called=%v", curlCalls, c.wantCurl)
			}
			if c.wantCurl {
				call := strings.Join(curlCalls, " ")
				for _, want := range []string{"-sS", "--noproxy *", "--connect-timeout 2 ", "--max-time 5 ", "-w ", "http://127.0.0.1:8686/health"} {
					if !strings.Contains(call, want) {
						t.Fatalf("curl call %q missing %q (exact argv pair: direct loopback with 2 s connect / 5 s total timeout and explicit HTTP status)", call, want)
					}
				}
				if strings.Contains(call, "--connect-timeout 20") || strings.Contains(call, "--max-time 50") {
					t.Fatalf("curl call %q widened a timeout value", call)
				}
			}
			statusCalls := f.lines(t, f.keryxCalls)
			if (len(statusCalls) > 0) != c.wantStatusCall {
				t.Fatalf("keryx calls = %v, want status called=%v", statusCalls, c.wantStatusCall)
			}
			if c.wantStatusCall && (len(statusCalls) != 1 || statusCalls[0] != "status --json") {
				t.Fatalf("keryx calls = %v, want exactly [status --json]", statusCalls)
			}
			ctlCalls := f.lines(t, f.ctlCalls)
			if strings.Join(ctlCalls, "|") != strings.Join(c.wantCtl, "|") {
				t.Fatalf("systemctl calls = %v, want %v", ctlCalls, c.wantCtl)
			}
			for _, want := range c.wantOutput {
				if !strings.Contains(output, want) {
					t.Fatalf("output = %q, want substring %q", output, want)
				}
			}
			for _, forbid := range c.forbidOutput {
				if strings.Contains(output, forbid) {
					t.Fatalf("output = %q leaked %q", output, forbid)
				}
			}
			f.assertTimerUntouched(t)
		})
	}
}

// TestHealthcheckClosedHealthContract pins the /health body the script accepts
// as healthy: only the proxy's normalized 200 shapes with a closed reason,
// matching journal phase and RFC 3339 timestamp. A listener that merely looks
// like keryx, or returns an unhealthy/contradictory combination, must not be
// treated as a healthy managed daemon.
func TestHealthcheckClosedHealthContract(t *testing.T) {
	valid := []struct {
		name string
		body string
	}{
		{"OK none", `{"ok":true,"state":"OK","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`},
		{"EXPIRING answered fractional timestamp", `{"ok":true,"state":"EXPIRING","journal_phase":"answered","checked_at":"2026-12-21T12:34:56.123456789Z"}`},
		{"UNKNOWN journal_sent", `{"ok":true,"state":"UNKNOWN","reason":"journal_sent","journal_phase":"sent","checked_at":"2026-12-21T00:00:00Z"}`},
		{"UNKNOWN journal_possibly_spent", `{"ok":true,"state":"UNKNOWN","reason":"journal_possibly_spent","journal_phase":"answered","checked_at":"2026-12-21T00:00:00Z"}`},
		{"UNKNOWN state_changing", `{"ok":true,"state":"UNKNOWN","reason":"state_changing","journal_phase":"unknown","checked_at":"2026-12-21T00:00:00Z"}`},
		{"UNKNOWN state_changing offset timestamp", `{"ok":true,"state":"UNKNOWN","reason":"state_changing","journal_phase":"unknown","checked_at":"2026-12-21T00:00:00+00:00"}`},
	}
	for _, tc := range valid {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			f := newHealthcheckFixture(t)
			f.curlBody = tc.body
			code, output := f.run(t)
			if code != 0 {
				t.Fatalf("exit = %d, want 0 for healthy body\noutput:\n%s", code, output)
			}
			if got := f.lines(t, f.keryxCalls); len(got) != 0 {
				t.Fatalf("keryx calls = %v, want none on a healthy /health", got)
			}
			if got := f.lines(t, f.ctlCalls); strings.Join(got, "|") != "--user is-active keryx.service" {
				t.Fatalf("systemctl calls = %v, want only is-active", got)
			}
			f.assertTimerUntouched(t)
		})
	}

	invalid := []struct {
		name string
		body string
	}{
		{"ok true with chain_unvouched", `{"ok":true,"state":"UNKNOWN","reason":"chain_unvouched","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`},
		{"arbitrary lowercase reason", `{"ok":true,"state":"UNKNOWN","reason":"banana","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`},
		{"OK with corrupt journal phase", `{"ok":true,"state":"OK","journal_phase":"corrupt","checked_at":"2026-12-21T00:00:00Z"}`},
		{"OK with unknown journal phase", `{"ok":true,"state":"OK","journal_phase":"unknown","checked_at":"2026-12-21T00:00:00Z"}`},
		{"non-timestamp checked_at", `{"ok":true,"state":"OK","journal_phase":"none","checked_at":"yesterday"}`},
		{"missing checked_at", `{"ok":true,"state":"OK","journal_phase":"none"}`},
		{"journal_sent with wrong phase", `{"ok":true,"state":"UNKNOWN","reason":"journal_sent","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`},
		{"journal_possibly_spent with wrong phase", `{"ok":true,"state":"UNKNOWN","reason":"journal_possibly_spent","journal_phase":"sent","checked_at":"2026-12-21T00:00:00Z"}`},
		{"state_changing with wrong phase", `{"ok":true,"state":"UNKNOWN","reason":"state_changing","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`},
		{"reason on OK", `{"ok":true,"state":"OK","reason":"journal_sent","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`},
		{"ok false with OK shape", `{"ok":false,"state":"OK","journal_phase":"none","checked_at":"2026-12-21T00:00:00Z"}`},
	}
	for _, tc := range invalid {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			f := newHealthcheckFixture(t)
			f.curlBody = tc.body
			f.statusExit = "2"
			f.statusJSON = `{"state":"UNKNOWN","reason":"state_changing","journal_phase":"unknown"}`
			code, output := f.run(t)
			if code != 1 {
				t.Fatalf("exit = %d, want 1 for invalid body\noutput:\n%s", code, output)
			}
			// Calling status proves health_ok stayed 0 instead of accepting the body.
			if got := f.lines(t, f.keryxCalls); len(got) != 1 || got[0] != "status --json" {
				t.Fatalf("keryx calls = %v, want exactly [status --json] after rejecting the body", got)
			}
			if got := f.lines(t, f.ctlCalls); strings.Join(got, "|") != "--user is-active keryx.service" {
				t.Fatalf("systemctl calls = %v, want only is-active (status exit 2 must not restart)", got)
			}
			for _, want := range []string{"HTTP 200", "not restarting"} {
				if !strings.Contains(output, want) {
					t.Fatalf("output = %q, want substring %q", output, want)
				}
			}
			if strings.Contains(output, tc.body) {
				t.Fatalf("output leaked the /health body: %q", output)
			}
			f.assertTimerUntouched(t)
		})
	}
}
