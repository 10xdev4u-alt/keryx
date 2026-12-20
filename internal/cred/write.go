package cred

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrEpochRegressed means the caller tried to write an epoch older than the one
// already in the authority. A backup or snapshot restore is the usual cause,
// and writing would make a spent credential look current.
var ErrEpochRegressed = errors.New("credential epoch regressed")

// ErrEpochExhausted means the credential's epoch is at the largest value the
// counter can hold, so a rotation's next epoch would wrap. Posting would spend a
// single-use token whose answer could not be written, so every path refuses
// before the POST. Only a hand-edited witness, journal, or authority can reach
// it; the runbook's deliberate remedy is to move that state aside.
var ErrEpochExhausted = errors.New("credential epoch exhausted: the counter cannot advance")

// ErrEpochUnset means the caller did not stamp a new credential with an epoch.
// Zero is the "no epoch written yet" sentinel, so the first write must be at
// least one; otherwise a fresh login is indistinguishable from a missing field.
var ErrEpochUnset = errors.New("credential epoch not set")

// Write replaces providers.nous in path and leaves everything else alone.
//
// Order matters: the previous *valid* file is copied to path+".bak" first, then
// the new authority is written temp→fsync→rename→dir fsync. If the current file
// does not parse, Write refuses: a half-written or foreign file is not a base to
// build on, and overwriting it would destroy the evidence of what happened.
func Write(path string, c Credential) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s does not exist", ErrAbsent, path)
	}
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrUnknown, path, err)
	}
	existing, err := Parse(data)
	if err != nil {
		return fmt.Errorf("refuse to write %s: %w", path, err)
	}
	if c.Epoch == 0 {
		return fmt.Errorf("%w: a write must carry an epoch of at least 1", ErrEpochUnset)
	}
	if c.Epoch < existing.Epoch {
		return fmt.Errorf("%w: %d is older than %d", ErrEpochRegressed, c.Epoch, existing.Epoch)
	}

	// Render before the backup: it is the step that can still refuse, and a
	// refusal must not churn .bak with a copy of a file it then leaves alone.
	out, err := renderAuthority(path, data, c, false)
	if err != nil {
		return err
	}

	// The previous valid file, byte for byte, is the only backup worth having.
	if err := writeFileAtomic(path+".bak", data); err != nil {
		return fmt.Errorf("backup %s: %w", path+".bak", err)
	}

	if err := writeFileAtomic(path, out); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// Create writes an authority where there is none. A first login is the one
// caller that legitimately has no file to build on; every later write goes
// through Write, whose backup and epoch checks are the ones that matter.
//
// The path must not exist. Creating over a file would either discard an
// authority or overwrite one that cannot be parsed, and both are the mistake
// Write refuses to make.
func Create(path string, c Credential) error {
	if c.Epoch == 0 {
		return fmt.Errorf("%w: a write must carry an epoch of at least 1", ErrEpochUnset)
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("refuse to create %s: it already exists; that is a write", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: stat %s: %v", ErrUnknown, path, err)
	}
	out, err := renderAuthority(path, []byte(`{"providers":{}}`), c, false)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, out); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// Insert adds providers.nous to an existing document that has none.
//
// A login is the only caller: an auth.json that carries another provider is a
// file to build on, not a file to refuse, and Create cannot do that job because
// it refuses an existing path. Everything outside providers.nous is preserved,
// the previous document is the `.bak`, and a doc that already carries a nous
// entry is a Write.
//
// The path must exist. ErrAbsent means there is no file at all, which is the
// caller's signal to Create.
func Insert(path string, c Credential) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %s does not exist", ErrAbsent, path)
	}
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrUnknown, path, err)
	}
	if c.Epoch == 0 {
		return fmt.Errorf("%w: a write must carry an epoch of at least 1", ErrEpochUnset)
	}
	if _, err := Parse(data); err == nil {
		return fmt.Errorf("refuse to insert into %s: it already carries providers.nous; that is a write", path)
	} else if !errors.Is(err, ErrAbsent) {
		return fmt.Errorf("refuse to write %s: %w", path, err)
	}
	// Insert is the one writer that turns a file with another active provider
	// into an authority this program can boot: the boot contract requires
	// active_provider == "nous", and the login exists to make Nous usable.
	out, err := renderAuthority(path, data, c, true)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path+".bak", data); err != nil {
		return fmt.Errorf("backup %s: %w", path+".bak", err)
	}
	if err := writeFileAtomic(path, out); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// renderAuthority fills providers.nous in data with c and returns the document.
// Everything outside providers.nous is preserved byte for byte as JSON.
// forceActive sets active_provider to nous even when the document named another
// one; only Insert does, because it creates the entry that makes nous usable.
func renderAuthority(path string, data []byte, c Credential, forceActive bool) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("refuse to write %s: %w: %v", path, ErrUnknown, err)
	}
	if top == nil {
		return nil, fmt.Errorf("refuse to write %s: %w: document is null", path, ErrUnknown)
	}
	var providers map[string]json.RawMessage
	if err := json.Unmarshal(top["providers"], &providers); err != nil {
		return nil, fmt.Errorf("refuse to write %s: %w: providers: %v", path, ErrUnknown, err)
	}
	var nous map[string]json.RawMessage
	if err := json.Unmarshal(providers["nous"], &nous); err != nil && len(providers["nous"]) != 0 {
		return nil, fmt.Errorf("refuse to write %s: %w: providers.nous: %v", path, ErrUnknown, err)
	}
	if nous == nil {
		// A file with no providers.nous yet is a first login, not a broken one:
		// Create hands over `{"providers":{}}`. A nil map cannot be assigned to.
		nous = map[string]json.RawMessage{}
	}

	setString(nous, "access_token", c.AccessToken)
	if c.RefreshToken != "" {
		setString(nous, "refresh_token", c.RefreshToken)
	}
	if c.TokenType != "" {
		setString(nous, "token_type", c.TokenType)
	}
	if c.Scope != "" {
		setString(nous, "scope", c.Scope)
	}
	setString(nous, "expires_at", c.ExpiresAt.UTC().Format(time.RFC3339))
	// The stored access token is the inference bearer, and Hermes keeps a copy
	// under agent_key. Keep the two in step so a reader of either agrees.
	setString(nous, "agent_key", c.AccessToken)
	setString(nous, "agent_key_expires_at", c.ExpiresAt.UTC().Format(time.RFC3339))
	// Hermes's own refresh writes these two beside expires_at, and its readers
	// use them (auth_nous.py:730-740). A Keryx-written authority that omitted
	// them would look like a half-refresh to the other writer.
	if !c.ObtainedAt.IsZero() {
		setString(nous, "obtained_at", c.ObtainedAt.UTC().Format(time.RFC3339))
		setString(nous, "agent_key_obtained_at", c.ObtainedAt.UTC().Format(time.RFC3339))
	}
	if c.ExpiresIn > 0 {
		setInt(nous, "expires_in", c.ExpiresIn)
		setInt(nous, "agent_key_expires_in", c.ExpiresIn)
	} else {
		// A nonpositive lifetime is what a past `expires_at` derives to, and it is
		// a supported input: a human can paste a grant that expired a minute ago
		// while on the phone with support. Keeping the previous file's positive
		// TTLs while writing the new expiry and obtained_at would leave two
		// lifetimes in one entry, and Hermes's readers believe either.
		delete(nous, "expires_in")
		delete(nous, "agent_key_expires_in")
	}
	setInt(nous, "credential_epoch", c.Epoch)
	// A rotation carries the chain id it read so every generation of one login
	// shares it. An empty id leaves an existing field alone, which is how a
	// peer or older writer that does not know the field preserves it.
	if c.ChainID != "" {
		setString(nous, "credential_chain", c.ChainID)
	}

	var err error
	if providers, err = withValue(providers, "nous", nous); err != nil {
		return nil, fmt.Errorf("encode providers.nous: %w", err)
	}
	if top, err = withValue(top, "providers", providers); err != nil {
		return nil, fmt.Errorf("encode providers: %w", err)
	}
	if _, ok := top["active_provider"]; forceActive || !ok {
		setString(top, "active_provider", "nous")
	}

	out, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", path, err)
	}
	return append(out, '\n'), nil
}

// writeFileAtomic writes data to a temp file in the same directory, fsyncs it,
// renames it over path, and fsyncs the directory. The directory fsync is the
// step that makes the rename durable across a power cut.
//
// Before creating the temp it sweeps stale temps for this target. All writers
// hold the target's writer lock across create→rename (auth.json, its .bak and
// witness under WithAuthLock; the journal's callers hold the same lock), and
// the temp name also carries the writer's identity, so the sweep removes only
// a temp whose writer is provably dead. The sweep is best-effort hygiene: a
// directory that cannot be listed or a temp that cannot be removed must not
// block the credential write.
// sweepBeforeWrite is sweepStaleTemps; tests swap it to prove a sweep failure
// is hygiene and never blocks a credential write.
var sweepBeforeWrite = sweepStaleTemps

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	_ = sweepBeforeWrite(path)
	f, err := os.CreateTemp(dir, tempPattern(path))
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		f.Close()
		os.Remove(tmp)
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if filepath.Base(path) == "auth.json" {
		// The temp file is complete and fsynced; the rename has not happened. A
		// kill here leaves the authority at its old epoch and the next boot with
		// a journal it can replay. Only auth.json: a pause on a smaller write
		// would be an instant the drill says nothing about.
		drillPause(PauseMidAuthorityWrite, path)
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func setString(m map[string]json.RawMessage, key, value string) {
	m[key] = mustMarshal(value)
}

func setInt(m map[string]json.RawMessage, key string, value int64) {
	m[key] = mustMarshal(value)
}

func withValue(m map[string]json.RawMessage, key string, v any) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	m[key] = raw
	return m, nil
}

func mustMarshal(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // strings and integers only
	}
	return raw
}
