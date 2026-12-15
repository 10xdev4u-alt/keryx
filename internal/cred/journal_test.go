package cred

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func journalPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "refresh-inflight.json")
}

func sentFixture() Journal {
	return Journal{
		Phase:              PhaseSent,
		Epoch:              7,
		SentAt:             time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC),
		RefreshFingerprint: "sha256:abc",
	}
}

func TestJournalAbsentIsNotAnError(t *testing.T) {
	j, ok, err := ReadJournal(journalPath(t))
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v, want absent and no error", ok, err)
	}
	if j.Phase != "" {
		t.Fatalf("phase = %q, want zero", j.Phase)
	}
}

func TestSentRoundTrips(t *testing.T) {
	p := journalPath(t)
	in := sentFixture()
	if err := WriteJournal(p, in); err != nil {
		t.Fatal(err)
	}
	out, ok, err := ReadJournal(p)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if out.Phase != PhaseSent || out.Epoch != 7 || out.RefreshFingerprint != "sha256:abc" {
		t.Fatalf("journal = %+v, want the sent fixture", out)
	}
	if !out.SentAt.Equal(in.SentAt) {
		t.Fatalf("sent_at = %s, want %s", out.SentAt, in.SentAt)
	}
}

func TestAnsweredKeepsStatusAndBody(t *testing.T) {
	p := journalPath(t)
	in := sentFixture()
	in.Phase = PhaseAnswered
	in.Status = 200
	in.Body = `{"access_token":"new"}`
	in.AnsweredAt = in.SentAt.Add(2 * time.Second)
	if err := WriteJournal(p, in); err != nil {
		t.Fatal(err)
	}
	out, ok, err := ReadJournal(p)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if out.Status != 200 || out.Body != in.Body {
		t.Fatalf("answered = %+v, want the body kept for forensics", out)
	}
}

func TestSentCannotCarryAStatus(t *testing.T) {
	j := sentFixture()
	j.Status = 500
	if err := WriteJournal(journalPath(t), j); err == nil {
		t.Fatal("a sent phase with a status was accepted")
	}
}

func TestAnsweredMustCarryAStatus(t *testing.T) {
	p := journalPath(t)
	j := sentFixture()
	j.Phase = PhaseAnswered
	if err := WriteJournal(p, j); err == nil {
		t.Fatal("an answered phase without a status was accepted")
	}
}

func TestCorruptJournalIsNotAbsent(t *testing.T) {
	for name, body := range map[string]string{
		"not json":           `{`,
		"empty file":         ``,
		"unknown phase":      `{"phase":"inflight","epoch":1,"sent_at":"2026-12-15T21:00:00Z","refresh_fingerprint":"x"}`,
		"missing phase":      `{"epoch":1,"sent_at":"2026-12-15T21:00:00Z","refresh_fingerprint":"x"}`,
		"negative epoch":     `{"phase":"sent","epoch":-1,"sent_at":"2026-12-15T21:00:00Z","refresh_fingerprint":"x"}`,
		"no fingerprint":     `{"phase":"sent","epoch":1,"sent_at":"2026-12-15T21:00:00Z"}`,
		"answered no status": `{"phase":"answered","epoch":1,"sent_at":"2026-12-15T21:00:00Z","refresh_fingerprint":"x"}`,
	} {
		p := journalPath(t)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, ok, err := ReadJournal(p)
		if !errors.Is(err, ErrJournalCorrupt) {
			t.Errorf("%s: err = %v, want ErrJournalCorrupt", name, err)
		}
		if ok {
			t.Errorf("%s: reported an existing journal, want none", name)
		}
	}
}

func TestJournalUsesPrivatePermissions(t *testing.T) {
	p := journalPath(t)
	if err := WriteJournal(p, sentFixture()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode = %o, want 600", perm)
	}
}

func TestRemoveJournalIsIdempotent(t *testing.T) {
	p := journalPath(t)
	if err := WriteJournal(p, sentFixture()); err != nil {
		t.Fatal(err)
	}
	if err := RemoveJournal(p); err != nil {
		t.Fatal(err)
	}
	if err := RemoveJournal(p); err != nil {
		t.Fatalf("second remove: %v, want success", err)
	}
	if _, ok, err := ReadJournal(p); ok || err != nil {
		t.Fatalf("ok=%v err=%v, want absent", ok, err)
	}
}
