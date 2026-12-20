package cred

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Test401AfterLoginReplacesGrantDoesNotRetryOrPost is #55's scenario: a
// request was admitted with token A from one login, keryx login stores a fresh
// grant B while the request is in flight or its 401 is on the way back, and the
// old 401 must not be replayed under B or redeem B's refresh token even when B
// is freshly renewed or nearly expired.
func Test401AfterLoginReplacesGrantDoesNotRetryOrPost(t *testing.T) {
	sandboxHome(t)
	for _, tc := range []struct {
		name    string
		seconds int
	}{
		{"fresh replacement grant", int(time.Hour / time.Second)},
		{"near-expiry replacement grant", 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
			old, err := Read(auth)
			if err != nil {
				t.Fatal(err)
			}
			failed := old.Handle()
			if failed.Token != "old-access" || failed.ChainID != testChainID("old-refresh") {
				t.Fatalf("handle = %+v, want the old token and chain", failed)
			}

			stored, err := StoreLogin(auth, state, Credential{
				AccessToken:  "new-access",
				RefreshToken: "new-refresh",
				ExpiresAt:    testNow().Add(time.Duration(tc.seconds) * time.Second),
			}, 0, testNow())
			if err != nil {
				t.Fatalf("StoreLogin: %v", err)
			}
			if stored.ChainID == "" || stored.ChainID == old.ChainID {
				t.Fatalf("login chain = %q, want a new chain distinct from %q", stored.ChainID, old.ChainID)
			}

			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("the old 401 redeemed the replacement login's grant")
				fmt.Fprint(w, tokenAnswer("should-not-be-used", "should-not-be-used", 3600))
			})
			r := testRefresher(auth, state, portal.srv.URL)
			got, outcome, err := r.Refresh(context.Background(), Why401, failed)
			if !errors.Is(err, ErrChainReplaced) {
				t.Fatalf("err = %v, want ErrChainReplaced", err)
			}
			if outcome != "" || got.AccessToken != "" {
				t.Fatalf("outcome=%q cred=%q, want no outcome or token for the old request", outcome, got.AccessToken)
			}
			if portal.posts.Load() != 0 {
				t.Fatalf("POSTs = %d, want 0: the old 401 spent the new login's token", portal.posts.Load())
			}
			disk, err := Read(auth)
			if err != nil {
				t.Fatal(err)
			}
			if disk.AccessToken != "new-access" || disk.RefreshToken != "new-refresh" || disk.ChainID != stored.ChainID {
				t.Fatalf("authority = %+v, want the replacement login untouched", disk)
			}
		})
	}
}

// Test401PeerRotationSameChainAdoptsAndRetries: a peer rotation of the same
// login chain keeps the chain marker, so both the stale-access-token path and
// the locked adopt path still hand the newer token to the retry without a POST.
func Test401PeerRotationSameChainAdoptsAndRetries(t *testing.T) {
	sandboxHome(t)
	t.Run("newer disk token", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
		old, err := Read(auth)
		if err != nil {
			t.Fatal(err)
		}
		// The peer's Write names no chain id on purpose: the field in the
		// authority survives a writer that does not know it, as Hermes's
		// in-place refresh does.
		if err := Write(auth, Credential{
			AccessToken:  "peer-access",
			RefreshToken: "peer-refresh",
			TokenType:    "Bearer",
			Scope:        "inference:invoke",
			ExpiresAt:    testNow().Add(time.Hour),
			Epoch:        4,
		}); err != nil {
			t.Fatal(err)
		}
		rotated, err := Read(auth)
		if err != nil {
			t.Fatal(err)
		}
		if rotated.ChainID != old.ChainID {
			t.Fatalf("peer rotation chain = %q, want the same chain %q", rotated.ChainID, old.ChainID)
		}
		portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("POSTed over a peer rotation of the same chain")
			fmt.Fprint(w, tokenAnswer("should-not-be-used", "should-not-be-used", 3600))
		})
		r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
		got, outcome, err := r.Refresh(context.Background(), Why401, old.Handle())
		if err != nil {
			t.Fatal(err)
		}
		if outcome != OutcomeDiskToken || got.AccessToken != "peer-access" {
			t.Fatalf("outcome=%q cred=%q, want disk_token with the peer token", outcome, got.AccessToken)
		}
		if portal.posts.Load() != 0 {
			t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
		}
	})

	t.Run("adopted under the lock", func(t *testing.T) {
		dir := t.TempDir()
		auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
		old, err := Read(auth)
		if err != nil {
			t.Fatal(err)
		}
		portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
			t.Error("POSTed over a peer rotation of the same chain")
			fmt.Fprint(w, tokenAnswer("should-not-be-used", "should-not-be-used", 3600))
		})
		r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)

		started := make(chan struct{})
		readOld := make(chan struct{})
		oldHook := refreshAfterRead
		refreshAfterRead = func() {
			refreshAfterRead = func() {}
			close(readOld)
		}
		t.Cleanup(func() { refreshAfterRead = oldHook })

		peerDone := make(chan struct{})
		go func() {
			_ = WithAuthLock(auth, 2*time.Second, func() error {
				close(started)
				// Wait until Refresh has read the pre-lock credential, so the
				// peer write lands between the two reads deterministically
				// instead of relying on a sleep.
				<-readOld
				if err := Write(auth, Credential{
					AccessToken:  "peer-access",
					RefreshToken: "peer-refresh",
					TokenType:    "Bearer",
					Scope:        "inference:invoke",
					ExpiresAt:    testNow().Add(time.Hour),
					Epoch:        4,
				}); err != nil {
					t.Error(err)
				}
				return nil
			})
			close(peerDone)
		}()

		<-started
		got, outcome, err := r.Refresh(context.Background(), Why401, old.Handle())
		<-peerDone
		if err != nil {
			t.Fatal(err)
		}
		if outcome != OutcomeAdopted || got.AccessToken != "peer-access" || got.ChainID != old.ChainID {
			t.Fatalf("outcome=%q cred=%+v, want the peer's token on the same chain", outcome, got)
		}
		if portal.posts.Load() != 0 {
			t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
		}
	})
}

// Test401WithUnknownChainRefusesAChangedToken: without comparable chain
// markers on both sides a changed access token could be a peer rotation or a
// new login. The retry fails closed: no token, no POST.
func Test401WithUnknownChainRefusesAChangedToken(t *testing.T) {
	sandboxHome(t)
	for _, tc := range []struct {
		name      string
		authority func(t *testing.T, dir string) string
		failed    TokenHandle
	}{
		{
			name: "legacy authority and legacy handle",
			authority: func(t *testing.T, dir string) string {
				if err := writeAuthNoEpoch(t, dir, "disk-access", "old-refresh", testNow().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				return filepath.Join(dir, "auth.json")
			},
			failed: TokenHandle{Token: "expired-access"},
		},
		{
			name: "handle has a chain, legacy authority does not",
			authority: func(t *testing.T, dir string) string {
				if err := writeAuthNoEpoch(t, dir, "disk-access", "old-refresh", testNow().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				return filepath.Join(dir, "auth.json")
			},
			failed: TokenHandle{Token: "expired-access", ChainID: "chain-old"},
		},
		{
			name: "authority has a chain, legacy handle does not",
			authority: func(t *testing.T, dir string) string {
				return writeAuth(t, dir, "disk-access", "old-refresh", testNow().Add(time.Hour), 3)
			},
			failed: TokenHandle{Token: "expired-access"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := tc.authority(t, dir)
			before, err := os.ReadFile(auth)
			if err != nil {
				t.Fatal(err)
			}
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("POSTed when the chain identity was unknown")
				fmt.Fprint(w, tokenAnswer("should-not-be-used", "should-not-be-used", 3600))
			})
			r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
			got, outcome, err := r.Refresh(context.Background(), Why401, tc.failed)
			if !errors.Is(err, ErrChainUnknown) {
				t.Fatalf("err = %v, want ErrChainUnknown", err)
			}
			if outcome != "" || got.AccessToken != "" {
				t.Fatalf("outcome=%q cred=%q, want no outcome or token", outcome, got.AccessToken)
			}
			if portal.posts.Load() != 0 {
				t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
			}
			after, err := os.ReadFile(auth)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatal("a refused unknown-chain 401 changed the authority")
			}
		})
	}
}

// Test401WithUnknownChainSameTokenHealsWithANewChain: a legacy file has no
// marker, but the exact same access token is still on disk, so the 401 is about
// the credential itself and may be refreshed. That refresh mints the chain id
// the next request will carry.
func Test401WithUnknownChainSameTokenHealsWithANewChain(t *testing.T) {
	sandboxHome(t)
	dir := t.TempDir()
	if err := writeAuthNoEpoch(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	auth := filepath.Join(dir, "auth.json")
	legacy, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.ChainID != "" {
		t.Fatalf("legacy fixture chain = %q, want empty", legacy.ChainID)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, tokenAnswer("new-access", "new-refresh", 3600))
	})
	r := testRefresher(auth, filepath.Join(dir, "state"), portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), Why401, legacy.Handle())
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeRefreshed || got.AccessToken != "new-access" {
		t.Fatalf("outcome=%q cred=%q, want a refresh of the same legacy credential", outcome, got.AccessToken)
	}
	if got.ChainID == "" {
		t.Fatal("refreshed credential has no chain id to carry on the retry")
	}
	if portal.posts.Load() != 1 {
		t.Fatalf("POSTs = %d, want 1", portal.posts.Load())
	}
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.ChainID != got.ChainID {
		t.Fatalf("authority chain = %q, want the returned chain %q", disk.ChainID, got.ChainID)
	}
}

// TestRefreshPreservesChainAcrossRotations: one login chain keeps its identity
// through redeem/apply rotations, while tokens and epoch move forward.
func TestRefreshPreservesChainAcrossRotations(t *testing.T) {
	sandboxHome(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", testNow().Add(time.Hour), 3)
	chain := testChainID("old-refresh")
	var posts int
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		posts++
		fmt.Fprint(w, tokenAnswer(fmt.Sprintf("access-%d", posts), fmt.Sprintf("refresh-%d", posts), 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	for i := 1; i <= 2; i++ {
		got, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
		if err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
		if outcome != OutcomeRefreshed || got.AccessToken != fmt.Sprintf("access-%d", i) {
			t.Fatalf("refresh %d: outcome=%q access=%q", i, outcome, got.AccessToken)
		}
		if got.ChainID != chain {
			t.Fatalf("refresh %d: chain = %q, want %q preserved across rotation", i, got.ChainID, chain)
		}
		disk, err := Read(auth)
		if err != nil {
			t.Fatal(err)
		}
		if disk.ChainID != chain || disk.RefreshToken != fmt.Sprintf("refresh-%d", i) {
			t.Fatalf("refresh %d: authority = %+v, want chain %q and rotated refresh token", i, disk, chain)
		}
	}
	if portal.posts.Load() != 2 {
		t.Fatalf("POSTs = %d, want 2", portal.posts.Load())
	}
}

// TestStoreLoginMintsANewChain: every login starts a new chain, even when the
// authority already had one, and the chain is stored atomically with tokens.
func TestStoreLoginMintsANewChain(t *testing.T) {
	sandboxHome(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")

	first, err := StoreLogin(auth, state, Credential{
		AccessToken:  "access-1",
		RefreshToken: "refresh-1",
		ExpiresAt:    testNow().Add(time.Hour),
	}, 0, testNow())
	if err != nil {
		t.Fatal(err)
	}
	if first.ChainID == "" {
		t.Fatal("first login stored no chain id")
	}
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.ChainID != first.ChainID {
		t.Fatalf("stored chain = %q, want the login's chain %q", disk.ChainID, first.ChainID)
	}

	second, err := StoreLogin(auth, state, Credential{
		AccessToken:  "access-2",
		RefreshToken: "refresh-2",
		ExpiresAt:    testNow().Add(time.Hour),
	}, 0, testNow())
	if err != nil {
		t.Fatal(err)
	}
	if second.ChainID == "" || second.ChainID == first.ChainID {
		t.Fatalf("second login chain = %q, want a different non-empty chain than %q", second.ChainID, first.ChainID)
	}
	disk, err = Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.ChainID != second.ChainID || disk.AccessToken != "access-2" {
		t.Fatalf("authority = %+v, want the second login and its chain", disk)
	}
}

// TestLegacyLoginPreservingChainMarkerIsRefused: an older keryx login does
// not know providers.nous.credential_chain, so Write preserves the previous
// chain id while the login advances the epoch and rewrites the witness for its
// new refresh token without a chain id. The upgraded daemon must not accept a
// 401 from the previous login as a same-chain rotation, and a ticker must not
// heal the witness and launder that state before the 401 arrives.
func TestLegacyLoginPreservingChainMarkerIsRefused(t *testing.T) {
	sandboxHome(t)
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")

	stored, err := StoreLogin(auth, state, Credential{
		AccessToken:  "old-access",
		RefreshToken: "old-refresh",
		ExpiresAt:    now.Add(time.Hour),
	}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	oldHandle := stored.Handle()

	// What the older login binary leaves: same credential_chain field (unknown
	// to it, preserved by Write), new tokens, higher epoch, and a witness for
	// the new refresh token with no chain id.
	if err := Write(auth, Credential{
		AccessToken:  "legacy-login-access",
		RefreshToken: "legacy-login-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    now.Add(time.Hour),
		Epoch:        2,
		ChainID:      stored.ChainID,
	}); err != nil {
		t.Fatal(err)
	}
	seedWitness(t, state, highWater{Epoch: 2, Fingerprint: Fingerprint("legacy-login-refresh")})
	beforeAuth, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	beforeWitness := readWitness(t, state)

	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed for a legacy login that kept the old chain marker")
		fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)

	if _, _, err := r.Refresh(context.Background(), Why401, oldHandle); !errors.Is(err, ErrChainUnknown) {
		t.Fatalf("401 after legacy login err = %v, want ErrChainUnknown", err)
	}
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrChainUnknown) {
		t.Fatalf("ticker after legacy login err = %v, want ErrChainUnknown", err)
	} else if fp, ok := RejectedFingerprint(err); !ok || fp != Fingerprint("legacy-login-refresh") {
		t.Fatalf("RejectedFingerprint = %q/%v, want the legacy refresh fingerprint so the ticker suppresses re-POSTs", fp, ok)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
	afterAuth, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterAuth) != string(beforeAuth) {
		t.Fatal("refusing a legacy-writer chain changed the authority")
	}
	if got := readWitness(t, state); got != beforeWitness {
		t.Fatalf("refusing a legacy-writer chain healed the witness: %+v, want %+v", got, beforeWitness)
	}

	// A login from this build mints a new chain and witness; the old 401 is
	// then rejected as a different chain, and refreshes work again.
	replacement, err := StoreLogin(auth, state, Credential{
		AccessToken:  "new-access",
		RefreshToken: "new-refresh",
		ExpiresAt:    now.Add(time.Hour),
	}, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if replacement.ChainID == stored.ChainID {
		t.Fatalf("replacement chain = %q, want a new chain", replacement.ChainID)
	}
	if got := readWitness(t, state); got.ChainID != replacement.ChainID {
		t.Fatalf("witness after login chain = %q, want %q", got.ChainID, replacement.ChainID)
	}
	if _, _, err := r.Refresh(context.Background(), Why401, oldHandle); !errors.Is(err, ErrChainReplaced) {
		t.Fatalf("old 401 after new login err = %v, want ErrChainReplaced", err)
	}
}

// TestPeerRotationOverLegacyWitnessStillRetries: a pre-marker witness for an
// older refresh token is not evidence of a legacy login; a peer rotation that
// changed the refresh token without touching the witness still adopts.
func TestPeerRotationOverLegacyWitnessStillRetries(t *testing.T) {
	sandboxHome(t)
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", now.Add(time.Hour), 1)
	chain := testChainID("old-refresh")
	seedWitness(t, state, highWater{Epoch: 1, Fingerprint: Fingerprint("old-refresh")})
	if err := Write(auth, Credential{
		AccessToken:  "peer-access",
		RefreshToken: "peer-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    now.Add(time.Hour),
		Epoch:        2,
		ChainID:      chain,
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed over a same-chain peer rotation with an older legacy witness")
		fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: chain})
	if err != nil {
		t.Fatal(err)
	}
	if outcome != OutcomeDiskToken || got.AccessToken != "peer-access" {
		t.Fatalf("outcome=%q cred=%q, want disk_token with the peer token", outcome, got.AccessToken)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestReplayRepairDoesNotLaunderLegacyWitness: Replay demands the same chain
// vouch as Refresh, both for the already-applied witness repair and for an
// answered-200 apply. A chainless witness from an older login must stay
// chainless and boot must refuse with ErrChainUnknown rather than repairing or
// applying the journal and letting the pre-login 401 replay under the legacy
// login's token.
func TestReplayRepairDoesNotLaunderLegacyWitness(t *testing.T) {
	sandboxHome(t)
	for _, tc := range []struct {
		name          string
		journalEpoch  int64
		journalBody   string
		wantWitnessFP string
	}{
		{
			name:          "already applied repair",
			journalEpoch:  1,
			journalBody:   tokenAnswer("applied-access", "legacy-refresh", 3600),
			wantWitnessFP: "legacy-refresh",
		},
		{
			name:          "answered 200 apply",
			journalEpoch:  2,
			journalBody:   tokenAnswer("legacy-access-2", "legacy-refresh-2", 3600),
			wantWitnessFP: "legacy-refresh",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := testNow()
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := filepath.Join(dir, "auth.json")

			stored, err := StoreLogin(auth, state, Credential{
				AccessToken:  "old-access",
				RefreshToken: "old-refresh",
				ExpiresAt:    now.Add(time.Hour),
			}, 0, now)
			if err != nil {
				t.Fatal(err)
			}
			oldHandle := stored.Handle()

			// Older login leaves the preserved chain marker, epoch 2 tokens, and
			// a chainless witness for the new refresh token.
			if err := Write(auth, Credential{
				AccessToken:  "legacy-access",
				RefreshToken: "legacy-refresh",
				TokenType:    "Bearer",
				Scope:        "inference:invoke",
				ExpiresAt:    now.Add(time.Hour),
				Epoch:        2,
				ChainID:      stored.ChainID,
			}); err != nil {
				t.Fatal(err)
			}
			seedWitness(t, state, highWater{Epoch: 2, Fingerprint: Fingerprint("legacy-refresh")})
			if err := WriteJournal(JournalPath(state), Journal{
				Phase:              PhaseAnswered,
				Epoch:              tc.journalEpoch,
				SentAt:             now,
				AnsweredAt:         now,
				RefreshFingerprint: Fingerprint("legacy-refresh"),
				Status:             200,
				Body:               tc.journalBody,
			}); err != nil {
				t.Fatal(err)
			}
			beforeAuth, err := os.ReadFile(auth)
			if err != nil {
				t.Fatal(err)
			}

			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("POSTed after Replay laundered the legacy witness")
				fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
			})
			r := testRefresher(auth, state, portal.srv.URL)
			outcome, err := r.Replay()
			if !errors.Is(err, ErrChainUnknown) {
				t.Fatalf("Replay err = %v, want ErrChainUnknown (outcome %q)", err, outcome)
			}
			if fp, ok := RejectedFingerprint(err); !ok || fp != Fingerprint("legacy-refresh") {
				t.Fatalf("Replay RejectedFingerprint = %q/%v, want legacy-refresh fingerprint", fp, ok)
			}
			if outcome != OutcomeNone {
				t.Fatalf("Replay outcome = %q, want none on refusal", outcome)
			}
			if got := readWitness(t, state); got.ChainID != "" || got.Epoch != 2 || got.Fingerprint != Fingerprint("legacy-refresh") {
				t.Fatalf("witness after Replay refusal = %+v, want epoch 2 chainless", got)
			}
			if _, ok, jerr := ReadJournal(JournalPath(state)); jerr != nil || !ok {
				t.Fatalf("journal ok=%v err=%v, want it kept after Replay refusal", ok, jerr)
			}
			afterAuth, err := os.ReadFile(auth)
			if err != nil {
				t.Fatal(err)
			}
			if string(afterAuth) != string(beforeAuth) {
				t.Fatal("Replay refusal changed the authority")
			}

			got, outcome, err := r.Refresh(context.Background(), Why401, oldHandle)
			if !errors.Is(err, ErrChainUnknown) {
				t.Fatalf("401 after Replay refusal err = %v, want ErrChainUnknown", err)
			}
			if fp, ok := RejectedFingerprint(err); !ok || fp != Fingerprint("legacy-refresh") {
				t.Fatalf("RejectedFingerprint = %q/%v, want the legacy refresh fingerprint", fp, ok)
			}
			if outcome != "" || got.AccessToken != "" {
				t.Fatalf("outcome=%q token=%q, want no retry token after Replay refusal", outcome, got.AccessToken)
			}
			if portal.posts.Load() != 0 {
				t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
			}
		})
	}
}

// TestRecordHighWaterHealsChainMarkerAndKeepsHigherEpoch pins the legitimate
// heal path: when an apply supplies a chain id for a same-chain witness that
// predates markers and has a higher epoch, the witness gains the chain id and
// keeps the higher epoch. With healChain false (Replay repair) it changes
// nothing.
func TestRecordHighWaterHealsChainMarkerAndKeepsHigherEpoch(t *testing.T) {
	sandboxHome(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	seedWitness(t, state, highWater{Epoch: 9, Fingerprint: Fingerprint("refresh")})
	r := testRefresher(filepath.Join(dir, "auth.json"), state, "http://127.0.0.1:1")

	if err := r.recordHighWater(Credential{RefreshToken: "refresh", Epoch: 6, ChainID: "chain-x"}, false); err != nil {
		t.Fatal(err)
	}
	if got := readWitness(t, state); got.Epoch != 9 || got.ChainID != "" {
		t.Fatalf("witness after repair-only call = %+v, want epoch 9 and no chain id", got)
	}
	if err := r.recordHighWater(Credential{RefreshToken: "refresh", Epoch: 6, ChainID: "chain-x"}, true); err != nil {
		t.Fatal(err)
	}
	got := readWitness(t, state)
	if got.Epoch != 9 || got.Fingerprint != Fingerprint("refresh") || got.ChainID != "chain-x" {
		t.Fatalf("witness after heal = %+v, want epoch 9, same fingerprint, chain-x", got)
	}

	// A witness already naming a different chain is never overwritten by a
	// heal for another chain, even for the same refresh fingerprint.
	seedWitness(t, state, highWater{Epoch: 9, Fingerprint: Fingerprint("refresh"), ChainID: "chain-y"})
	if err := r.recordHighWater(Credential{RefreshToken: "refresh", Epoch: 6, ChainID: "chain-x"}, true); err != nil {
		t.Fatal(err)
	}
	if got := readWitness(t, state); got.ChainID != "chain-y" || got.Epoch != 9 {
		t.Fatalf("witness after cross-chain heal attempt = %+v, want chain-y epoch 9 unchanged", got)
	}
}

// TestCredentialChainParsing pins the legacy/malformed marker rules: absent is
// an unknown legacy chain that still serves, while a present but malformed
// marker is unknown state and refuses to guess.
func TestCredentialChainParsing(t *testing.T) {
	sandboxHome(t)
	base := `{"providers":{"nous":{"access_token":"a","refresh_token":"r","expires_at":"2026-12-15T21:31:04Z"%s}}}`
	c, err := Read(writeTemp(t, fmt.Sprintf(base, "")))
	if err != nil || c.ChainID != "" {
		t.Fatalf("legacy read = %+v, %v; want empty chain and nil error", c, err)
	}
	c, err = Read(writeTemp(t, fmt.Sprintf(base, `,"credential_chain":"chain-a"`)))
	if err != nil || c.ChainID != "chain-a" {
		t.Fatalf("chain read = %+v, %v; want chain-a", c, err)
	}
	for name, field := range map[string]string{
		"empty":      `,"credential_chain":""`,
		"null":       `,"credential_chain":null`,
		"number":     `,"credential_chain":7`,
		"not string": `,"credential_chain":[]`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Read(writeTemp(t, fmt.Sprintf(base, field))); !errors.Is(err, ErrUnknown) {
				t.Fatalf("err = %v, want ErrUnknown for malformed chain marker", err)
			}
		})
	}
}
