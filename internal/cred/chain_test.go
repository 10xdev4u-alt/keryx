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

// TestRedeemJournalsCarryChainID: a redeem mints the chain id before writing the
// sent journal and records it in both sent and answered journals, so the
// validated partial-apply repair has a chain field that older writers never
// wrote.
func TestRedeemJournalsCarryChainID(t *testing.T) {
	sandboxHome(t)
	now := testNow()

	t.Run("sent and answered success", func(t *testing.T) {
		dir := t.TempDir()
		if err := writeAuthNoEpoch(t, dir, "old-access", "old-refresh", now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		auth := filepath.Join(dir, "auth.json")
		state := filepath.Join(dir, "state")
		var sent Journal
		portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
			j, ok, err := ReadJournal(JournalPath(state))
			if err != nil || !ok || j.Phase != PhaseSent {
				t.Errorf("sent journal = %+v ok=%v err=%v", j, ok, err)
			}
			sent = j
			fmt.Fprint(w, tokenAnswer("new-access", "old-refresh", 3600))
		})
		r := testRefresher(auth, state, portal.srv.URL)
		got, outcome, err := r.Refresh(context.Background(), WhyForce, TokenHandle{})
		if err != nil || outcome != OutcomeRefreshed {
			t.Fatalf("Refresh = %+v, %q, %v; want refreshed", got, outcome, err)
		}
		if sent.ChainID == "" || sent.ChainID != got.ChainID {
			t.Fatalf("sent journal chain = %q, refreshed chain = %q; want the same non-empty chain", sent.ChainID, got.ChainID)
		}
		if hw := readWitness(t, state); hw.ChainID != got.ChainID {
			t.Fatalf("witness chain = %q, want %q", hw.ChainID, got.ChainID)
		}
	})

	t.Run("answered journal kept on parse failure", func(t *testing.T) {
		dir := t.TempDir()
		if err := writeAuthNoEpoch(t, dir, "old-access", "old-refresh", now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		auth := filepath.Join(dir, "auth.json")
		state := filepath.Join(dir, "state")
		portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{}`)
		})
		r := testRefresher(auth, state, portal.srv.URL)
		if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrUnknownOutcome) {
			t.Fatalf("err = %v, want ErrUnknownOutcome", err)
		}
		j, ok, err := ReadJournal(JournalPath(state))
		if err != nil || !ok || j.Phase != PhaseAnswered || j.ChainID == "" {
			t.Fatalf("journal = %+v ok=%v err=%v, want answered with a minted chain id", j, ok, err)
		}
	})
}

// TestJournalRepairRequiresExactPartialApplyShape: the validated repair is
// narrow. A chainless witness at the wrong epoch, or an authority that is not
// exactly one epoch past the journal, must refuse with ErrChainUnknown rather
// than repair or apply.
func TestJournalRepairRequiresExactPartialApplyShape(t *testing.T) {
	sandboxHome(t)
	now := testNow()
	const chain = "chain-partial-shape"
	for name, tc := range map[string]struct {
		witnessEpoch   int64
		authorityEpoch int64
		journalEpoch   int64
	}{
		"witness older than journal": {witnessEpoch: 2, authorityEpoch: 4, journalEpoch: 3},
		"authority not journal+1":    {witnessEpoch: 3, authorityEpoch: 5, journalEpoch: 3},
		"authority equals journal":   {witnessEpoch: 3, authorityEpoch: 3, journalEpoch: 3},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := filepath.Join(dir, "auth.json")
			doc := fmt.Sprintf(`{
  "version": 3,
  "active_provider": "nous",
  "providers": {"nous": {
    "access_token": "new-access",
    "refresh_token": "legacy-refresh",
    "token_type": "Bearer",
    "scope": "inference:invoke",
    "expires_at": %q,
    "credential_epoch": %d,
    "credential_chain": %q
  }}
}`, now.Add(time.Hour).UTC().Format(time.RFC3339), tc.authorityEpoch, chain)
			if err := os.WriteFile(auth, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			seedWitness(t, state, highWater{Epoch: tc.witnessEpoch, Fingerprint: Fingerprint("legacy-refresh")})
			if err := WriteJournal(JournalPath(state), Journal{
				Phase:              PhaseAnswered,
				Epoch:              tc.journalEpoch,
				SentAt:             now,
				AnsweredAt:         now,
				RefreshFingerprint: Fingerprint("legacy-refresh"),
				Status:             200,
				Body:               tokenAnswer("new-access", "", 3600),
				ChainID:            chain,
			}); err != nil {
				t.Fatal(err)
			}
			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("POSTed in a non-repairable partial-apply shape")
			})
			r := testRefresher(auth, state, portal.srv.URL)
			if _, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); !errors.Is(err, ErrChainUnknown) {
				t.Fatalf("Refresh err = %v, want ErrChainUnknown", err)
			}
			if outcome, err := r.Replay(); !errors.Is(err, ErrChainUnknown) || outcome != OutcomeNone {
				t.Fatalf("Replay = %q, %v; want none/ErrChainUnknown", outcome, err)
			}
			if portal.posts.Load() != 0 {
				t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
			}
			if _, ok, err := ReadJournal(JournalPath(state)); !ok || err != nil {
				t.Fatalf("journal ok=%v err=%v, want kept after refusal", ok, err)
			}
			if hw := readWitness(t, state); hw.Epoch != tc.witnessEpoch || hw.ChainID != "" {
				t.Fatalf("witness = %+v, want epoch %d chainless untouched", hw, tc.witnessEpoch)
			}
		})
	}
}

// TestJournalRepairRejectsMismatchedChain: the validated partial-apply repair
// requires the journal's chain id to equal the authority's. A chainless witness
// beside a journal naming another chain is refused, not treated as evidence.
func TestJournalRepairRejectsMismatchedChain(t *testing.T) {
	sandboxHome(t)
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := filepath.Join(dir, "auth.json")
	chain := "chain-authority"
	doc := fmt.Sprintf(`{
  "version": 3,
  "active_provider": "nous",
  "providers": {"nous": {
    "access_token": "new-access",
    "refresh_token": "legacy-refresh",
    "token_type": "Bearer",
    "scope": "inference:invoke",
    "expires_at": %q,
    "credential_epoch": 4,
    "credential_chain": %q
  }}
}`, now.Add(time.Hour).UTC().Format(time.RFC3339), chain)
	if err := os.WriteFile(auth, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("legacy-refresh")})
	if err := WriteJournal(JournalPath(state), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             now,
		AnsweredAt:         now,
		RefreshFingerprint: Fingerprint("legacy-refresh"),
		Status:             200,
		Body:               tokenAnswer("new-access", "", 3600),
		ChainID:            "chain-journal-other",
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed on a mismatched journal chain")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{}); !errors.Is(err, ErrChainUnknown) {
		t.Fatalf("Refresh err = %v, want ErrChainUnknown", err)
	}
	if outcome, err := r.Replay(); !errors.Is(err, ErrChainUnknown) || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none/ErrChainUnknown", outcome, err)
	}
	if hw := readWitness(t, state); hw.Epoch != 3 || hw.ChainID != "" {
		t.Fatalf("witness = %+v, want epoch 3 chainless untouched", hw)
	}
	if _, ok, err := ReadJournal(JournalPath(state)); !ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want kept", ok, err)
	}
}

// TestJournalNamingAnotherChainCannotApply: a journal whose fingerprint matches
// the authority but whose chain id names a different login must not be applied
// even when the witness vouches for the authority's chain; applying it would
// silently rewrite the authority's chain marker.
func TestJournalNamingAnotherChainCannotApply(t *testing.T) {
	sandboxHome(t)
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", now.Add(time.Hour), 3)
	chain := testChainID("old-refresh")
	seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("old-refresh"), ChainID: chain})
	if err := WriteJournal(JournalPath(state), Journal{
		Phase:              PhaseAnswered,
		Epoch:              3,
		SentAt:             now,
		AnsweredAt:         now,
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             200,
		Body:               tokenAnswer("new-access", "old-refresh", 3600),
		ChainID:            "chain-other-login",
	}); err != nil {
		t.Fatal(err)
	}
	beforeAuth, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed instead of refusing a mismatched journal chain")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	if _, _, err := r.Refresh(context.Background(), WhyForce, TokenHandle{}); !errors.Is(err, ErrChainUnknown) {
		t.Fatalf("Refresh err = %v, want ErrChainUnknown", err)
	}
	if outcome, err := r.Replay(); !errors.Is(err, ErrChainUnknown) || outcome != OutcomeNone {
		t.Fatalf("Replay = %q, %v; want none/ErrChainUnknown", outcome, err)
	}
	afterAuth, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterAuth) != string(beforeAuth) {
		t.Fatal("a journal naming another chain rewrote the authority")
	}
	if hw := readWitness(t, state); hw.ChainID != chain || hw.Epoch != 3 {
		t.Fatalf("witness = %+v, want chain %q epoch 3 untouched", hw, chain)
	}
	if _, ok, err := ReadJournal(JournalPath(state)); !ok || err != nil {
		t.Fatalf("journal ok=%v err=%v, want kept", ok, err)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestLegacyJournalApplyKeepsJournalChain: a legacy authority (no marker)
// applying a journal that carries credential_chain must adopt that chain id in
// both the authority and the witness rather than minting a fresh one, so a
// later partial-apply repair can still validate.
func TestLegacyJournalApplyKeepsJournalChain(t *testing.T) {
	sandboxHome(t)
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := writeAuthNoEpoch(t, dir, "old-access", "old-refresh", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	auth := filepath.Join(dir, "auth.json")
	const chain = "chain-from-journal"
	if err := WriteJournal(JournalPath(state), Journal{
		Phase:              PhaseAnswered,
		Epoch:              0,
		SentAt:             now,
		AnsweredAt:         now,
		RefreshFingerprint: Fingerprint("old-refresh"),
		Status:             200,
		Body:               tokenAnswer("new-access", "old-refresh", 3600),
		ChainID:            chain,
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed instead of replaying the journal")
	})
	r := testRefresher(auth, state, portal.srv.URL)
	outcome, err := r.Replay()
	if err != nil || outcome != OutcomeRefreshed {
		t.Fatalf("Replay = %q, %v; want refreshed", outcome, err)
	}
	disk, err := Read(auth)
	if err != nil {
		t.Fatal(err)
	}
	if disk.ChainID != chain || disk.AccessToken != "new-access" {
		t.Fatalf("authority = %+v, want chain %q and new access token", disk, chain)
	}
	if hw := readWitness(t, state); hw.ChainID != chain {
		t.Fatalf("witness chain = %q, want %q", hw.ChainID, chain)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestPeerRotationOverLegacyWitnessIsRefused: fingerprint inequality is not
// proof of the failed login's chain. An older login preserves the marker and
// leaves a chainless witness for its new refresh token; a peer rotation of that
// replacement grant leaves the chainless witness naming the old fingerprint.
// Treating that as pre-marker evidence would accept an old 401 as same-chain,
// so it must stay ErrChainUnknown with no retry and no POST.
func TestPeerRotationOverLegacyWitnessIsRefused(t *testing.T) {
	sandboxHome(t)
	now := testNow()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	auth := writeAuth(t, dir, "old-access", "old-refresh", now.Add(time.Hour), 1)
	chain := testChainID("old-refresh")
	seedWitness(t, state, highWater{Epoch: 2, Fingerprint: Fingerprint("legacy-refresh")})
	if err := Write(auth, Credential{
		AccessToken:  "peer-access",
		RefreshToken: "peer-refresh",
		TokenType:    "Bearer",
		Scope:        "inference:invoke",
		ExpiresAt:    now.Add(time.Hour),
		Epoch:        3,
		ChainID:      chain,
	}); err != nil {
		t.Fatal(err)
	}
	portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("POSTed over the legacy-login peer-rotation state")
		fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
	})
	r := testRefresher(auth, state, portal.srv.URL)
	got, outcome, err := r.Refresh(context.Background(), Why401, TokenHandle{Token: "old-access", ChainID: chain})
	if !errors.Is(err, ErrChainUnknown) {
		t.Fatalf("err = %v, want ErrChainUnknown (got %q %+v)", err, outcome, got)
	}
	if outcome != "" || got.AccessToken != "" {
		t.Fatalf("outcome=%q cred=%q, want no token for the legacy peer-rotation state", outcome, got.AccessToken)
	}
	if portal.posts.Load() != 0 {
		t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
	}
}

// TestPartialLegacyRefreshJournalRepair: a current redeem mints a chain id for
// a legacy authority and writes it into the answered journal before applying.
// If the authority write succeeds at epoch+1 but the witness write fails, the
// chainless witness at the journal's epoch and the journal's matching chain id
// validate a repair: Refresh (and Replay) retire the journal and stamp the
// witness with the authority's chain without another POST. A legacy journal
// without the field is not accepted as evidence.
//
// Only the non-rotating shape is auto-repaired: the witness and journal
// fingerprints must match the authority's. A rotated answer (authority carry
// a new refresh token while the witness/journal still name the old one) stays
// ErrChainUnknown until keryx login.
func TestPartialLegacyRefreshJournalRepair(t *testing.T) {
	for _, via := range []string{"refresh", "replay"} {
		t.Run(via, func(t *testing.T) {
			sandboxHome(t)
			now := testNow()
			dir := t.TempDir()
			state := filepath.Join(dir, "state")
			auth := filepath.Join(dir, "auth.json")
			chain := "chain-partial-apply"

			// The state after a legacy authority was upgraded at epoch 3 -> 4:
			// authority carries the minted chain, the witness write failed at
			// epoch 3 with the unchanged refresh token, and the answered 200
			// journal (with credential_chain) remains.
			body := tokenAnswer("new-access", "", 3600)
			if err := WriteJournal(JournalPath(state), Journal{
				Phase:              PhaseAnswered,
				Epoch:              3,
				SentAt:             now.Add(-time.Minute),
				AnsweredAt:         now.Add(-time.Minute),
				RefreshFingerprint: Fingerprint("legacy-refresh"),
				Status:             200,
				Body:               body,
				ChainID:            chain,
			}); err != nil {
				t.Fatal(err)
			}
			authDoc := fmt.Sprintf(`{
  "version": 3,
  "active_provider": "nous",
  "providers": {"nous": {
    "access_token": "new-access",
    "refresh_token": "legacy-refresh",
    "token_type": "Bearer",
    "scope": "inference:invoke",
    "expires_at": %q,
    "credential_epoch": 4,
    "credential_chain": %q
  }}
}`, now.Add(time.Hour).UTC().Format(time.RFC3339), chain)
			if err := os.WriteFile(auth, []byte(authDoc), 0o600); err != nil {
				t.Fatal(err)
			}
			seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("legacy-refresh")})

			portal := newPortal(t, func(w http.ResponseWriter, r *http.Request) {
				t.Error("POSTed instead of repairing the partial legacy refresh")
				fmt.Fprint(w, tokenAnswer("should-not-exist", "should-not-exist", 3600))
			})
			r := testRefresher(auth, state, portal.srv.URL)
			if via == "refresh" {
				got, outcome, err := r.Refresh(context.Background(), WhyTicker, TokenHandle{})
				if err != nil {
					t.Fatalf("Refresh: %v", err)
				}
				if outcome != OutcomeAlreadyApplied || got.AccessToken != "new-access" || got.ChainID != chain {
					t.Fatalf("outcome=%q cred=%+v, want already_applied with the authority chain", outcome, got)
				}
			} else {
				outcome, err := r.Replay()
				if err != nil || outcome != OutcomeAlreadyApplied {
					t.Fatalf("Replay = %q, %v; want already_applied", outcome, err)
				}
			}
			if portal.posts.Load() != 0 {
				t.Fatalf("POSTs = %d, want 0", portal.posts.Load())
			}
			if _, ok, err := ReadJournal(JournalPath(state)); ok || err != nil {
				t.Fatalf("journal ok=%v err=%v, want retired after repair", ok, err)
			}
			hw := readWitness(t, state)
			if hw.Epoch != 4 || hw.Fingerprint != Fingerprint("legacy-refresh") || hw.ChainID != chain {
				t.Fatalf("witness = %+v, want epoch 4, same fingerprint, chain %q", hw, chain)
			}
		})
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

	// A repair-only write advances the epoch for a chainless witness without
	// adding the authority's chain marker.
	seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("refresh")})
	if err := r.recordHighWater(Credential{RefreshToken: "refresh", Epoch: 4, ChainID: "chain-x"}, false); err != nil {
		t.Fatal(err)
	}
	if got := readWitness(t, state); got.Epoch != 4 || got.ChainID != "" || got.Fingerprint != Fingerprint("refresh") {
		t.Fatalf("witness after repair-only advance = %+v, want epoch 4 chainless", got)
	}

	// With no witness at all, a repair-only write still stays chainless.
	freshState := filepath.Join(dir, "fresh-state")
	if err := os.MkdirAll(freshState, 0o700); err != nil {
		t.Fatal(err)
	}
	fresh := testRefresher(filepath.Join(dir, "fresh-auth.json"), freshState, "http://127.0.0.1:1")
	if err := fresh.recordHighWater(Credential{RefreshToken: "fresh", Epoch: 1, ChainID: "chain-x"}, false); err != nil {
		t.Fatal(err)
	}
	if got := readWitness(t, freshState); got.Epoch != 1 || got.ChainID != "" || got.Fingerprint != Fingerprint("fresh") {
		t.Fatalf("fresh witness after repair-only write = %+v, want epoch 1 chainless", got)
	}

	// Repair preserves an existing witness chain id even when the authority
	// carries a different one; it never replaces one chain marker with another.
	seedWitness(t, state, highWater{Epoch: 3, Fingerprint: Fingerprint("refresh"), ChainID: "chain-y"})
	if err := r.recordHighWater(Credential{RefreshToken: "refresh", Epoch: 4, ChainID: "chain-x"}, false); err != nil {
		t.Fatal(err)
	}
	if got := readWitness(t, state); got.Epoch != 4 || got.ChainID != "chain-y" {
		t.Fatalf("witness after repair-only advance with chain = %+v, want epoch 4 chain-y preserved", got)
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
