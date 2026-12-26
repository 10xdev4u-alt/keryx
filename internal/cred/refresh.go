package cred

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Why names the reason a refresh was requested. It changes the decision, not
// the POST: a 401 for a token that another process already replaced must not
// redeem anything, a scheduled refresh of a credential that is not due must
// not either, and a drill needs to rotate on purpose.
type Why string

const (
	WhyTicker Why = "ticker"
	Why401    Why = "401"
	WhyForce  Why = "force"
)

// Outcome says what Refresh did, so a caller can log it without guessing.
type Outcome string

const (
	// OutcomeNone means there was nothing to do: not due, no journal at boot,
	// or the caller's business was already settled.
	OutcomeNone Outcome = "none"
	// OutcomeRefreshed means a POST happened and its answer was applied.
	OutcomeRefreshed Outcome = "refreshed"
	// OutcomeAdopted means a peer rotated the credential while this call waited
	// for the lock. Nothing was POSTed and the disk credential is returned.
	OutcomeAdopted Outcome = "adopted"
	// OutcomeDiskToken means the caller's failed access token is not the one on
	// disk: retry with the disk token and never POST.
	OutcomeDiskToken Outcome = "disk_token"
	// OutcomeAlreadyApplied means an answer the authority already carries was
	// found in a journal. The POST is not repeated and nothing is rewritten.
	OutcomeAlreadyApplied Outcome = "already_applied"
)

var (
	// ErrUnknownOutcome means the refresh may or may not have been received by
	// the portal. The credential may have rotated and only the response had it.
	// Retrying is the one action that can revoke the chain: a human inspects,
	// and the journal says what to look at.
	ErrUnknownOutcome = errors.New("refresh outcome unknown: do not re-post")

	// ErrTerminal means the portal rejected the grant. Only a new sign-in fixes
	// it, and the credentials are kept for forensics.
	ErrTerminal = errors.New("refresh rejected: sign-in required")

	// ErrRetryable means this attempt produced no credential: a failure before
	// the POST (lock, journal, dial, unsendable request), a plain edge challenge,
	// or a non-possibly-spent 4xx rejection. A 5xx or an unrecognised non-2xx
	// from the endpoint wraps ErrPossiblySpent as well, because it may have
	// arrived after the token was consumed; its answered journal stays durable
	// and neither a demand-driven 401 retry nor the ticker re-POSTs that grant.
	ErrRetryable = errors.New("refresh refused temporarily")

	// ErrPossiblySpent means the portal answered a non-2xx after the POST, so the
	// single-use refresh token may already have been consumed even though the
	// answer carried no credential. It wraps ErrRetryable for the caller's exit
	// classification, and the answered journal is kept as durable uncertainty:
	// Refresh, Replay, the serve 401 path and the ticker refuse the same grant
	// without another POST until a new login or peer rotation replaces the
	// refresh token (or the authority's later epoch supersedes the journal).
	ErrPossiblySpent = errors.New("refresh answer did not rule out a spent token")

	// ErrChallenge means the portal answered 428 (or named challenge_required):
	// a browser challenge is required on a path we need. That is a kill
	// criterion in PLAN.md, neither retryable nor a dead grant. The answered
	// journal is kept as the durable CHALLENGE state so status can report it
	// and no later 401 or ticker tick POSTs again until a human acts.
	ErrChallenge = errors.New("refresh stopped: the portal requires a browser challenge")

	// ErrJournalPending means a journal exists for credentials that have not
	// moved since: a POST may have been received and unanswered. A journal
	// whose credential has changed is stale, and is discarded instead.
	ErrJournalPending = errors.New("a refresh journal is present: the previous POST is unresolved")

	// ErrChainReplaced means the authority now carries a credential from a
	// different login chain than the access token whose 401 asked for a retry.
	// Replaying the old request under the new login would execute it as
	// someone else, so no token is returned and nothing is POSTed.
	ErrChainReplaced = errors.New("credential chain replaced by a different login")

	// ErrChainUnknown means the failed token and the authority cannot be shown
	// to share one login chain because one carries no chain marker (a legacy
	// file, or a peer that dropped it) and the token changed. Unlike a missing
	// journal, unknown identity is not permission to adopt: fail closed.
	ErrChainUnknown = errors.New("credential chain identity is unknown")
)

// Defaults from the plan, with one measured correction: Hermes holds auth.lock
// across its own refresh with a 15 s store timeout, so a 10 s wait here would
// exit 5 during a normal Hermes refresh instead of adopting its result.
const (
	defaultLockWait = 30 * time.Second
	// DefaultPostTimeout is the deadline a refresh POST gets when Refresher.Timeout
	// is zero. It is exported so a caller that waits for detached refreshes at
	// shutdown (keryx serve) uses the same bound instead of duplicating it.
	DefaultPostTimeout = 75 * time.Second
	dialTimeout        = 10 * time.Second
	journalBodyCap     = 16 << 10
	maxResponseSize    = 1 << 20

	// refreshMargin is the plan's 10 minute ticker window. The plan also asks
	// for jitter, which exists to break a herd; a herd needs two redeemers of
	// the same token, and this design has exactly one. The gate is flat.
	refreshMargin = 10 * time.Minute
	// tokenFloor is the 120 s floor from the plan: a 401 against a token that
	// still has two minutes left is a disagreement about identity, not about
	// expiry, so retrying with the disk token beats redeeming.
	tokenFloor = 120 * time.Second
)

// Refresher redeems the refresh token at most once per rotation.
//
// One Refresher is per process and is the process's single flight: the mutex
// means fifty concurrent 401s resolve into one POST and forty-nine adopters,
// not fifty redemptions of a single-use token. Without the mutex they would
// contend on the flock, and a waiter whose budget expired during the POST would
// turn a healthy refresh into exit 5.
type Refresher struct {
	AuthPath  string
	StateDir  string
	PortalURL string
	Client    *http.Client
	Now       func() time.Time
	LockWait  time.Duration
	Timeout   time.Duration

	mu sync.Mutex
}

// refreshAfterRead is a test seam for the race between the pre-lock read and
// a peer's write under the lock. Production leaves it a no-op; tests replace it
// to close a handshake without sleeping.
var refreshAfterRead = func() {}

// Refresh renews the credential if, and only if, nobody else already did.
//
// failed is the access-token handle whose 401 triggered this call, or the zero
// handle for a ticker/force refresh. Its chain identity is explicit: a 401 is
// answered only by the same login chain, never by a credential a login replaced
// while the request was in flight. The order of the checks is the design:
//
//  1. under the lock, re-read the authority — the file is the coordination point;
//  2. a 401 whose failed handle belongs to another chain, or cannot be shown to
//     share a chain, is refused before any journal or POST;
//  3. a lower epoch than one already applied means a restore, and a restore
//     re-arms a spent token: refuse;
//  4. the witness must vouch for the authority's chain marker; a legacy writer
//     that preserved the marker without writing it to the witness refuses here;
//  5. a journal whose credential has not moved forbids the POST; a journal for
//     a credential that has moved on (a re-login, a peer's rotation) is stale
//     and is discarded, because otherwise one failed attempt latches the daemon
//     out of refreshing forever;
//  6. if the refresh token differs from the one seen before the lock, a peer
//     rotated it: adopt;
//  7. a ticker call for a credential that is not due returns without a POST;
//  8. a 401 for a token that is not the one on disk retries with the disk token;
//  9. otherwise, and only otherwise, POST once.
//
// Lock contention with another process is ErrLocked, which the command maps to
// exit 5: a second owner is a stop, never a retry.
func (r *Refresher) Refresh(ctx context.Context, why Why, failed TokenHandle) (Credential, Outcome, error) {
	if err := r.validate(); err != nil {
		return Credential{}, OutcomeNone, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	before, err := Read(r.AuthPath)
	if err != nil {
		return Credential{}, OutcomeNone, err
	}
	refreshAfterRead()

	var (
		out     Credential
		outcome Outcome
	)
	err = WithAuthLock(r.AuthPath, r.lockWait(), func() error {
		disk, err := Read(r.AuthPath)
		if err != nil {
			return err
		}
		// A 401 admitted under one login must not be replayed under another.
		// This runs before journal resolution: an answered journal for the new
		// chain would otherwise apply and return its token for the old request.
		if err := checkFailedChain(why, failed, disk); err != nil {
			return err
		}
		if err := r.refuseRestore(disk); err != nil {
			return err
		}
		if err := r.verifyChainWitness(disk); err != nil {
			return bindGrant(err, disk)
		}
		// A terminal refusal is durable: do not resolve journals or POST for a
		// grant the portal already rejected until a new login replaces it.
		if err := CheckQuarantine(disk, r.StateDir); err != nil {
			return bindGrant(err, disk)
		}

		// A journal is resolved before anything else: applying its answer is
		// the one path that completes a refresh without a second POST.
		resolved, resolvedOutcome, handled, err := r.resolveJournalLocked(disk, false)
		if resolved.AccessToken != "" {
			out = resolved
		}
		if err != nil {
			return bindGrant(err, disk)
		}
		if handled {
			out, outcome = resolved, resolvedOutcome
			return nil
		}

		if disk.RefreshToken != before.RefreshToken || disk.AccessToken != before.AccessToken {
			out, outcome = disk, OutcomeAdopted
			return nil
		}
		if why == Why401 && failed.Token != "" &&
			disk.AccessToken != failed.Token && r.freshEnough(disk, tokenFloor) {
			out, outcome = disk, OutcomeDiskToken
			return nil
		}
		if why == WhyTicker && !r.due(disk) {
			out, outcome = disk, OutcomeNone
			return nil
		}

		next, err := r.redeem(ctx, disk)
		if err != nil {
			if next.AccessToken != "" {
				out = next
			}
			return bindGrant(err, disk)
		}
		out, outcome = next, OutcomeRefreshed
		return nil
	})
	if err != nil {
		return out, "", err
	}
	return out, outcome, nil
}

// checkFailedChain enforces that a 401 retry stays within the login chain the
// refused token came from. Two known chain ids must match. A missing marker on
// either side (a legacy file or a peer that dropped it) proves nothing about a
// changed token, so it is refused rather than guessed; the one exception is the
// exact same access token on a legacy file, which is the same credential and
// whose refresh heals the marker.
func checkFailedChain(why Why, failed TokenHandle, disk Credential) error {
	if why != Why401 || failed.Token == "" {
		return nil
	}
	if failed.ChainID != "" && disk.ChainID != "" {
		if failed.ChainID != disk.ChainID {
			return fmt.Errorf("%w: the failed token came from another login chain than the authority", ErrChainReplaced)
		}
		return nil
	}
	if failed.ChainID == "" && disk.ChainID == "" && failed.Token == disk.AccessToken {
		return nil
	}
	return fmt.Errorf("%w: the authority carries a different access token without a comparable chain marker", ErrChainUnknown)
}

// verifyChainWitness closes the mixed-version hole in the chain marker: an
// older keryx login preserves providers.nous.credential_chain because it does
// not know the field, advances the epoch, and rewrites the witness for its new
// refresh token without a chain id. The authority still carries the previous
// chain id, so without this check a 401 from the previous login would look
// same-chain and retry under the new grant. A peer rotation after such a login
// does not touch the witness either, so fingerprint inequality alone proves
// nothing: when the authority carries a chain id and a witness exists, the
// witness must name the same chain. The single exception is a validated
// partial apply: a chainless witness at the journal's epoch, with an answered
// 200 journal carrying the authority's chain id at epoch-1, may be repaired by
// resolveJournalLocked. That journal field is written only by this build, so an
// older writer's markerless witness is still refused.
func (r *Refresher) verifyChainWitness(c Credential) error {
	if c.ChainID == "" {
		return nil
	}
	hw, hasWitness, err := r.readWitness()
	if err != nil {
		return err
	}
	if !hasWitness {
		return nil
	}
	j, journalOK, journalErr := ReadJournal(r.journalPath())
	if journalErr != nil {
		journalOK = false
	}
	if chainWitnessVouches(c, hw, true, j, journalOK) {
		return nil
	}
	return fmt.Errorf("%w: the authority chain marker is not vouched by the witness (a pre-chain or different writer touched this credential); run keryx login with this build", ErrChainUnknown)
}

// chainWitnessVouches is the one pure rule Refresh, Replay and the read-only
// status snapshot share: a chain marker is vouched when the authority has none,
// no witness exists yet, the witness names the same chain, or the single
// validated journal-repair shape below matches. Status must not call a state
// healthy that Refresh would refuse.
func chainWitnessVouches(c Credential, hw highWater, hasWitness bool, j Journal, hasJournal bool) bool {
	if c.ChainID == "" || !hasWitness {
		return true
	}
	if hw.ChainID == c.ChainID {
		return true
	}
	return hw.ChainID == "" && journalVouchesLegacyRepair(c, hw, j, hasJournal)
}

// journalVouchesLegacyRepair recognizes the one chainless-witness state this
// build can repair without a new login: an authority whose chain id was minted
// and written by a redeem at epoch+1, while the witness write failed and the
// answered 200 journal at the previous epoch carries the same chain id and
// refresh token. An older writer never writes credential_chain into the
// journal, so the old-login/old-refresh states stay refused.
func journalVouchesLegacyRepair(c Credential, hw highWater, j Journal, hasJournal bool) bool {
	if !hasJournal {
		return false
	}
	if j.Phase != PhaseAnswered || j.Status != http.StatusOK || j.ChainID == "" {
		return false
	}
	if j.ChainID != c.ChainID {
		return false
	}
	fp := Fingerprint(c.RefreshToken)
	if j.RefreshFingerprint != fp || hw.Fingerprint != fp {
		return false
	}
	return hw.Epoch == j.Epoch && c.EpochSet && c.Epoch == j.Epoch+1
}

// Replay resolves a journal left by a crash at boot. It never POSTs.
//
// It takes the lock because applying and unlinking is a read-modify-write of the
// same state a live Hermes process also mutates: without it the write can land
// after a peer's, or the unlink can remove the only record of an applied answer.
func (r *Refresher) Replay() (Outcome, error) {
	if err := r.validateStore(); err != nil {
		return OutcomeNone, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	var outcome = OutcomeNone
	err := WithAuthLock(r.AuthPath, r.lockWait(), func() error {
		disk, err := Read(r.AuthPath)
		if err != nil {
			return err
		}
		if err := r.refuseRestore(disk); err != nil {
			return err
		}
		// The same vouch Refresh demands: a witness that cannot name the
		// authority's chain must not be repaired or healed into one here.
		// Boot refuses (exit 2) rather than applying a legacy binary's journal
		// onto a chainless witness.
		if err := r.verifyChainWitness(disk); err != nil {
			return bindGrant(err, disk)
		}
		// A quarantine that names this grant means the portal already rejected
		// it: boot refuses (exit 2) until a login replaces the chain. An
		// unreadable quarantine refuses for the same reason.
		if err := CheckQuarantine(disk, r.StateDir); err != nil {
			return err
		}
		_, resolvedOutcome, handled, err := r.resolveJournalLocked(disk, true)
		if err != nil {
			return err
		}
		if handled {
			outcome = resolvedOutcome
		}
		return nil
	})
	return outcome, err
}

// journalChainMatchesAuthority reports whether a journal can belong to the
// authority's login chain. Two present chain ids must match. When either side
// predates chain markers the epoch and fingerprint rules decide, and
// repairWitnessForSupersededJournal refuses to create a chainless witness for
// a chain-carrying authority: a legacy journal may repair an existing witness
// but must never leave a new witness that the next reader would reject.
func journalChainMatchesAuthority(disk Credential, j Journal) bool {
	if j.ChainID != "" && disk.ChainID != "" {
		return j.ChainID == disk.ChainID
	}
	return true
}

// authoritySupersedesJournal reports whether the authority has moved to a
// later epoch on the journal's chain. A journal from another chain is stale,
// not superseded, and must not drive a witness repair or report an applied
// answer for the current chain.
func authoritySupersedesJournal(disk Credential, j Journal) bool {
	return disk.EpochSet && j.Epoch < disk.Epoch && journalChainMatchesAuthority(disk, j)
}

// repairWitnessForSupersededJournal advances the witness to the authority
// before retiring a journal the authority already moved past. A rotating 200
// answer replaces the refresh token (and a superseded rejection or sent POST
// can be the last record before a later rotation), so the authority's
// fingerprint no longer matches the journal's pre-refresh fingerprint; repairing
// from the authority is what keeps a restored .bak refused when the witness
// write after the authority rename failed. A failed repair keeps the journal
// for a later replay. Only a journal that names the authority's chain may add
// a chain marker; legacy journals never launder a chainless witness into a
// chain voucher.
func (r *Refresher) repairWitnessForSupersededJournal(disk Credential, j Journal) error {
	healChain := j.ChainID != "" && disk.ChainID != "" && j.ChainID == disk.ChainID
	// A journal that does not name the authority's chain may not create a
	// witness from nothing for a chain-carrying authority: the next Replay or
	// Refresh would see a chainless witness with no journal left to validate it
	// and refuse ErrChainUnknown forever. Leaving the witness absent keeps the
	// grant recoverable for the next apply, exactly as it was before this
	// superseded journal arrived.
	if !healChain && disk.ChainID != "" {
		_, hasWitness, err := r.readWitness()
		if err != nil {
			return fmt.Errorf("repair witness before retiring superseded journal: %w", err)
		}
		if !hasWitness {
			return nil
		}
	}
	if err := r.recordHighWater(disk, healChain); err != nil {
		return fmt.Errorf("repair witness before retiring superseded journal: %w", err)
	}
	return nil
}

// resolveJournalLocked consumes a journal that belongs to the credential on
// disk. It returns handled=false when there is no journal, or when the journal
// describes a credential that no longer exists — in which case it removes the
// stale file and the caller continues as if there had been none.
//
// A journal for the current credential is authoritative:
//
//   - sent: the POST may have been received. Report unknown and keep the file,
//     because deleting it is exactly the "re-post and revoke" mistake;
//   - answered, non-200: classify. A terminal refusal records quarantine and
//     removes the journal; a challenge (428 / challenge_required) keeps the
//     answered journal as the durable CHALLENGE state; a possibly-spent answer
//     (endpoint 5xx or unrecognised non-2xx) keeps the answered journal as
//     durable uncertainty and refuses without a POST; other rejections remove
//     the file so they do not outlive the sign-in that fixed them;
//   - answered, 200: apply at most once. If the authority already carries the
//     answer's epoch, the write happened before a crash and only the unlink was
//     lost.
func (r *Refresher) resolveJournalLocked(disk Credential, atBoot bool) (Credential, Outcome, bool, error) {
	path := r.journalPath()
	j, ok, err := ReadJournal(path)
	if err != nil || !ok {
		return Credential{}, "", false, err
	}

	if j.Phase == PhaseSent {
		// A later authority epoch on the journal's chain proves this POST was
		// superseded: an accepted refresh advances the epoch. With a rotating
		// answer the authority's fingerprint differs from the journal's
		// pre-refresh fingerprint, so the epoch check has to come before the
		// fingerprint-mismatch discard. Advance the witness first: the sent
		// journal is the only record that the authority moved past it.
		if authoritySupersedesJournal(disk, j) {
			if err := r.repairWitnessForSupersededJournal(disk, j); err != nil {
				return Credential{}, "", false, err
			}
			return Credential{}, "", false, RemoveJournal(path)
		}
		if Fingerprint(disk.RefreshToken) != j.RefreshFingerprint {
			// A re-login replaced the credential after the unanswered POST; the
			// journal describes a session that no longer exists.
			return Credential{}, "", false, RemoveJournal(path)
		}
		if disk.EpochSet && disk.Epoch < j.Epoch {
			return Credential{}, "", false, fmt.Errorf(
				"%w: the authority carries epoch %d but the POST was made at epoch %d; a backup or snapshot was restored",
				ErrEpochRegressed, disk.Epoch, j.Epoch)
		}
		// The same refresh token at a later epoch: a newer answer was applied after
		// this sent journal was written and did not rotate the refresh token, so
		// the journal is obsolete. Discard rather than latch.
		if disk.EpochSet && disk.Epoch > j.Epoch {
			return Credential{}, "", false, RemoveJournal(path)
		}
		// Whether the POST is still in flight or was lost with a crashed
		// process, the token on disk may already be spent. Keep the file: it is
		// the only reason the next attempt does not re-post.
		if atBoot {
			return disk, "", false, fmt.Errorf(
				"%w: a refresh was sent at %s and never answered; the token on disk may be spent",
				ErrUnknownOutcome, j.SentAt.UTC().Format(time.RFC3339))
		}
		return disk, "", false, fmt.Errorf(
			"%w: sent %s, still unanswered; a re-post could redeem the token twice",
			ErrJournalPending, j.SentAt.UTC().Format(time.RFC3339))
	}

	// An answered journal records the PRE-refresh fingerprint. A rotating
	// answer replaces the refresh token, so the authority's fingerprint no
	// longer matches the journal even though the authority has moved past it.
	// Decide supersession from the epoch first, on the same chain, and repair
	// the witness before retiring the journal for every status: a superseded
	// rejection (possibly-spent 5xx or a challenge) is as much the last record
	// of the witness epoch as a 200 is, and a crash or failed recordHighWater
	// between the authority rename and the witness write would otherwise lose
	// the .bak restore guard. A journal from another chain is stale, not
	// superseded. Only a 200 one epoch ahead that names the active chain is the
	// answer the authority carries; everything else is history and Refresh
	// continues.
	if authoritySupersedesJournal(disk, j) {
		if err := r.repairWitnessForSupersededJournal(disk, j); err != nil {
			return Credential{}, "", false, err
		}
		if err := RemoveJournal(path); err != nil {
			return Credential{}, "", false, err
		}
		// Exactly one epoch ahead is the answer the authority carries, but only
		// a 200 journal that names the active chain proves it belongs to this
		// grant; a chainless legacy journal is repaired and retired as history
		// and must not stop a Refresh that is otherwise due.
		if j.Status == http.StatusOK && disk.Epoch == j.Epoch+1 && j.ChainID != "" && disk.ChainID == j.ChainID {
			return disk, OutcomeAlreadyApplied, true, nil
		}
		return Credential{}, OutcomeNone, false, nil
	}

	// An answered journal never outranks a newer authority. A different refresh
	// token at the same epoch (or from another chain) means a re-login or a
	// peer rotation, and this file describes a session that no longer exists.
	if Fingerprint(disk.RefreshToken) != j.RefreshFingerprint {
		return Credential{}, "", false, RemoveJournal(path)
	}
	// A journal that names another chain than the chain-carrying authority is
	// stale even if its fingerprint happens to match: it cannot be this grant's
	// applied answer, and must not reach the already-applied branch or drive a
	// witness repair.
	if disk.EpochSet && disk.Epoch < j.Epoch {
		return Credential{}, "", false, fmt.Errorf(
			"%w: the authority carries epoch %d but the journal is for epoch %d; a backup or snapshot was restored",
			ErrEpochRegressed, disk.Epoch, j.Epoch)
	}
	// The same credential, at the answer's epoch or beyond: the answer was
	// already written, and only the unlink was lost. Written as j.Epoch <
	// disk.Epoch because the equivalent j.Epoch+1 overflows to a negative and
	// would call an unapplied answer "already applied".
	if j.Epoch < disk.Epoch {
		// A journal that names another chain than the chain-carrying authority
		// is stale even if its fingerprint happens to match: it cannot be this
		// grant's applied answer, and must not reach the already-applied
		// branch or drive a witness repair. An equal-epoch journal from another
		// chain stays in the apply path below, which refuses ErrChainUnknown
		// and keeps the file as evidence.
		if j.ChainID != "" && disk.ChainID != "" && j.ChainID != disk.ChainID {
			return Credential{}, "", false, RemoveJournal(path)
		}
		// The authority already carries the answer, but its witness write may
		// have failed after the authority was renamed (recordHighWater runs
		// after Write). Repair the witness before retiring the journal; if the
		// repair fails, keep the record so a later replay can finish it. Only a
		// journal that names the authority's chain may add a chain marker;
		// legacy journals repair the epoch without laundering a chainless
		// witness into a chain voucher.
		if err := r.repairWitnessForSupersededJournal(disk, j); err != nil {
			return Credential{}, "", false, err
		}
		if err := RemoveJournal(path); err != nil {
			return Credential{}, "", false, err
		}
		if j.Status == http.StatusOK {
			return disk, OutcomeAlreadyApplied, true, nil
		}
		return Credential{}, OutcomeNone, true, nil
	}

	if j.Status != http.StatusOK {
		classification := terminalOrRetryable(j.Status, j.Mitigated, []byte(j.Body))
		if errors.Is(classification, ErrChallenge) {
			// Keep the answered 428 journal: it is the durable CHALLENGE state
			// status reports and it blocks further POSTs until a human acts.
			return Credential{}, "", false, classification
		}
		if errors.Is(classification, ErrPossiblySpent) {
			// Keep the answered journal as durable uncertainty: the POST may
			// have spent the token, so a later Refresh or Replay refuses this
			// grant without another POST until a new login or peer rotation
			// replaces the refresh token (or a later authority epoch
			// supersedes the journal). It is not terminal, so no quarantine.
			return Credential{}, "", false, classification
		}
		if errors.Is(classification, ErrTerminal) {
			if qerr := r.recordQuarantine(disk); qerr != nil {
				// Keep the answered journal: it is the only durable record of
				// the terminal answer until the quarantine can be written.
				return Credential{}, "", false, errors.Join(classification, qerr)
			}
		}
		if err := RemoveJournal(path); err != nil {
			return Credential{}, "", false, err
		}
		return Credential{}, "", true, classification
	}

	answeredAt := j.AnsweredAt
	if answeredAt.IsZero() {
		answeredAt = r.now()
	}
	base := disk
	if j.ChainID != "" {
		if disk.ChainID != "" && j.ChainID != disk.ChainID {
			return Credential{}, "", false, fmt.Errorf("%w: the journal names another login chain than the authority", ErrChainUnknown)
		}
		base.ChainID = j.ChainID
	}
	next, err := parseTokenResponse([]byte(j.Body), base, answeredAt)
	if err != nil {
		return Credential{}, "", false, err
	}
	if j.Epoch >= math.MaxInt64 {
		// A hand-edited journal. Applying would wrap the epoch, and the file is
		// the evidence of what was attempted, so it is kept and the caller told.
		return Credential{}, "", false, fmt.Errorf("%w: the journal is at epoch %d", ErrEpochExhausted, j.Epoch)
	}
	next.Epoch = j.Epoch + 1
	if err := Write(r.AuthPath, next); err != nil {
		return Credential{}, "", false, err
	}
	if err := r.recordHighWater(next, true); err != nil {
		return Credential{}, "", false, err
	}
	if err := RemoveJournal(path); err != nil {
		return Credential{}, "", false, err
	}
	return next, OutcomeRefreshed, true, nil
}

// redeem performs the one POST, with the sent journal durable before the request
// leaves and the answer durable before it is interpreted.
func (r *Refresher) redeem(ctx context.Context, c Credential) (Credential, error) {
	if c.Epoch >= math.MaxInt64 {
		// The answer would carry epoch+1, which wraps: posting would spend a
		// single-use token whose result could not be written. Refuse locally,
		// before the journal, so nothing leaves this process.
		return Credential{}, fmt.Errorf("%w: the credential is at epoch %d", ErrEpochExhausted, c.Epoch)
	}
	// Mint the chain id before the answer journal exists when this legacy
	// authority has none yet: the journal carries it so a partial apply (the
	// authority write succeeds, the witness write fails) can be validated and
	// repaired later without trusting a markerless witness.
	chainID := c.ChainID
	if chainID == "" {
		id, err := newChainID()
		if err != nil {
			return Credential{}, fmt.Errorf("generate credential chain id: %w", err)
		}
		chainID = id
	}
	drillPause(PauseBeforeSentJournal, r.journalPath())
	if err := WriteJournal(r.journalPath(), Journal{
		Phase:              PhaseSent,
		Epoch:              c.Epoch,
		SentAt:             r.now(),
		RefreshFingerprint: Fingerprint(c.RefreshToken),
		ChainID:            chainID,
	}); err != nil {
		// Nothing was POSTed and nothing can have rotated, so this is a plain
		// retry, not an unknown outcome. If the rename itself landed, the next
		// call sees the journal and refuses to POST, which is the safe side.
		return Credential{}, fmt.Errorf("%w: journal sent: %v", ErrRetryable, err)
	}
	drillPause(PauseAfterSentJournal, r.journalPath())

	status, header, body, err := r.post(ctx, c.RefreshToken)
	if err != nil {
		if !definitelyNotSent(err) {
			// A deadline, a reset, or a cancelled context all leave the POST
			// possibly received. The journal stays "sent" on purpose.
			return Credential{}, fmt.Errorf("%w: %v", ErrUnknownOutcome, err)
		}
		// The request never left this process: nothing can have rotated, so the
		// record must not latch the next attempt.
		_ = RemoveJournal(r.journalPath())
		return Credential{}, fmt.Errorf("%w: %v", ErrRetryable, err)
	}

	answeredAt := r.now()
	answer := Journal{
		Phase:              PhaseAnswered,
		Epoch:              c.Epoch,
		SentAt:             answeredAt,
		RefreshFingerprint: Fingerprint(c.RefreshToken),
		AnsweredAt:         answeredAt,
		Status:             status,
		Body:               clipStatus(status, string(body)),
		Mitigated:          header.Get("x-vercel-mitigated"),
		ChainID:            chainID,
	}
	journalErr := WriteJournal(r.journalPath(), answer)
	if status == http.StatusOK && journalErr == nil {
		// The answer is durable and the authority is not: this is the instant a
		// boot replays from. A paused non-200 would find nothing, because the
		// journal is unlinked immediately below.
		drillPause(PauseAfterAnsweredJournal, r.journalPath())
	}

	if status != http.StatusOK {
		classification := terminalOrRetryable(status, answer.Mitigated, body)
		removeJournal := true
		if errors.Is(classification, ErrChallenge) {
			// Keep the answered 428 journal: it is the durable CHALLENGE state
			// status reports and it blocks another POST until a human acts.
			removeJournal = false
		}
		if errors.Is(classification, ErrPossiblySpent) {
			// Keep the answered journal: a 5xx or unrecognised non-2xx after
			// the POST may have spent the single-use token, so the record is
			// the durable uncertainty. A later Refresh or Replay refuses the
			// same grant without another POST until a new login or peer
			// rotation replaces the refresh token.
			removeJournal = false
		}
		if errors.Is(classification, ErrTerminal) {
			if qerr := r.recordQuarantine(c); qerr != nil {
				// Keep the answered journal: it is the only durable record of
				// the terminal answer until the quarantine can be written.
				removeJournal = false
				classification = errors.Join(classification, qerr)
			}
		}
		if removeJournal {
			if err := RemoveJournal(r.journalPath()); err != nil && journalErr == nil {
				journalErr = err
			}
		}
		// Classification outranks the journal's fate: the caller needs to know
		// whether to sign in again. Only the classification leaves here; the
		// portal's body and headers are never echoed.
		return Credential{}, classification
	}

	// A 200 is applied from memory even if its journal is not durable: the
	// answer is the only copy of the rotated token, and we are holding it.
	applyBase := c
	applyBase.ChainID = chainID
	next, perr := parseTokenResponse(body, applyBase, answeredAt)
	if perr != nil {
		return Credential{}, perr
	}
	next.Epoch = c.Epoch + 1
	if err := Write(r.AuthPath, next); err != nil {
		return next, fmt.Errorf("%w: the answer could not be written: %v", ErrUnknownOutcome, err)
	}
	if err := r.recordHighWater(next, true); err != nil {
		return next, fmt.Errorf("%w: applied, high-water epoch not written: %v", ErrUnknownOutcome, err)
	}
	if journalErr != nil {
		// Applied. The journal is redundant now, and the authority is durable.
		return next, nil
	}
	// A failure to unlink is harmless: a later replay sees the authority at
	// epoch+1 and discards the journal instead of applying it twice.
	_ = RemoveJournal(r.journalPath())
	return next, nil
}

// post sends the refresh request. The refresh token travels in the
// x-nous-refresh-token header, not the form (auth_nous.py:623-626); putting it in
// the form is a contract change against a live portal, not a style choice.
func (r *Refresher) post(ctx context.Context, refreshToken string) (int, http.Header, []byte, error) {
	client := r.Client
	if client == nil {
		client = NewPortalClient()
	}
	tctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()

	form := url.Values{
		"grant_type": {"refresh_token"},
		"client_id":  {"hermes-cli"},
	}
	req, err := http.NewRequestWithContext(tctx, http.MethodPost,
		strings.TrimRight(r.PortalURL, "/")+"/api/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-nous-refresh-token", refreshToken)

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read answer: %w", err)
	}
	return resp.StatusCode, resp.Header, body, nil
}

// definitelyNotSent reports the errors that prove the request never reached the
// portal: a malformed URL, a dial failure, a refused connection, or a failed
// proxy tunnel. Only those qualify. A reset, EOF, or timeout on an established
// connection is an error with Op "read" or "write": the portal may have received
// the POST and rotated the token, and calling that "not sent" would re-post it.
func definitelyNotSent(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial" || opErr.Op == "proxyconnect"
	}
	return strings.Contains(err.Error(), "build request")
}

// JournalPath is where the refresh journal lives for one state directory. The
// drill commands read the same path the daemon writes: a literal repeated in a
// second file is a rename away from silently reading nothing.
func JournalPath(stateDir string) string {
	return filepath.Join(stateDir, "refresh-inflight.json")
}

func (r *Refresher) journalPath() string {
	return JournalPath(r.StateDir)
}

func (r *Refresher) validate() error {
	if err := r.validateStore(); err != nil {
		return err
	}
	if r.PortalURL == "" {
		return errors.New("cred: no portal URL")
	}
	return nil
}

// validateStore is validate minus the portal. Replay only reads the journal and
// applies it, so it has nothing to POST to and does not need a portal URL — the
// drill's boot path is the caller that relies on this.
func (r *Refresher) validateStore() error {
	if r.AuthPath == "" {
		return errors.New("cred: no authority path")
	}
	if r.StateDir == "" {
		// A journal written into the current directory is a journal nobody will
		// find and a re-POST nobody will prevent.
		return errors.New("cred: no state directory for the refresh journal")
	}
	return nil
}

func (r *Refresher) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return DefaultPostTimeout
}

func (r *Refresher) lockWait() time.Duration {
	if r.LockWait > 0 {
		return r.LockWait
	}
	return defaultLockWait
}

func (r *Refresher) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// due reports whether a scheduled refresh is worth a rotation. The plan's rule
// is a 10 minute window before expiry, matching status's EXPIRING boundary.
func (r *Refresher) due(c Credential) bool {
	return c.ExpiresAt.Sub(r.now()) < refreshMargin
}

// freshEnough reports whether a credential has more than floor left. A 401
// against such a token is a disagreement about identity, not about expiry.
func (r *Refresher) freshEnough(c Credential, floor time.Duration) bool {
	return c.ExpiresAt.Sub(r.now()) > floor
}

// NewPortalClient is the client for the portal: bounded connect, bounded total
// (by the caller's context), no redirects, and identity encoding.
func NewPortalClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   dialTimeout,
			ResponseHeaderTimeout: dialTimeout + 5*time.Second,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// A redirect on a token exchange is either a portal change or
			// something in the middle. Following it would send the refresh
			// token somewhere we did not choose.
			return http.ErrUseLastResponse
		},
	}
}

// NewDrillClient is the portal client for a drill: the same bounds and the same
// no-redirect rule, but no proxy. A drill's portal is on this machine, and
// http.ProxyFromEnvironment exempts only the literal "localhost" and loopback
// IPs, not the other local spellings the drill accepts ("0.0.0.0", "LOCALHOST.")
// — so an exported HTTP_PROXY would otherwise send the refresh token to it.
func NewDrillClient() *http.Client {
	c := NewPortalClient()
	tr := c.Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	c.Transport = tr
	return c
}

// Fingerprint is what the journal records instead of the token: enough to tell
// two tokens apart in a log or a forensic read, not enough to redeem one.
func Fingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:8])
}

// clipStatus bounds what the journal keeps of a body, except for a 200: that
// body is credential material a replay must be able to parse, and a truncated
// one is worse than none.
func clipStatus(status int, body string) string {
	if status == http.StatusOK {
		return body
	}
	if len(body) <= journalBodyCap {
		return body
	}
	return body[:journalBodyCap]
}

// terminalOrRetryable classifies a non-200 answer with Hermes's rules
// (auth_nous.py:633-690), because the cost of each mistake is asymmetric: a
// wrong "terminal" makes a human sign in and spend a grant, a wrong "retryable"
// leaves the daemon serving until the next attempt.
//
// It is pure: no I/O, logging, network or clock. ReadStatus calls it from the
// read-only snapshot surface, and that scan cannot see inside this file, so
// keep the classifier free of side effects.
func terminalOrRetryable(status int, mitigated string, body []byte) error {
	if status >= 500 {
		return fmt.Errorf("%w: portal answered %d: %w", ErrRetryable, status, ErrPossiblySpent)
	}
	// The portal sits behind an edge that challenges non-browser clients. That
	// is the edge, not the grant, so credentials are kept and the answer is
	// retryable, not a challenge: a 428 carrying this header spent nothing. A
	// replay has no header to read, so the value is journaled with the answer.
	if mitigated != "" && (status == http.StatusForbidden || status == http.StatusPreconditionRequired || status == http.StatusTooManyRequests) {
		return fmt.Errorf("%w: the edge challenged the refresh (status %d)", ErrRetryable, status)
	}
	if status == http.StatusPreconditionRequired {
		return fmt.Errorf("%w: the portal answered 428", ErrChallenge)
	}

	var payload struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &payload)
	code := payload.Error
	if code == "" && (status == 401 || status == 403) {
		// The token endpoint rejected the refresh token without naming a code.
		code = "invalid_grant"
	}
	// Nothing from the body reaches an error string verbatim: these strings are
	// logged by the caller, and the plan forbids logging a response body. The
	// code is echoed only from a closed set, and the description is read for the
	// reuse hint and then dropped.
	if code == "challenge_required" {
		return fmt.Errorf("%w: the portal named challenge_required", ErrChallenge)
	}
	switch {
	case code == "invalid_grant", code == "invalid_token", code == "refresh_token_reused":
		return fmt.Errorf("%w: the portal rejected the grant (%s)", ErrTerminal, portalCode(code))
	case strings.Contains(strings.ToLower(payload.Description), "reuse"):
		return fmt.Errorf("%w: the portal named the rejection as token reuse", ErrTerminal)
	default:
		return fmt.Errorf("%w: status %d, %s: %w", ErrRetryable, status, portalCode(code), ErrPossiblySpent)
	}
}

// JournalPossiblySpent reports whether j is an answered non-200 journal whose
// answer did not rule out a spent token. Such a journal is the durable
// possibly-spent state: redeem and resolveJournalLocked keep it, Refresh and
// Replay refuse the same grant with no POST while it remains, and serve's
// expired-token check refuses it as an unknown outcome. A journal for another
// refresh token, or one a later authority epoch superseded, is discarded by
// resolveJournalLocked before this classification matters.
//
// It is pure, like terminalOrRetryable, so the read-only status and serve
// checks can share the exact classification without side effects.
func JournalPossiblySpent(j Journal) bool {
	if j.Phase != PhaseAnswered || j.Status == 0 || j.Status == http.StatusOK {
		return false
	}
	return errors.Is(terminalOrRetryable(j.Status, j.Mitigated, []byte(j.Body)), ErrPossiblySpent)
}

// grantError attaches the refresh-token fingerprint a terminal or possibly
// spent refusal was about. Its message and errors.Is behaviour are unchanged.
type grantError struct {
	fingerprint string
	err         error
}

func (e *grantError) Error() string { return e.err.Error() }
func (e *grantError) Unwrap() error { return e.err }

// bindGrant wraps a refusal that names a grant with the fingerprint of the
// credential the refresher actually judged, read under auth.lock.
func bindGrant(err error, disk Credential) error {
	if errors.Is(err, ErrTerminal) || errors.Is(err, ErrPossiblySpent) || errors.Is(err, ErrChainUnknown) || errors.Is(err, ErrChainReplaced) {
		return &grantError{fingerprint: Fingerprint(disk.RefreshToken), err: err}
	}
	return err
}

// RejectedFingerprint returns the refresh-token fingerprint of the grant a
// refresh error refused or may have spent. Callers that suppress re-POSTing a
// grant (the serve ticker) bind the suppression to this value, not to whatever
// happens to be on disk after the lock has been released.
func RejectedFingerprint(err error) (string, bool) {
	var ge *grantError
	if errors.As(err, &ge) {
		return ge.fingerprint, true
	}
	return "", false
}

// portalCode maps the portal's error field onto a closed set. It exists because
// that field is untrusted text and its only safe use is a classification.
func portalCode(code string) string {
	switch code {
	case "invalid_grant", "invalid_token", "refresh_token_reused", "invalid_request",
		"invalid_client", "server_error", "temporarily_unavailable":
		return code
	case "":
		return "no error code"
	default:
		return "an unrecognised error code"
	}
}

// parseTokenResponse turns a 200 body into the credential to write.
//
// A 200 without access_token is unknown, not retryable: the portal rotated
// something and the answer did not carry it, so the next action is a human, not
// another POST.
//
// It is pure: no I/O, logging, network, clock or writes. ReadStatus validates
// an unapplied 200 journal with it, so keep it side-effect free.
func parseTokenResponse(body []byte, current Credential, now time.Time) (Credential, error) {
	var raw struct {
		AccessToken  string          `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		TokenType    string          `json:"token_type"`
		Scope        string          `json:"scope"`
		ExpiresIn    json.RawMessage `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return Credential{}, fmt.Errorf("%w: answer is not JSON: %v", ErrUnknownOutcome, err)
	}
	if raw.AccessToken == "" {
		return Credential{}, fmt.Errorf("%w: answer carried no access_token", ErrUnknownOutcome)
	}

	expiresAt := expiryOf(raw.AccessToken, raw.ExpiresIn, current, now)
	ttl := int64(expiresAt.Sub(now).Seconds())
	if ttl < 0 {
		ttl = 0
	}
	next := Credential{
		AccessToken:  raw.AccessToken,
		RefreshToken: current.RefreshToken,
		TokenType:    current.TokenType,
		Scope:        current.Scope,
		ExpiresAt:    expiresAt,
		ObtainedAt:   now,
		ExpiresIn:    ttl,
		Epoch:        current.Epoch,
		EpochSet:     true,
		ChainID:      current.ChainID,
	}
	if next.ChainID == "" {
		// A legacy file had no chain marker. The first keryx rotation mints one
		// so the next request and its 401 can prove they share this chain.
		id, err := newChainID()
		if err != nil {
			return Credential{}, fmt.Errorf("generate credential chain id: %w", err)
		}
		next.ChainID = id
	}
	if raw.RefreshToken != "" {
		next.RefreshToken = raw.RefreshToken
	}
	if raw.TokenType != "" {
		next.TokenType = raw.TokenType
	}
	if raw.Scope != "" {
		next.Scope = raw.Scope
	}
	return next, nil
}

// expiryOf picks the expiry the way Hermes does: the access token's own exp
// claim first (auth_nous.py:313-323), because a missing or zero expires_in must
// not turn a fresh credential into an already-expired one; then expires_in; then
// whatever the authority already said.
func expiryOf(accessToken string, expiresIn json.RawMessage, current Credential, now time.Time) time.Time {
	if exp, ok := jwtExpiry(accessToken); ok {
		return exp
	}
	if ttl := coerceTTL(expiresIn); ttl > 0 {
		return now.Add(time.Duration(ttl) * time.Second)
	}
	if !current.ExpiresAt.IsZero() {
		return current.ExpiresAt
	}
	return now
}

// jwtExpiry reads exp from the access token without verifying it. Verification
// is the portal's job; this is only a clock.
func jwtExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0).UTC(), true
}

// coerceTTL accepts a number or a numeric string: the portal has sent both, and
// expires_in is the one field where the wrong type must not turn a good answer
// into a zero-lifetime credential. Missing or unparseable means zero, which is
// what Hermes writes too (_coerce_ttl_seconds, auth.py:1777-1781).
func coerceTTL(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		if v, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
			if v < 0 {
				return 0
			}
			return v
		}
		if f, err := strconv.ParseFloat(n.String(), 64); err == nil && f > 0 {
			return int64(f)
		}
		return 0
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil && v > 0 {
			return v
		}
	}
	return 0
}
