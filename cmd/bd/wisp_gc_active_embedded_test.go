//go:build cgo

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestEmbeddedWispGCProtectsActiveWisps is the regression test for GH#4394 /
// hq-mbdx: `bd mol wisp gc --age` deleted active (blocked/in-progress/hooked)
// molecule steps. is_blocked is derived state and a recompute deliberately does
// NOT bump updated_at, so a step that has been waiting (blocked) longer than
// --age looks stale and was reclaimed mid-execution, self-destructing the
// molecule. The hq-mbdx incident: a currently-HOOKED deacon patrol wisp was
// swept by `bd mol wisp gc --age 1h --force`, clearing the hook and breaking
// 'gt patrol report'. Active wisps must never be reclaimed by age, no matter
// how old their updated_at is.
func TestEmbeddedWispGCProtectsActiveWisps(t *testing.T) {
	if os.Getenv("BEADS_TEST_EMBEDDED_DOLT") != "1" {
		t.Skip("set BEADS_TEST_EMBEDDED_DOLT=1 to run embedded dolt integration tests")
	}
	t.Parallel()

	bd := buildEmbeddedBD(t)
	dir, _, _ := bdInit(t, bd, "--prefix", "gc")

	// Custom statuses participate on the same footing as built-ins, by
	// category. "reviewing" is wip (protected); "triaging" is active, which
	// behaves like plain open and stays reclaimable — that pair also guards
	// against the predicate degenerating into "protect everything".
	if _, err := bdRunWithFlockRetry(t, bd, dir, "config", "set", "status.custom", "reviewing:wip,triaging:active"); err != nil {
		t.Fatalf("bd config set status.custom failed: %v", err)
	}

	// Genuinely abandoned: an idle open ephemeral wisp. Must be reclaimed.
	// Created first because the age predicate compares against a
	// database-written updated_at, so the most recently touched bead can
	// briefly look not-yet-stale.
	idle := bdCreate(t, bd, dir, "idle wisp", "--ephemeral").ID

	// A custom status in the active category behaves like plain open.
	customActive := bdCreate(t, bd, dir, "custom active step", "--ephemeral").ID
	bdUpdate(t, bd, dir, customActive, "--status", "triaging")

	// Active molecule: parent step (the blocker) + child step blocked on it.
	// The child is is_blocked=1 and must be protected.
	parent := bdCreate(t, bd, dir, "parent step", "--ephemeral").ID
	blocked := bdCreate(t, bd, dir, "blocked step", "--ephemeral").ID
	bdDepAdd(t, bd, dir, blocked, parent)

	// In-progress step must also be protected.
	inProgress := bdCreate(t, bd, dir, "running step", "--ephemeral").ID
	bdUpdate(t, bd, dir, inProgress, "--status", "in_progress")

	// Hooked step must be protected: this is the hq-mbdx incident shape, a
	// currently-hooked agent patrol wisp reclaimed by age GC.
	hooked := bdCreate(t, bd, dir, "hooked patrol wisp", "--ephemeral").ID
	bdUpdate(t, bd, dir, hooked, "--status", "hooked")

	// Frozen-category statuses are work deliberately put on ice; reclaiming
	// something a user explicitly deferred defeats the point of deferring it.
	deferred := bdCreate(t, bd, dir, "deferred step", "--ephemeral").ID
	bdUpdate(t, bd, dir, deferred, "--status", "deferred")
	pinned := bdCreate(t, bd, dir, "pinned step", "--ephemeral").ID
	bdUpdate(t, bd, dir, pinned, "--status", "pinned")

	// A custom status in the wip category is protected like a built-in one.
	customWIP := bdCreate(t, bd, dir, "custom wip step", "--ephemeral").ID
	bdUpdate(t, bd, dir, customWIP, "--status", "reviewing")

	// --age 0s makes every wisp above old enough to reclaim. Any positive
	// --age can leave the most recently touched one reading as too young,
	// because updated_at is stored at whole-second precision. Protection is
	// checked before age, so only the genuinely abandoned ones should be
	// reclaimed.
	out, err := bdRunWithFlockRetry(t, bd, dir, "mol", "wisp", "gc", "--age", "0s", "--dry-run", "--json")
	if err != nil {
		t.Fatalf("bd mol wisp gc --age 0s --dry-run --json failed: %v\n%s", err, out)
	}

	var res struct {
		CleanedIDs []string `json:"cleaned_ids"`
	}
	start := strings.Index(string(out), "{")
	if start < 0 {
		t.Fatalf("gc --json produced no JSON object\nraw:\n%s", out)
	}
	if err := json.NewDecoder(strings.NewReader(string(out)[start:])).Decode(&res); err != nil {
		t.Fatalf("parse gc --json output: %v\nraw:\n%s", err, out)
	}
	candidates := make(map[string]bool, len(res.CleanedIDs))
	for _, id := range res.CleanedIDs {
		candidates[id] = true
	}

	if !candidates[idle] {
		t.Errorf("idle open wisp %s should be a GC candidate, got candidates=%v", idle, res.CleanedIDs)
	}
	if candidates[hooked] {
		t.Errorf("hooked wisp %s must NOT be reclaimed by age (hq-mbdx/GH#4394); candidates=%v", hooked, res.CleanedIDs)
	}
	if candidates[blocked] {
		t.Errorf("blocked wisp %s must NOT be reclaimed by age (GH#4394); candidates=%v", blocked, res.CleanedIDs)
	}
	if candidates[inProgress] {
		t.Errorf("in-progress wisp %s must NOT be reclaimed by age (GH#4394); candidates=%v", inProgress, res.CleanedIDs)
	}
	for _, tc := range []struct {
		id   string
		what string
	}{
		{deferred, "deferred"},
		{pinned, "pinned-status"},
		{customWIP, "custom wip-category"},
	} {
		if candidates[tc.id] {
			t.Errorf("%s wisp %s must NOT be reclaimed by age; candidates=%v", tc.what, tc.id, res.CleanedIDs)
		}
	}
	if !candidates[customActive] {
		t.Errorf("custom active-category wisp %s should stay a GC candidate (guard must not over-protect), got candidates=%v", customActive, res.CleanedIDs)
	}
}
