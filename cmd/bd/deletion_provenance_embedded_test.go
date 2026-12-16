//go:build cgo

package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// deletionProvenanceEntry is the JSON shape of one interactions.jsonl line as
// seen by the test (generic map so we assert on reserved + extra fields).
type deletionProvenanceEntry struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Actor     string         `json:"actor"`
	IssueID   string         `json:"issue_id,omitempty"`
	CreatedAt string         `json:"created_at"`
	Extra     map[string]any `json:"extra"`
}

// readProvenanceEntries parses every line of <beadsDir>/interactions.jsonl and
// returns the ones with kind == "deletion".
func readProvenanceEntries(t *testing.T, beadsDir string) []deletionProvenanceEntry {
	t.Helper()
	p := filepath.Join(beadsDir, "interactions.jsonl")
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("open provenance log %s: %v", p, err)
	}
	defer func() { _ = f.Close() }()

	var out []deletionProvenanceEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e deletionProvenanceEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue // skip non-JSON / unrelated lines
		}
		if e.Kind == "deletion" {
			out = append(out, e)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan provenance log: %v", err)
	}
	return out
}

// extraStrings returns Extra[key] as a []string (target_ids), tolerating the
// JSON round-trip through []any.
func extraTargetIDs(t *testing.T, e deletionProvenanceEntry) []string {
	t.Helper()
	raw, ok := e.Extra["target_ids"].([]any)
	if !ok {
		return nil
	}
	ids := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			ids = append(ids, s)
		}
	}
	return ids
}

func provContainsID(ids []string, id string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// TestEmbeddedDeletionProvenanceLogsPurgeAndWispGC is the end-to-end wiring
// test for hq-tq8q: every wisp/bead deletion through `bd purge` and
// `bd mol wisp gc --closed` must append an attributable "deletion" event to the
// durable .beads/interactions.jsonl audit log (wisp rows are dolt_ignore'd, so
// without this there is no record of who deleted them). It asserts actor,
// session, uid, command, reason, target IDs, and the BD_PROVENANCE_ORIGIN
// marker that gt sets when it shells out to `bd purge`.
func TestEmbeddedDeletionProvenanceLogsPurgeAndWispGC(t *testing.T) {
	if os.Getenv("BEADS_TEST_EMBEDDED_DOLT") != "1" {
		t.Skip("set BEADS_TEST_EMBEDDED_DOLT=1 to run embedded dolt integration tests")
	}
	// NOT t.Parallel(): this test uses t.Setenv, which is incompatible with
	// parallel tests.

	bd := buildEmbeddedBD(t)
	dir, beadsDir, _ := bdInit(t, bd, "--prefix", "prov")

	// Attribution env for the bd subprocesses (bdEnv keeps non-BEADS_ vars).
	t.Setenv("BD_ACTOR", "dog/prov-test")
	t.Setenv("OPENCODE_SESSION_ID", "ses_prov_e2e")
	t.Setenv("BD_PROVENANCE_ORIGIN", "gt-done")

	// --- Path 1: bd purge (runPurgeOrPrune -> audit.LogDeletion) ---
	a := bdCreate(t, bd, dir, "purge victim A", "--ephemeral").ID
	b := bdCreate(t, bd, dir, "purge victim B", "--ephemeral").ID
	bdClose(t, bd, dir, a)
	bdClose(t, bd, dir, b)

	if _, err := bdRunWithFlockRetry(t, bd, dir, "purge", "--force"); err != nil {
		t.Fatalf("bd purge --force failed: %v", err)
	}

	entries := readProvenanceEntries(t, beadsDir)
	if len(entries) == 0 {
		t.Fatalf("no deletion provenance entries after bd purge; log should record the deletion (hq-tq8q)")
	}
	var purgeEntry *deletionProvenanceEntry
	for i := range entries {
		if e := entries[i]; e.Extra["command"] == "purge" {
			purgeEntry = &entries[i]
			break
		}
	}
	if purgeEntry == nil {
		t.Fatalf("no deletion entry with command=purge; got %+v", entries)
	}
	if purgeEntry.Actor != "dog/prov-test" {
		t.Errorf("actor = %q, want dog/prov-test", purgeEntry.Actor)
	}
	if got := purgeEntry.Extra["session_id"]; got != "ses_prov_e2e" {
		t.Errorf("session_id = %v, want ses_prov_e2e", got)
	}
	if got := purgeEntry.Extra["origin"]; got != "gt-done" {
		t.Errorf("origin = %v, want gt-done (BD_PROVENANCE_ORIGIN marker)", got)
	}
	if purgeEntry.Extra["actor_uid"] == nil {
		t.Errorf("actor_uid missing from provenance entry")
	}
	if got := purgeEntry.Extra["reason"]; got != "closed ephemeral (wisp) bead purge" {
		t.Errorf("reason = %v, want 'closed ephemeral (wisp) bead purge'", got)
	}
	ids := extraTargetIDs(t, *purgeEntry)
	if !provContainsID(ids, a) || !provContainsID(ids, b) {
		t.Errorf("target_ids = %v, want to contain %s and %s", ids, a, b)
	}
	if got := purgeEntry.Extra["target_count"]; got != float64(len(ids)) {
		t.Errorf("target_count = %v, want %d", got, len(ids))
	}

	// --- Path 2: bd mol wisp gc --closed (runWispPurgeClosed -> deleteBatch) ---
	c := bdCreate(t, bd, dir, "gc victim C", "--ephemeral").ID
	bdClose(t, bd, dir, c)

	if _, err := bdRunWithFlockRetry(t, bd, dir, "mol", "wisp", "gc", "--closed", "--force"); err != nil {
		t.Fatalf("bd mol wisp gc --closed --force failed: %v", err)
	}

	entries = readProvenanceEntries(t, beadsDir)
	var gcEntry *deletionProvenanceEntry
	for i := range entries {
		if e := entries[i]; e.Extra["command"] == "wisp gc --closed" {
			gcEntry = &entries[i]
			break
		}
	}
	if gcEntry == nil {
		t.Fatalf("no deletion entry with command='wisp gc --closed'; got %+v", entries)
	}
	if got := gcEntry.Extra["reason"]; got != "closed-wisp purge" {
		t.Errorf("gc reason = %v, want 'closed-wisp purge'", got)
	}
	ids = extraTargetIDs(t, *gcEntry)
	if !provContainsID(ids, c) {
		t.Errorf("gc target_ids = %v, want to contain %s", ids, c)
	}
	// Single-target deletion is also indexable via issue_id.
	if gcEntry.IssueID != c {
		t.Errorf("gc issue_id = %q, want %q (single-target convenience)", gcEntry.IssueID, c)
	}
}

// TestEmbeddedDeletionProvenanceLogsSingleDelete covers hq-c4y9: a single-issue
// `bd delete <id>` WITHOUT cascade takes the legacy delete path in deleteCmd
// (not deleteBatch, which only handles len>1 || cascade). That path must log
// its own deletion provenance event so every deletion door stays attributable;
// before the fix it was the one door that bypassed LogDeletion. The test also
// pins that the preview (no --force) run records nothing — only real deletes.
func TestEmbeddedDeletionProvenanceLogsSingleDelete(t *testing.T) {
	if os.Getenv("BEADS_TEST_EMBEDDED_DOLT") != "1" {
		t.Skip("set BEADS_TEST_EMBEDDED_DOLT=1 to run embedded dolt integration tests")
	}
	// NOT t.Parallel(): this test uses t.Setenv, which is incompatible with
	// parallel tests.

	bd := buildEmbeddedBD(t)
	dir, beadsDir, _ := bdInit(t, bd, "--prefix", "provd")

	// Attribution env for the bd subprocesses (bdEnv keeps non-BEADS_ vars).
	t.Setenv("BD_ACTOR", "dog/prov-single-test")
	t.Setenv("OPENCODE_SESSION_ID", "ses_prov_single_e2e")
	t.Setenv("BD_PROVENANCE_ORIGIN", "gt-done")

	d := bdCreate(t, bd, dir, "single delete victim").ID

	// Preview run (no --force) must NOT record a deletion event.
	if _, err := bdRunWithFlockRetry(t, bd, dir, "delete", d); err != nil {
		t.Fatalf("bd delete %s (preview) failed: %v", d, err)
	}
	if entries := readProvenanceEntries(t, beadsDir); len(entries) != 0 {
		t.Errorf("preview bd delete recorded %d deletion events; want 0: %+v", len(entries), entries)
	}

	// Real single delete (legacy path: len(issueIDs)==1, no cascade).
	if _, err := bdRunWithFlockRetry(t, bd, dir, "delete", d, "--force"); err != nil {
		t.Fatalf("bd delete %s --force failed: %v", d, err)
	}

	entries := readProvenanceEntries(t, beadsDir)
	var delEntry *deletionProvenanceEntry
	for i := range entries {
		e := entries[i]
		if e.Extra["command"] == "delete" && provContainsID(extraTargetIDs(t, e), d) {
			delEntry = &entries[i]
			break
		}
	}
	if delEntry == nil {
		t.Fatalf("no deletion entry with command=delete for %s after single bd delete; "+
			"legacy single-delete path bypasses LogDeletion (hq-c4y9); got %+v", d, entries)
	}
	if delEntry.Actor != "dog/prov-single-test" {
		t.Errorf("actor = %q, want dog/prov-single-test", delEntry.Actor)
	}
	if got := delEntry.Extra["session_id"]; got != "ses_prov_single_e2e" {
		t.Errorf("session_id = %v, want ses_prov_single_e2e", got)
	}
	if got := delEntry.Extra["origin"]; got != "gt-done" {
		t.Errorf("origin = %v, want gt-done (BD_PROVENANCE_ORIGIN marker)", got)
	}
	if delEntry.Extra["actor_uid"] == nil {
		t.Errorf("actor_uid missing from provenance entry")
	}
	ids := extraTargetIDs(t, *delEntry)
	if len(ids) != 1 || ids[0] != d {
		t.Errorf("target_ids = %v, want exactly [%s]", ids, d)
	}
	if got := delEntry.Extra["target_count"]; got != float64(1) {
		t.Errorf("target_count = %v, want 1", got)
	}
	// Single-target deletion is also indexable via issue_id.
	if delEntry.IssueID != d {
		t.Errorf("issue_id = %q, want %q (single-target convenience)", delEntry.IssueID, d)
	}
}