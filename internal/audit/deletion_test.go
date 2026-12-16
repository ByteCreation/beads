package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// setupBeadsDir creates a temp .beads dir with metadata.json (so FindBeadsDir
// accepts it) and points BEADS_DIR at it. Returns the .beads path.
func setupBeadsDir(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	beadsDir := filepath.Join(tmp, ".beads")
	if err := os.MkdirAll(beadsDir, 0750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	metadataPath := filepath.Join(beadsDir, "metadata.json")
	if err := os.WriteFile(metadataPath, []byte(`{"backend":"dolt"}`), 0644); err != nil {
		t.Fatalf("write metadata.json: %v", err)
	}
	t.Setenv("BEADS_DIR", beadsDir)
	return beadsDir
}

// readLastDeletion parses the last line of interactions.jsonl into a generic
// map so tests can assert on reserved + extra fields without depending on the
// Entry struct's JSON shape.
func readLastLine(t *testing.T, beadsDir string) map[string]any {
	t.Helper()
	p := filepath.Join(beadsDir, FileName)
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("open interactions log: %v", err)
	}
	defer func() { _ = f.Close() }()

	var last []byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		last = sc.Bytes()
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if last == nil {
		t.Fatalf("interactions log is empty")
	}
	var m map[string]any
	if err := json.Unmarshal(last, &m); err != nil {
		t.Fatalf("unmarshal last line %q: %v", string(last), err)
	}
	return m
}

func TestLogDeletion_WritesFullAttributionEvent(t *testing.T) {
	beadsDir := setupBeadsDir(t)
	t.Setenv("BEADS_ACTOR", "deacon/dogs/bravo")
	t.Setenv("OPENCODE_SESSION_ID", "ses_test123")
	t.Setenv("BD_PROVENANCE_ORIGIN", "gt-done")
	// Ensure the deprecated fallback and unrelated session vars do not win.
	t.Setenv("BD_ACTOR", "should-not-be-used")
	t.Setenv("CLAUDE_SESSION_ID", "should-not-be-used")

	LogDeletion("wisp gc", []string{"hq-wisp-aaa", "hq-wisp-bbb"}, "age-based abandoned-wisp GC", nil)

	m := readLastLine(t, beadsDir)
	if m["kind"] != DeletionKind {
		t.Fatalf("kind = %v, want %q", m["kind"], DeletionKind)
	}
	if m["actor"] != "deacon/dogs/bravo" {
		t.Fatalf("actor = %v, want deacon/dogs/bravo (BEADS_ACTOR precedence)", m["actor"])
	}
	if m["id"] == nil || m["id"] == "" {
		t.Fatalf("expected generated id")
	}
	if m["created_at"] == nil || m["created_at"] == "" {
		t.Fatalf("expected created_at timestamp")
	}

	extra, ok := m["extra"].(map[string]any)
	if !ok {
		t.Fatalf("extra missing or wrong type: %T", m["extra"])
	}
	if extra["command"] != "wisp gc" {
		t.Fatalf("extra.command = %v, want 'wisp gc'", extra["command"])
	}
	if extra["reason"] != "age-based abandoned-wisp GC" {
		t.Fatalf("extra.reason = %v", extra["reason"])
	}
	if extra["origin"] != "gt-done" {
		t.Fatalf("extra.origin = %v, want gt-done", extra["origin"])
	}
	if extra["session_id"] != "ses_test123" {
		t.Fatalf("extra.session_id = %v, want ses_test123 (OPENCODE precedence)", extra["session_id"])
	}
	if extra["actor_uid"] == nil {
		t.Fatalf("extra.actor_uid missing")
	}
	// actor_uid should equal the real numeric uid.
	if got, want := extra["actor_uid"], float64(os.Getuid()); got != want {
		t.Fatalf("extra.actor_uid = %v, want %v", got, want)
	}
	ids, ok := extra["target_ids"].([]any)
	if !ok || len(ids) != 2 {
		t.Fatalf("extra.target_ids = %v, want 2 ids", extra["target_ids"])
	}
	if ids[0] != "hq-wisp-aaa" || ids[1] != "hq-wisp-bbb" {
		t.Fatalf("extra.target_ids = %v", ids)
	}
	if extra["target_count"] != float64(2) {
		t.Fatalf("extra.target_count = %v, want 2", extra["target_count"])
	}
	// Multi-target deletion should NOT set IssueID.
	if _, has := m["issue_id"]; has {
		t.Fatalf("issue_id should be omitted for multi-target deletion, got %v", m["issue_id"])
	}
}

func TestLogDeletion_ReservedFieldsWinOverCallerExtras(t *testing.T) {
	beadsDir := setupBeadsDir(t)
	t.Setenv("BD_ACTOR", "dog/bravo") // BEADS_ACTOR unset -> BD_ACTOR fallback

	extra := map[string]any{
		"command":    "clobbered",
		"target_ids": "clobbered",
		"reason":     "clobbered",
		"custom":     "kept",
	}
	LogDeletion("purge", []string{"ga-wisp-xyz"}, "closed-wisp purge", extra)

	m := readLastLine(t, beadsDir)
	if m["actor"] != "dog/bravo" {
		t.Fatalf("actor = %v, want dog/bravo (BD_ACTOR fallback)", m["actor"])
	}
	if m["issue_id"] != "ga-wisp-xyz" {
		t.Fatalf("issue_id = %v, want ga-wisp-xyz (single target)", m["issue_id"])
	}
	ex := m["extra"].(map[string]any)
	if ex["command"] != "purge" {
		t.Fatalf("reserved command clobbered: %v", ex["command"])
	}
	if ex["reason"] != "closed-wisp purge" {
		t.Fatalf("reserved reason clobbered: %v", ex["reason"])
	}
	if ex["custom"] != "kept" {
		t.Fatalf("caller extra 'custom' lost: %v", ex["custom"])
	}
	if ex["target_count"] != float64(1) {
		t.Fatalf("target_count = %v, want 1", ex["target_count"])
	}
}

func TestLogDeletion_OmitsSessionAndOriginWhenUnset(t *testing.T) {
	beadsDir := setupBeadsDir(t)
	// Clear every session + origin + actor env var so fields are omitted.
	for _, k := range []string{
		"OPENCODE_SESSION_ID", "GT_SESSION", "CLAUDE_SESSION_ID",
		"CODEX_SESSION_ID", "BEADS_SESSION_ID", "BD_PROVENANCE_ORIGIN",
		"BEADS_ACTOR", "BD_ACTOR",
	} {
		t.Setenv(k, "")
	}
	// t.Setenv("") sets the var to empty, which os.Getenv returns as "" — our
	// resolvers treat "" as unset. Unset entirely to be safe:
	os.Unsetenv("BEADS_ACTOR")
	os.Unsetenv("BD_ACTOR")

	LogDeletion("delete", []string{"hq-1"}, "", nil)

	m := readLastLine(t, beadsDir)
	if m["actor"] != "unknown" {
		t.Fatalf("actor = %v, want 'unknown' when no actor env set", m["actor"])
	}
	ex := m["extra"].(map[string]any)
	if _, has := ex["session_id"]; has {
		t.Fatalf("session_id should be omitted when no session env set, got %v", ex["session_id"])
	}
	if _, has := ex["origin"]; has {
		t.Fatalf("origin should be omitted when BD_PROVENANCE_ORIGIN unset, got %v", ex["origin"])
	}
	if _, has := ex["reason"]; has {
		t.Fatalf("reason should be omitted when empty, got %v", ex["reason"])
	}
}

func TestCurrentActorName_Precedence(t *testing.T) {
	t.Setenv("BEADS_ACTOR", "primary")
	t.Setenv("BD_ACTOR", "fallback")
	if got := currentActorName(); got != "primary" {
		t.Fatalf("currentActorName() = %q, want primary", got)
	}
	t.Setenv("BEADS_ACTOR", "")
	os.Unsetenv("BEADS_ACTOR")
	if got := currentActorName(); got != "fallback" {
		t.Fatalf("currentActorName() = %q, want fallback (BD_ACTOR)", got)
	}
	os.Unsetenv("BD_ACTOR")
	if got := currentActorName(); got != "unknown" {
		t.Fatalf("currentActorName() = %q, want unknown", got)
	}
}

func TestCurrentSessionID_Precedence(t *testing.T) {
	t.Setenv("OPENCODE_SESSION_ID", "oc-1")
	t.Setenv("GT_SESSION", "gt-1")
	if got := currentSessionID(); got != "oc-1" {
		t.Fatalf("currentSessionID() = %q, want oc-1", got)
	}
	os.Unsetenv("OPENCODE_SESSION_ID")
	if got := currentSessionID(); got != "gt-1" {
		t.Fatalf("currentSessionID() = %q, want gt-1", got)
	}
	os.Unsetenv("GT_SESSION")
	t.Setenv("CLAUDE_SESSION_ID", "cl-1")
	if got := currentSessionID(); got != "cl-1" {
		t.Fatalf("currentSessionID() = %q, want cl-1", got)
	}
	os.Unsetenv("CLAUDE_SESSION_ID")
	if got := currentSessionID(); got != "" {
		t.Fatalf("currentSessionID() = %q, want empty", got)
	}
}