package audit

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/steveyegge/beads/internal/beads"
)

const (
	// FileName is the audit log file name stored under .beads/.
	FileName = "interactions.jsonl"
	idPrefix = "int-"
)

var ensureFileBeforeCreateHook func(string)

// Entry is a generic append-only audit event. It is intentionally flexible:
// use Kind + typed fields for common cases, and Extra for everything else.
type Entry struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	CreatedAt time.Time `json:"created_at"`

	// Common metadata
	Actor   string `json:"actor,omitempty"`
	IssueID string `json:"issue_id,omitempty"`

	// LLM call
	Model    string `json:"model,omitempty"`
	Prompt   string `json:"prompt,omitempty"`
	Response string `json:"response,omitempty"`
	Error    string `json:"error,omitempty"`

	// Tool call
	ToolName string `json:"tool_name,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`

	// Labeling (append-only)
	ParentID string `json:"parent_id,omitempty"`
	Label    string `json:"label,omitempty"`  // "good" | "bad" | etc
	Reason   string `json:"reason,omitempty"` // human / pipeline explanation

	Extra map[string]any `json:"extra,omitempty"`
}

func Path() (string, error) {
	beadsDir := beads.FindBeadsDir()
	if beadsDir == "" {
		return "", fmt.Errorf("no .beads directory found")
	}
	return filepath.Join(beadsDir, FileName), nil
}

// EnsureFile creates .beads/interactions.jsonl if it does not exist.
func EnsureFile() (string, error) {
	p, err := Path()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return "", fmt.Errorf("failed to create .beads directory: %w", err)
	}
	if ensureFileBeforeCreateHook != nil {
		ensureFileBeforeCreateHook(p)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644) // nolint:gosec // JSONL is intended to be shared via git across clones/tools.
	if err == nil {
		if closeErr := f.Close(); closeErr != nil {
			return "", fmt.Errorf("failed to close interactions log: %w", closeErr)
		}
		return p, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("failed to create interactions log: %w", err)
	}
	return p, nil
}

// Append appends an event to .beads/interactions.jsonl as a single JSON line.
// This is intentionally append-only: callers must not mutate existing lines.
func Append(e *Entry) (string, error) {
	if e == nil {
		return "", fmt.Errorf("nil entry")
	}
	if e.Kind == "" {
		return "", fmt.Errorf("kind is required")
	}

	p, err := EnsureFile()
	if err != nil {
		return "", err
	}

	if e.ID == "" {
		e.ID, err = newID()
		if err != nil {
			return "", err
		}
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	} else {
		e.CreatedAt = e.CreatedAt.UTC()
	}

	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644) // nolint:gosec // intended permissions
	if err != nil {
		return "", fmt.Errorf("failed to open interactions log: %w", err)
	}
	defer func() { _ = f.Close() }() // Best effort: file close in defer after flush

	// Marshal to a single byte slice and write atomically.
	// Using bufio.NewWriter could split into multiple write() syscalls,
	// which interleave under concurrent O_APPEND and corrupt lines.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return "", fmt.Errorf("failed to marshal interactions log entry: %w", err)
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		return "", fmt.Errorf("failed to write interactions log entry: %w", err)
	}

	return e.ID, nil
}

// DeletionKind is the audit Entry.Kind used for bead/wisp deletion provenance
// events. Wisp rows are dolt_ignore'd, so once deleted there is no Dolt history
// record of who removed them; grep interactions.jsonl for this kind to
// reconstruct the actor/session/command behind a deletion (hq-tq8q).
const DeletionKind = "deletion"

// LogDeletion records a bead/wisp deletion to the durable audit log so that
// deletions of dolt_ignore'd rows (wisps) remain attributable (hq-tq8q). The
// ga-g2o victim wave (2026-12-09) destroyed MR wisp beads with no trace: wisp
// deletion produces no Dolt history, and 16 live sessions share uid-1000, so
// neither the database nor the OS uid could identify the culprit. This appends
// a single "deletion" event to .beads/interactions.jsonl (durable, git-shared,
// survives Dolt GC flatten) carrying:
//
//   - actor identity: BEADS_ACTOR/BD_ACTOR name (Entry.Actor) + numeric uid
//   - session id: OPENCODE_SESSION_ID/GT_SESSION/CLAUDE_SESSION_ID/CODEX_SESSION_ID
//   - the bd command that triggered the deletion (e.g. "wisp gc", "purge")
//   - an optional caller-supplied reason
//   - the deleted bead IDs and their count
//   - BD_PROVENANCE_ORIGIN when set (e.g. "gt-done" when gt shells out to bd purge)
//
// Best-effort: errors are silently ignored so provenance logging never blocks
// or fails a deletion. Reserved attribution fields (command, target_ids,
// target_count, actor_uid, session_id, origin) are always authoritative; caller
// extras are merged in first and cannot clobber them.
func LogDeletion(command string, targetIDs []string, reason string, extra map[string]any) {
	fields := make(map[string]any, len(extra)+7)
	// Merge caller extras first so reserved attribution fields below win.
	for k, v := range extra {
		fields[k] = v
	}
	fields["command"] = command
	fields["target_ids"] = targetIDs
	fields["target_count"] = len(targetIDs)
	if reason != "" {
		fields["reason"] = reason
	}
	if uid := os.Getuid(); uid >= 0 {
		fields["actor_uid"] = uid
	}
	if sid := currentSessionID(); sid != "" {
		fields["session_id"] = sid
	}
	if origin := os.Getenv("BD_PROVENANCE_ORIGIN"); origin != "" {
		fields["origin"] = origin
	}

	e := &Entry{
		Kind:  DeletionKind,
		Actor: currentActorName(),
		Extra: fields,
	}
	// Convenience: a single-target deletion is also indexable via IssueID.
	if len(targetIDs) == 1 {
		e.IssueID = targetIDs[0]
	}
	_, _ = Append(e)
}

// currentActorName resolves the logical actor identity from the environment,
// mirroring the precedence used elsewhere in bd (BEADS_ACTOR, then the
// deprecated BD_ACTOR fallback). Returns "unknown" when neither is set.
func currentActorName() string {
	if actor := os.Getenv("BEADS_ACTOR"); actor != "" {
		return actor
	}
	if actor := os.Getenv("BD_ACTOR"); actor != "" {
		return actor
	}
	return "unknown"
}

// currentSessionID resolves the calling session id, if any. Gas Town runs on
// OpenCode (OPENCODE_SESSION_ID, with GT_SESSION as an alias); other harnesses
// set CLAUDE_SESSION_ID / CODEX_SESSION_ID. Returns "" when none is present, so
// the field is simply omitted from the event.
func currentSessionID() string {
	for _, key := range []string{
		"OPENCODE_SESSION_ID",
		"GT_SESSION",
		"CLAUDE_SESSION_ID",
		"CODEX_SESSION_ID",
		"BEADS_SESSION_ID",
	} {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return ""
}

// LogFieldChange logs a field change (status, assignee, priority, etc.) to the
// audit log. This survives Dolt GC flatten, which destroys commit history.
// Best-effort: errors are silently ignored so audit logging never blocks operations.
// Optional reason is included when non-empty (e.g., close reason, cleanup rule).
func LogFieldChange(issueID, field, oldValue, newValue, actor, reason string) {
	if oldValue == newValue {
		return
	}
	extra := map[string]any{
		"field":     field,
		"old_value": oldValue,
		"new_value": newValue,
	}
	if reason != "" {
		extra["reason"] = reason
	}
	_, _ = Append(&Entry{
		Kind:    "field_change",
		IssueID: issueID,
		Actor:   actor,
		Extra:   extra,
	})
}

func newID() (string, error) {
	// 16 bytes (128-bit) of entropy — birthday probability for 8000 IDs is ~9e-32.
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("failed to generate id: %w", err)
	}
	return idPrefix + hex.EncodeToString(b[:]), nil
}
