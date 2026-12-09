package main

import (
	"github.com/steveyegge/beads/internal/types"
)

// mrWispLabel identifies merge-request wisp beads. MR wisps are the durable
// queue record for open merge requests; destroying them loses merge state the
// refinery still depends on. Unscoped wisp GC destroyed live MR wisps
// (ga-g2o: ga-wisp-32g live queue entry, ga-wisp-0e1 closed evidence cited by
// an MR), and wisps are dolt_ignore, so the loss was unrecoverable.
//
// Labels live in wisp_labels and persist past close, so every destructive
// cleanup path (wisp gc abandoned mode, wisp gc --closed, bd purge) skips
// labeled beads — live AND closed. The skip direction is fail-safe: cleanup
// deletes less, never more.
const mrWispLabel = "gt:merge-request"

// hasMRWispLabel reports whether the issue carries the merge-request
// protection label. Nil-safe.
func hasMRWispLabel(issue *types.Issue) bool {
	if issue == nil {
		return false
	}
	for _, label := range issue.Labels {
		if label == mrWispLabel {
			return true
		}
	}
	return false
}