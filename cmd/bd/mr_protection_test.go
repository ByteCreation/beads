package main

import (
	"testing"

	"github.com/steveyegge/beads/internal/types"
)

func TestHasMRWispLabel(t *testing.T) {
	tests := []struct {
		name  string
		issue *types.Issue
		want  bool
	}{
		{"nil issue", nil, false},
		{"no labels", &types.Issue{ID: "x"}, false},
		{"other labels only", &types.Issue{ID: "x", Labels: []string{"gt:sling-context", "gt:keep"}}, false},
		{"merge request label", &types.Issue{ID: "x", Labels: []string{"gt:merge-request"}}, true},
		{"merge request among others", &types.Issue{ID: "x", Labels: []string{"gt:sling-context", "gt:merge-request", "gt:keep"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasMRWispLabel(tt.issue); got != tt.want {
				t.Fatalf("hasMRWispLabel(%+v) = %v, want %v", tt.issue, got, tt.want)
			}
		})
	}
}