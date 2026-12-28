package buildinfo

import "testing"

func TestCurrentReturnsEmbeddedValues(t *testing.T) {
	oldVersion, oldCommit, oldBuildDate := Version, Commit, BuildDate
	t.Cleanup(func() { Version, Commit, BuildDate = oldVersion, oldCommit, oldBuildDate })

	Version, Commit, BuildDate = "1.2.3", "abc123", "2026-12-25T00:00:00Z"
	got := Current()
	if got.Version != "1.2.3" || got.Commit != "abc123" || got.BuildDate != "2026-12-25T00:00:00Z" {
		t.Fatalf("Current() = %#v", got)
	}
}
