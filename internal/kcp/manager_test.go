package kcp

import "testing"

func TestVersionParsingAndComparison(t *testing.T) {
	if got := ExtractVersionTag("kcp-over-tcp v1.7.1 (commit 15bb661)"); got != "v1.7.1" {
		t.Fatalf("ExtractVersionTag got %q, want v1.7.1", got)
	}
	if got := ExtractVersionTag("v1.6.3"); got != "v1.6.3" {
		t.Fatalf("ExtractVersionTag got %q, want v1.6.3", got)
	}
	if !IsOlderVersion("v1.6.3", "v1.7.1") {
		t.Fatalf("expected v1.6.3 < v1.7.1")
	}
	if !IsOlderVersion("v1.7.0", "v1.7.1") {
		t.Fatalf("expected v1.7.0 < v1.7.1")
	}
	if IsOlderVersion("v1.7.1", "v1.7.1") {
		t.Fatalf("expected v1.7.1 not older than v1.7.1")
	}
	if IsOlderVersion("v1.8.0", "v1.7.1") {
		t.Fatalf("expected v1.8.0 not older than v1.7.1")
	}
	if IsOlderVersion("dev", "v1.7.1") {
		t.Fatalf("expected dev build not flagged as older")
	}
}
