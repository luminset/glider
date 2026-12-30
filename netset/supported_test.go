package netset

import (
	"runtime"
	"testing"

	"github.com/nadoo/glider/rule"
)

func TestSupportedMatchesPlatform(t *testing.T) {
	want := runtime.GOOS == "linux"
	if got := Supported(); got != want {
		t.Fatalf("Supported() = %v on %s, want %v", got, runtime.GOOS, want)
	}
}

func TestHasSetConfig(t *testing.T) {
	if HasSetConfig([]*rule.Config{{RulePath: "empty.rule"}}) {
		t.Fatal("HasSetConfig(empty) = true")
	}
	if !HasSetConfig([]*rule.Config{{RulePath: "a.rule", IPSet: "glider"}}) {
		t.Fatal("HasSetConfig(ipset) = false")
	}
	if !HasSetConfig([]*rule.Config{{RulePath: "a.rule", NFTSet: "glider"}}) {
		t.Fatal("HasSetConfig(nftset) = false")
	}
}
