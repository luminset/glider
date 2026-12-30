//go:build linux

package netset

// Supported reports whether this build can manage ipset/nftables sets.
func Supported() bool { return true }
