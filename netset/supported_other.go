//go:build !linux

package netset

// Supported reports whether this build can manage ipset/nftables sets.
// ipset and nftables are Linux kernel facilities, so non-Linux builds omit
// their backend entirely (see feature_linux.go for the same compile-time split).
func Supported() bool { return false }
