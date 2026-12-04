package builtins

import (
	"net"
)

func MatchCIDR(ip string, cidr *net.IPNet) bool {
	ipAddr := net.ParseIP(ip)
	if ipAddr == nil {
		return false
	}
	return cidr.Contains(ipAddr)
}

// MatchCIDRNet is like MatchCIDR but accepts an already-parsed net.IP,
// avoiding the net.ParseIP call on every invocation.
func MatchCIDRNet(ip net.IP, cidr *net.IPNet) bool {
	if ip == nil {
		return false
	}
	return cidr.Contains(ip)
}

func CompileCIDR(cidr string) (*net.IPNet, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	return ipNet, err
}
