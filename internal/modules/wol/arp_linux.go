//go:build linux

package wol

import "os"

// lookupARP 按 MAC 查本机 ARP 表（/proc/net/arp），查不到返回 ""。
func lookupARP(mac string) string {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseProcARP(f, mac)
}
