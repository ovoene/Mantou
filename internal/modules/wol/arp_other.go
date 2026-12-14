//go:build !linux && !windows

package wol

// lookupARP 其他平台（macOS、BSD）没有便于读取的 ARP 表接口，需要用户填写设备地址。
func lookupARP(string) string { return "" }
