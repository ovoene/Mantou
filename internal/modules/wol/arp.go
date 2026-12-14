package wol

import (
	"bufio"
	"io"
	"strings"
)

// parseProcARP 从 Linux 的 /proc/net/arp 内容里找出 MAC 对应的 IPv4 地址。
//
// 只认「已完成」的表项（Flags 含 0x2）：未完成的表项是本机发过 ARP 请求但对方没回，
// 硬件地址一栏是全零，按 MAC 本来也匹配不上，这里显式过滤只是不依赖这个巧合。
// 同一个 MAC 出现在多张网卡上时取第一条：魔术包本来也只能唤醒同一个二层网段里的它。
func parseProcARP(r io.Reader, mac string) string {
	want := NormalizeMAC(mac)
	if want == "" {
		return ""
	}
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first { // 表头
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		flags := strings.TrimPrefix(strings.ToLower(f[2]), "0x")
		if !arpFlagComplete(flags) {
			continue
		}
		if NormalizeMAC(f[3]) == want {
			return f[0]
		}
	}
	return ""
}

func arpFlagComplete(hex string) bool {
	var v uint64
	for _, c := range hex {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint64(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | uint64(c-'a'+10)
		default:
			return false
		}
	}
	return v&0x2 != 0
}
