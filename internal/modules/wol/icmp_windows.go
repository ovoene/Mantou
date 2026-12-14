//go:build windows

package wol

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

// Windows 上 ICMP 原始套接字需要管理员权限，但系统自带的 IcmpSendEcho 不需要——
// 系统的 ping.exe 用的就是它。只做 IPv4；IPv6 交给 TCP 探测兜底。
var (
	iphlpapi         = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreate   = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpClose    = iphlpapi.NewProc("IcmpCloseHandle")
)

// ipSuccess ICMP_ECHO_REPLY.Status 的 IP_SUCCESS。其余取值（目标不可达、超时……）都不算在线：
// 路由器代答的「主机不可达」同样会让 IcmpSendEcho 返回一条应答。
const ipSuccess = 0

func icmpEcho(ctx context.Context, ip net.IP, timeout time.Duration) (ok bool, rtt time.Duration, supported bool) {
	v4 := ip.To4()
	if v4 == nil {
		return false, 0, false
	}
	if procIcmpCreate.Find() != nil || procIcmpSendEcho.Find() != nil {
		return false, 0, false
	}
	h, _, _ := procIcmpCreate.Call()
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return false, 0, false
	}
	defer procIcmpClose.Call(h)

	if d, has := ctx.Deadline(); has {
		if left := time.Until(d); left < timeout {
			timeout = left
		}
	}
	if timeout <= 0 {
		return false, 0, true
	}
	payload := []byte("mantou-presence")
	// 应答缓冲区：一个 ICMP_ECHO_REPLY（64 位下 40 字节）+ 回显数据 + 8 字节 ICMP 错误余量。
	reply := make([]byte, 64+len(payload)+8)
	// IPAddr 是网络字节序的 in_addr，按内存原样读成 uint32（x86/ARM 都是小端）。
	addr := binary.LittleEndian.Uint32(v4)
	start := time.Now()
	n, _, _ := procIcmpSendEcho.Call(
		h,
		uintptr(addr),
		uintptr(unsafe.Pointer(&payload[0])),
		uintptr(len(payload)),
		0,
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeout.Milliseconds()),
	)
	elapsed := time.Since(start)
	if n == 0 {
		return false, 0, true
	}
	// ICMP_ECHO_REPLY: Address(4) Status(4) RoundTripTime(4) ...
	from := reply[0:4]
	status := binary.LittleEndian.Uint32(reply[4:8])
	if status != ipSuccess || !net.IP(from).Equal(v4) {
		return false, 0, true
	}
	if rt := binary.LittleEndian.Uint32(reply[8:12]); rt > 0 {
		elapsed = time.Duration(rt) * time.Millisecond
	}
	return true, elapsed, true
}
