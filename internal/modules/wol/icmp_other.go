//go:build !windows

package wol

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// icmpEcho 发一次 ICMP 回显并等待应答。supported=false 表示本机拿不到 ICMP 套接字
// （既不允许免特权的数据报套接字，也不是 root），调用方应改用 TCP 探测。
//
// 先试 udp4/udp6（Linux 的 ping_group_range 放行时普通用户可用，macOS 默认可用，
// Docker 20.10 起容器内也默认放行），再试原始套接字（需要 root 或 CAP_NET_RAW）。
// 数据报套接字的回显 ID 会被内核改写，所以按随机载荷认自己的应答，而不是按 ID。
func icmpEcho(ctx context.Context, ip net.IP, timeout time.Duration) (ok bool, rtt time.Duration, supported bool) {
	v4 := ip.To4() != nil
	nets := [2]string{"udp6", "ip6:ipv6-icmp"}
	laddr := "::"
	proto := 58
	var reqType, replyType icmp.Type = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	if v4 {
		ip = ip.To4()
		nets = [2]string{"udp4", "ip4:icmp"}
		laddr = "0.0.0.0"
		proto = 1
		reqType, replyType = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	}

	var conn *icmp.PacketConn
	raw := false
	for i, n := range nets {
		c, err := icmp.ListenPacket(n, laddr)
		if err == nil {
			conn, raw = c, i == 1
			break
		}
	}
	if conn == nil {
		return false, 0, false
	}
	defer conn.Close()

	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return false, 0, true
	}
	msg := icmp.Message{Type: reqType, Body: &icmp.Echo{
		ID:   int(binary.BigEndian.Uint16(token[:2])),
		Seq:  1,
		Data: token,
	}}
	b, err := msg.Marshal(nil)
	if err != nil {
		return false, 0, true
	}
	var dst net.Addr = &net.UDPAddr{IP: ip}
	if raw {
		dst = &net.IPAddr{IP: ip}
	}

	deadline := time.Now().Add(timeout)
	if d, has := ctx.Deadline(); has && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	// 关闭时让阻塞的读立即返回，不必等满超时。
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	start := time.Now()
	if _, err := conn.WriteTo(b, dst); err != nil {
		return false, 0, true
	}
	buf := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return false, 0, true
		}
		rm, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil || rm.Type != replyType {
			continue
		}
		echo, isEcho := rm.Body.(*icmp.Echo)
		if !isEcho || !bytes.Equal(echo.Data, token) {
			continue
		}
		if !peerIs(peer, ip) {
			continue
		}
		return true, time.Since(start), true
	}
}

func peerIs(peer net.Addr, ip net.IP) bool {
	switch a := peer.(type) {
	case *net.UDPAddr:
		return a.IP.Equal(ip)
	case *net.IPAddr:
		return a.IP.Equal(ip)
	}
	return false
}
