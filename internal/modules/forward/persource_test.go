package forward

import (
	"net"
	"strconv"
	"testing"
	"time"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// 审计 N-03：同一来源在单条规则上最多占 maxConnsPerSource 条连接，其余立即关闭。
func TestTCPPerSourceCap(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	port := freePort(t)
	r := newRunner(config.ForwardRule{
		ID: "f1", Name: "t", Protocol: "tcp", Bind: "127.0.0.1", ListenPort: port,
		TargetHost: "127.0.0.1", TargetPort: backend.Addr().(*net.TCPAddr).Port,
	}, logx.New(logx.Options{}), &connGate{})
	if err := r.start(); err != nil {
		t.Fatal(err)
	}
	defer r.stop()

	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for i := 0; i < maxConnsPerSource; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	deadline := time.Now().Add(3 * time.Second)
	for r.activeConns.Load() < maxConnsPerSource && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	extra, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("超出单一来源上限的连接应被立即关闭")
	}
	if got := r.activeConns.Load(); got > maxConnsPerSource {
		t.Fatalf("活跃连接 %d 超过单一来源上限 %d", got, maxConnsPerSource)
	}
}
