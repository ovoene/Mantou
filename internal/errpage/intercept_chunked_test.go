package errpage

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// 长度未知（分块传输）的大响应体同样原样放行：早先 -1 永远过得了"不大于上限"那道闸，
// 一段几 MB 的流式纯文本也会被整段换成卡片（审计 L-03）。
func TestRewriteUpstreamLeavesUnknownLengthOversizeUntouched(t *testing.T) {
	big := strings.Repeat("y", 3*maxInterceptBody)
	resp := upstreamResp(500, "text/plain", big, "text/html", http.MethodGet)
	resp.ContentLength = -1
	if err := RewriteUpstream(resp); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != big {
		t.Fatalf("分块的大响应体被改动或丢了内容：%d 字节，err=%v", len(body), err)
	}
	if resp.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("放行的响应头不应被改写：%q", resp.Header.Get("Content-Type"))
	}
}

// 长度未知但实际很短的朴素错误照常换成卡片。
func TestRewriteUpstreamReplacesUnknownLengthShortError(t *testing.T) {
	resp := upstreamResp(404, "text/plain", "404 page not found", "text/html", http.MethodGet)
	resp.ContentLength = -1
	if err := RewriteUpstream(resp); err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "<html") || resp.ContentLength != int64(len(body)) {
		t.Fatalf("短错误应被换成卡片页：%.80q", body)
	}
}

// 只发了响应头、正文迟迟不来的上游：等满 peekWait 就原样放行，不扣住访客的响应头；
// 之后读到的内容一个字节不少。
func TestRewriteUpstreamDoesNotHoldSlowBody(t *testing.T) {
	old := peekWait
	peekWait = 100 * time.Millisecond
	defer func() { peekWait = old }()

	pr, pw := io.Pipe()
	resp := upstreamResp(503, "text/plain", "", "text/html", http.MethodGet)
	resp.Body = pr
	resp.ContentLength = -1
	go func() {
		_, _ = pw.Write([]byte("first-"))
		time.Sleep(400 * time.Millisecond)
		_, _ = pw.Write([]byte("second"))
		_ = pw.Close()
	}()
	start := time.Now()
	if err := RewriteUpstream(resp); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("改写判定把响应扣住了 %v", d)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "first-second" {
		t.Fatalf("放行后内容不完整：%q err=%v", body, err)
	}
}
