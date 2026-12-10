package netguard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"https://oapi.dingtalk.com/robot/send?access_token=SECRET": "https://oapi.dingtalk.com/…",
		"https://api.day.app/DEVICEKEY/title":                      "https://api.day.app/…",
		"https://user:pass@example.com":                            "https://example.com",
		"https://example.com/":                                     "https://example.com",
		"http://[::1]:8080/x":                                      "http://[::1]:8080/…",
		"%zz":                                                      "(地址已隐藏)",
	}
	for in, want := range cases {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRedactURLErrorRealClient 真实的出站失败：错误文字里不得再出现路径与查询串里的密钥，
// 且 errors.Is 仍能认出内层的拦截原因。
func TestRedactURLErrorRealClient(t *testing.T) {
	const secret = "SECRET_TOKEN_123"
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost,
		"http://127.0.0.1:1/robot/"+secret+"?access_token="+secret, nil)
	_, err := HTTPClient(true, 2*time.Second).Do(req)
	if err == nil {
		t.Fatal("指向回环地址的请求在内网防护下应当失败")
	}
	if !strings.Contains(err.Error(), secret) {
		t.Fatalf("前提不成立：原始错误里本应带着完整地址，实际 %q", err)
	}
	red := RedactURLError(err)
	if strings.Contains(red.Error(), secret) {
		t.Fatalf("脱敏后仍含密钥：%q", red)
	}
	if !strings.Contains(red.Error(), "127.0.0.1:1") {
		t.Fatalf("脱敏后应保留主机名以便排障：%q", red)
	}
	if !errors.Is(red, ErrBlocked) {
		t.Fatalf("脱敏不应破坏错误链：%v", red)
	}
}

func TestRedactURLErrorWrappedAndPlain(t *testing.T) {
	plain := errors.New("boom")
	if RedactURLError(plain) != plain {
		t.Fatal("非 url.Error 应原样返回")
	}
	if RedactURLError(nil) != nil {
		t.Fatal("nil 应原样返回")
	}
	inner := &url.Error{Op: "Get", URL: "https://h/x?k=SECRET", Err: errors.New("eof")}
	wrapped := fmt.Errorf("外层: %w", inner)
	if got := RedactURLError(wrapped).Error(); strings.Contains(got, "SECRET") {
		t.Fatalf("被包裹的 url.Error 也应脱敏：%q", got)
	}
}
