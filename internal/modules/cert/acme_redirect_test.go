package cert

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ACME 客户端只跟着跳到 https：https → http 的降级跳转直接报错，签发随之中止（审计 S-03）。
func TestACMECheckRedirectRefusesDowngrade(t *testing.T) {
	prev := httptest.NewRequest(http.MethodGet, "https://ca.example.com/directory", nil)
	down := httptest.NewRequest(http.MethodGet, "http://ca.example.com/directory", nil)
	if err := acmeCheckRedirect(down, []*http.Request{prev}); err == nil || !strings.Contains(err.Error(), "非 HTTPS") {
		t.Fatalf("降级到 http 的跳转应被拒绝，实际 %v", err)
	}
	same := httptest.NewRequest(http.MethodGet, "https://ca.example.com/acme/directory", nil)
	if err := acmeCheckRedirect(same, []*http.Request{prev}); err != nil {
		t.Fatalf("https 之间的跳转应放行，实际 %v", err)
	}
	// 跳数上限沿用 netguard 的口径。
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = prev
	}
	if err := acmeCheckRedirect(same, via); err == nil {
		t.Fatal("超过跳数上限应报错")
	}
}

// 用真实的 TLS 测试服务端回一个 302 http://…，客户端请求应直接失败而不是跟过去。
func TestACMEClientDoesNotFollowDowngrade(t *testing.T) {
	plainHit := false
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plainHit = true }))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/directory", http.StatusFound)
	}))
	defer tlsSrv.Close()

	client := tlsSrv.Client()
	client.CheckRedirect = acmeCheckRedirect
	resp, err := client.Get(tlsSrv.URL + "/directory")
	if err == nil {
		resp.Body.Close()
		t.Fatal("降级跳转应让请求失败")
	}
	if plainHit {
		t.Fatal("请求不应到达明文地址")
	}
}
