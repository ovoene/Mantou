package webservice

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// 上游地址自带路径（http://后端/base）时，访客路径里的 %2F 必须原样到达后端。
// 早先只改 Path、不改 RawPath，url 包按 Path 重新编码，/repo/a%2Fb/file 到了后端变成
// /base/repo/a/b/file——GitLab、镜像仓库这类把 %2F 当作名字一部分的后端会找错资源。
func TestProxyKeepsEncodedPathUnderUpstreamBasePath(t *testing.T) {
	got := make(chan string, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.RequestURI
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()

	for _, base := range []string{"/base", "/base/"} {
		m := New(logx.New(logx.Options{}))
		t.Cleanup(func() { _ = m.Close() })
		ch := config.WebChild{
			ID: "ch-path", Enabled: true, Type: "proxy",
			Domains:   []string{"site.example.com"},
			Upstreams: []config.WebUpstream{{URL: backend.URL + base, Weight: 1}},
		}
		h, _ := buildChildHandler(m, "站点", ch)
		for _, c := range []struct{ in, want string }{
			{"/repo/a%2Fb/file", "/base/repo/a%2Fb/file"},
			{"/plain/x?q=1", "/base/plain/x?q=1"},
			{"/sp%20ace/%E4%B8%AD", "/base/sp%20ace/%E4%B8%AD"},
			{"/", "/base/"},
		} {
			req := httptest.NewRequest(http.MethodGet, c.in, nil)
			req.Host = "site.example.com"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusNoContent {
				t.Fatalf("base=%s %s：请求没能到达后端，状态 %d", base, c.in, w.Code)
			}
			if uri := <-got; uri != c.want {
				t.Fatalf("base=%s %s：后端收到 %s，应为 %s", base, c.in, uri, c.want)
			}
		}
	}
}
