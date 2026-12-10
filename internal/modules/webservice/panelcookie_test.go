package webservice

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// TestProxyStripsPanelSessionCookie Cookie 不按端口隔离：同主机名下访问反代站点时，
// 浏览器会把面板的会话 Cookie 一起带来。反代不得把本机面板的活会话转给后端；
// 别处签发的同名会话（后端本身也是一台 mantou 面板）与其余 Cookie 照常转发。
func TestProxyStripsPanelSessionCookie(t *testing.T) {
	got := make(chan http.Header, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()

	m := New(logx.New(logx.Options{}))
	t.Cleanup(func() { _ = m.Close() })
	m.SetPanelSessionCheck(func(v string) bool { return v == "SECRET" || v == "SECRET2" })
	ch := config.WebChild{
		ID: "ch-panel-cookie", Enabled: true, Type: "proxy",
		Upstreams: []config.WebUpstream{{URL: backend.URL, Weight: 1}},
	}
	h, _ := buildChildHandler(m, "站点", ch)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", "app=1; mantou_sess=SECRET; __Host-mantou_session=SECRET2; mantou_session=REMOTE; theme=dark")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("请求没能到达后端：状态 %d", w.Code)
	}
	hdr := <-got
	if c := hdr.Get("Cookie"); c != "app=1; mantou_session=REMOTE; theme=dark" {
		t.Fatalf("后端收到的 Cookie = %q，应只去掉本机面板的活会话", c)
	}
}
