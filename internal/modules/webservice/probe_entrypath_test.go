package webservice

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// 这组测试钉住「探测与真实转发长得一样」的三件事：个性路径、透传 Host、不跟随跳转。
// 假后端照 Passw 开了入口路径之后的行为写：
//   - Host 不是配置的域名 → 伪装 404（Passw 默认禁止 IP 直连）；
//   - GET /<入口> → 302 + Set-Cookie 跳到 "/"；
//   - 其余路径没带入口 Cookie → 伪装 404。

const (
	hiddenDomain = "vault.example.com"
	hiddenGate   = "/gate-0123456789abcdef"
)

func newHiddenEntryBackend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != hiddenDomain {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == hiddenGate {
			http.SetCookie(w, &http.Cookie{Name: "entry", Value: "ok", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if c, err := r.Cookie("entry"); err == nil && c.Value == "ok" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// probeTargetFor 走一遍 refreshProbeTargets，取出它为这个子项建的探测目标——
// 测的是"配置 → 探测目标"这条真实路径，而不是手搓一个 probeTarget。
func probeTargetFor(t *testing.T, m *Module, ch config.WebChild) probeTarget {
	t.Helper()
	groups := map[string]*wsGroup{
		"g": {bindings: []childBinding{{service: "父 / 子", child: ch, probeInterval: time.Minute}}},
	}
	// 与 Reload 一样持 m.mu 调用：后台的 probeSweep 也在 m.mu 下读 probeTargets。
	m.mu.Lock()
	m.refreshProbeTargets(groups)
	targets := append([]probeTarget(nil), m.probeTargets...)
	m.mu.Unlock()
	for _, pt := range targets {
		if pt.childID == ch.ID {
			return pt
		}
	}
	t.Fatalf("子项 %s 没有进入探测目标", ch.ID)
	return probeTarget{}
}

func hiddenChild(upstream, entry string, preserveHost bool) config.WebChild {
	return config.WebChild{
		ID: "ch-passw", Enabled: true, Type: "proxy",
		Domains:   []string{hiddenDomain},
		EntryPath: entry,
		Upstreams: []config.WebUpstream{{URL: upstream, Weight: 1}},
		Proxy:     config.WebProxyOptions{PreserveHost: preserveHost},
	}
}

func TestProbeHiddenEntryBackend(t *testing.T) {
	backend := newHiddenEntryBackend(t)
	m := New(logx.New(logx.Options{}))
	t.Cleanup(func() { _ = m.Close() })

	cases := []struct {
		name         string
		entry        string
		preserveHost bool
		wantOK       bool
		wantStatus   int
	}{
		// 用户报的那个现象：不填个性路径，探 "/" 只能拿到伪装 404。
		{"未填个性路径", "", true, false, http.StatusNotFound},
		// 路径对了但 Host 是上游 IP：被后端的 Host 白名单拒掉，同样是 404。
		{"未透传 Host", hiddenGate, false, false, http.StatusNotFound},
		// 两样都对：入口回 302，不跟过去，判可达。
		{"个性路径 + 透传 Host", hiddenGate, true, true, http.StatusFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pt := probeTargetFor(t, m, hiddenChild(backend.URL, tc.entry, tc.preserveHost))
			ok, status, errMsg := m.probeOne(pt)
			if ok != tc.wantOK || status != tc.wantStatus {
				t.Fatalf("probe = (ok=%v, status=%d, err=%q)，期望 (ok=%v, status=%d)",
					ok, status, errMsg, tc.wantOK, tc.wantStatus)
			}
		})
	}
}

// 不跟随跳转：后端 "/" 跳去一个会 500 的地址，跟过去就会误判成后端坏了。
func TestProbeDoesNotFollowRedirect(t *testing.T) {
	var brokenHit atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			brokenHit.Store(true)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/broken", http.StatusFound)
	}))
	t.Cleanup(backend.Close)
	m := New(logx.New(logx.Options{}))
	t.Cleanup(func() { _ = m.Close() })

	pt := probeTargetFor(t, m, config.WebChild{
		ID: "ch-r", Enabled: true, Type: "proxy",
		Upstreams: []config.WebUpstream{{URL: backend.URL, Weight: 1}},
	})
	ok, status, errMsg := m.probeOne(pt)
	if !ok || status != http.StatusFound {
		t.Fatalf("probe = (ok=%v, status=%d, err=%q)，期望 3xx 判可达", ok, status, errMsg)
	}
	if brokenHit.Load() {
		t.Fatal("探测跟随了跳转")
	}
}

// 探测请求的形状：上游自带路径时与个性路径拼接；自定义头带上；UA 不被配置盖掉；
// 透传 Host 关着时用上游自己的 Host。
func TestProbeRequestShape(t *testing.T) {
	type seen struct{ path, host, token, ua string }
	got := make(chan seen, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 非阻塞写：模块后台的定时探测（runProbe）也会敲到这里，只留第一份即可，
		// 阻塞写会让第二次请求永远挂住、测试跑到超时。
		select {
		case got <- seen{r.URL.Path, r.Host, r.Header.Get("X-Token"), r.Header.Get("User-Agent")}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(backend.Close)
	m := New(logx.New(logx.Options{}))
	t.Cleanup(func() { _ = m.Close() })

	ch := hiddenChild(backend.URL+"/base", "/entry", false)
	ch.Headers = map[string]string{"X-Token": "abc", "User-Agent": "custom"}
	pt := probeTargetFor(t, m, ch)
	if ok, status, errMsg := m.probeOne(pt); !ok {
		t.Fatalf("probe 失败：status=%d err=%q", status, errMsg)
	}
	s := <-got
	if s.path != "/base/entry" {
		t.Errorf("路径 = %q，期望 /base/entry", s.path)
	}
	if want := backend.Listener.Addr().String(); s.host != want {
		t.Errorf("Host = %q，期望上游自己的 %q", s.host, want)
	}
	if s.token != "abc" {
		t.Errorf("自定义头 X-Token = %q，期望 abc", s.token)
	}
	if s.ua != "mantou-health-probe" {
		t.Errorf("User-Agent = %q，期望 mantou-health-probe", s.ua)
	}
}

// 探测失败时，错误文案（会进程序日志与子项日志）里不得出现真实的个性路径。
func TestProbeErrorRedactsEntryPath(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close() // 端口已关：探测必然连接失败，错误文案里会带上整段 URL

	m := New(logx.New(logx.Options{}))
	t.Cleanup(func() { _ = m.Close() })
	for _, upstream := range []string{deadURL, deadURL + "/base"} {
		pt := probeTargetFor(t, m, hiddenChild(upstream, hiddenGate, true))
		ok, _, errMsg := m.probeOne(pt)
		if ok {
			t.Fatalf("%s：连一个已关闭的端口竟然成功了", upstream)
		}
		if strings.Contains(errMsg, hiddenGate) || strings.Contains(errMsg, strings.TrimPrefix(hiddenGate, "/")) {
			t.Fatalf("%s：错误文案泄露了个性路径：%q", upstream, errMsg)
		}
		if !strings.Contains(errMsg, entryPathMask) {
			t.Fatalf("%s：错误文案里没有占位，排障时看不出探的是个性路径：%q", upstream, errMsg)
		}
	}
}

func TestRedactEntryPathShortPath(t *testing.T) {
	// 个性路径很短时只换 URL 里那一段，不误伤文案里别处的同名片段。
	u, _ := url.Parse("http://10.0.0.2:8788/a")
	msg := `Get "http://10.0.0.2:8788/a": dial tcp 10.0.0.2:8788: connect: /a refused`
	got := redactEntryPath(msg, u, "/a")
	want := `Get "http://10.0.0.2:8788/<个性路径>": dial tcp 10.0.0.2:8788: connect: /a refused`
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	// 没有 URL 可比（请求都没构造出来）时也要脱敏：退回按子串替换。
	if got := redactEntryPath(`parse "http://h/gate-x": bad`, nil, "/gate-x"); strings.Contains(got, "gate-x") {
		t.Fatalf("无 URL 时没有脱敏：%q", got)
	}
	// 个性路径与主机同名：只换主机之后那一截。
	u2, _ := url.Parse("http://10.0.0.2/10.0.0.2")
	msg2 := `Get "http://10.0.0.2/10.0.0.2": i/o timeout`
	if got := redactEntryPath(msg2, u2, "/10.0.0.2"); got != `Get "http://10.0.0.2/<个性路径>": i/o timeout` {
		t.Fatalf("主机同名时 got %q", got)
	}
}

// 非反代子项上残留的个性路径不进探测目标（切换过类型的子项会这样）。
func TestProbeTargetIgnoresEntryPathForNonProxy(t *testing.T) {
	m := New(logx.New(logx.Options{}))
	t.Cleanup(func() { _ = m.Close() })
	pt := probeTargetFor(t, m, config.WebChild{
		ID: "ch-redir", Enabled: true, Type: "redirect", EntryPath: "/x",
		Redirect: config.WebRedirect{Target: "https://example.com"},
	})
	if pt.entryPath != "" || pt.host != "" {
		t.Fatalf("重定向子项的探测目标带上了反代字段：%+v", pt)
	}
}
