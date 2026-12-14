package server

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"mantou/internal/auth"
	"mantou/internal/config"
	"mantou/internal/logx"
)

// 审计 N-03：一条会话就能把静态站点根目录指到名单之外的任意目录，再从前端把文件下载走。
// 引入新根目录的保存必须先验密码；不引入新根目录的保存（占绝大多数）不受影响。

func newStaticRootAuthTest(t *testing.T) (*Server, *config.Manager, *gin.Engine, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	manager := config.NewManager(filepath.Join(dir, "config.json"))
	if err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword(e2eAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dir, "site-a")
	if err := manager.Update(func(c *config.Config) {
		c.Auth.Username = "admin"
		c.Auth.PasswordHash = hash
		c.WebServices = []config.WebService{{ID: "ws1", Name: "站点", Enabled: true, Port: 18080, IPFamily: "v4",
			Children: []config.WebChild{{ID: "c1", Enabled: true, Type: "static", Domains: []string{"a.example.com"},
				TLSMinVersion: "1.2", Static: config.WebStatic{Root: existing, Index: "index.html"}}}}}
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{deps: Deps{Config: manager, Log: logx.New(logx.Options{}), DataDir: filepath.Join(dir, "data")}}
	router := gin.New()
	router.POST("/meta/static-root/auth", s.handleStaticRootAuth)
	s.registerResourceRoutes(router.Group(""))
	return s, manager, router, existing
}

func putStaticRoot(t *testing.T, router http.Handler, root string, port int) *httpResult {
	t.Helper()
	_, item := listWebServices(t, router)
	item["port"] = port
	ch := item["children"].([]any)[0].(map[string]any)
	ch["static"].(map[string]any)["root"] = root
	raw, _ := json.Marshal(item)
	w := performJSONRequest(router, http.MethodPut, "/webservices/ws1", string(raw))
	return &httpResult{code: w.Code, body: w.Body.String()}
}

type httpResult struct {
	code int
	body string
}

func staticRootAuth(t *testing.T, router http.Handler, password string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"account": "admin", "password": password})
	return performJSONRequest(router, http.MethodPost, "/meta/static-root/auth", string(body)).Code
}

func TestStaticRootChangeRequiresReauth(t *testing.T) {
	_, manager, router, existing := newStaticRootAuthTest(t)
	newRoot := filepath.Join(t.TempDir(), "elsewhere")
	root := func() string { return manager.Get().WebServices[0].Children[0].Static.Root }

	// 不引入新根目录的保存照常通过。
	if r := putStaticRoot(t, router, existing, 18080); r.code != http.StatusOK {
		t.Fatalf("没改根目录的保存不该要密码：%d %s", r.code, r.body)
	}

	// 没验密码：403，配置不动。
	r := putStaticRoot(t, router, newRoot, 18080)
	if r.code != http.StatusForbidden || !strings.Contains(r.body, "验证当前密码") {
		t.Fatalf("引入新根目录未验密码应当 403，实际 %d：%s", r.code, r.body)
	}
	if root() != existing {
		t.Fatal("被拒的保存改动了根目录")
	}

	// 密码错：不发授权。
	if code := staticRootAuth(t, router, "wrong-password"); code != http.StatusForbidden {
		t.Fatalf("密码错应当 403，实际 %d", code)
	}
	if r := putStaticRoot(t, router, newRoot, 18080); r.code != http.StatusForbidden {
		t.Fatalf("密码验证失败后仍不应放行：%d", r.code)
	}

	// 验对之后：一次校验失败不该烧掉授权，紧接着那次合法的保存用掉它。
	if code := staticRootAuth(t, router, e2eAdminPassword); code != http.StatusOK {
		t.Fatalf("密码正确应当 200，实际 %d", code)
	}
	if r := putStaticRoot(t, router, newRoot, 0); r.code != http.StatusBadRequest {
		t.Fatalf("端口无效应当 400，实际 %d：%s", r.code, r.body)
	}
	if r := putStaticRoot(t, router, newRoot, 18080); r.code != http.StatusOK {
		t.Fatalf("验过密码的保存应当通过：%d %s", r.code, r.body)
	}
	if root() != newRoot {
		t.Fatalf("根目录应已改为 %s，实际 %s", newRoot, root())
	}

	// 授权是一次性的：再换一个新目录，又得重新验。
	if r := putStaticRoot(t, router, filepath.Join(t.TempDir(), "third"), 18080); r.code != http.StatusForbidden {
		t.Fatalf("授权应已用掉，实际 %d", r.code)
	}
}

func TestNewStaticRootsComparesAcrossServices(t *testing.T) {
	cfg := &config.Config{WebServices: []config.WebService{{Children: []config.WebChild{
		{Type: "static", Static: config.WebStatic{Root: "/srv/www/a/"}},
		{Type: "proxy", Static: config.WebStatic{Root: "/srv/stale"}},
	}}}}
	ws := &config.WebService{Children: []config.WebChild{
		{Type: "static", Static: config.WebStatic{Root: " /srv/www/a "}},      // 写法不同、同一个目录
		{Type: "static", Static: config.WebStatic{Root: "/srv/stale"}},        // 别的子项留下的值也算已有
		{Type: "static", Static: config.WebStatic{Root: "/home/bob"}},         // 新的
		{Type: "static", Static: config.WebStatic{Root: "/home/bob/./"}},      // 与上一条同一个，不重复列
		{Type: "redirect", Static: config.WebStatic{Root: "/etc/never-used"}}, // 不是静态子项，不看
	}}
	got := newStaticRoots(cfg, ws)
	if len(got) != 1 || filepath.ToSlash(filepath.Clean(got[0])) != "/home/bob" {
		t.Fatalf("应只列出 /home/bob，实际 %v", got)
	}
}

// 启用的 Web 服务端口必须在 1-65535：0 会被运行期当成"没配"整组跳过、界面上却是绿的，
// 超过 65535 则要到重载监听时才失败。停用的不查（不占监听）。
func TestValidateWebServicePortRange(t *testing.T) {
	cfg := domainCfg()
	for _, c := range []struct {
		port    int
		enabled bool
		ok      bool
	}{{0, true, false}, {70000, true, false}, {-1, true, false}, {8443, true, true}, {0, false, true}} {
		ws := wsParent("ws", c.port, wsChild("c", true, "x.example.com"))
		ws.Enabled = c.enabled
		err := validateWebService(cfg, ws, t.TempDir())
		if (err == nil) != c.ok {
			t.Errorf("port=%d enabled=%v：期望通过=%v，实际 %v", c.port, c.enabled, c.ok, err)
		}
	}
}
