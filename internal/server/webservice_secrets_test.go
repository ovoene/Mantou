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

const wsSecretToken = "Bearer TOP-SECRET-UPSTREAM-TOKEN"

// newWebSecretTest 一份带凭证的反代子项：后端请求头里有令牌，开着 Basic 认证（存的是哈希）。
func newWebSecretTest(t *testing.T) (*config.Manager, *gin.Engine, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	manager := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("site-pass")
	if err != nil {
		t.Fatal(err)
	}
	child := config.WebChild{
		ID: "ch1", Enabled: true, Type: "proxy", Domains: []string{"app.example.com"}, TLSMinVersion: "1.2",
		Upstreams: []config.WebUpstream{{URL: "http://10.0.0.5:8080", Weight: 1}},
		Headers:   map[string]string{"Authorization": wsSecretToken},
		Access:    config.WebAccess{BasicAuth: true, BasicAuthUser: "guest", BasicAuthPass: hash},
	}
	if err := manager.Update(func(cfg *config.Config) {
		cfg.WebServices = []config.WebService{{ID: "ws1", Name: "站点", Enabled: true, Port: 18080, IPFamily: "v4",
			Children: []config.WebChild{child}}}
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{deps: Deps{Config: manager, Log: logx.New(logx.Options{})}}
	router := gin.New()
	s.registerResourceRoutes(router.Group(""))
	return manager, router, hash
}

// listWebServices 取列表接口返回的第一条（原样的 JSON 对象，好整条回传）。
func listWebServices(t *testing.T, router http.Handler) (string, map[string]any) {
	t.Helper()
	w := performJSONRequest(router, http.MethodGet, "/webservices", "")
	if w.Code != http.StatusOK {
		t.Fatalf("列表接口 %d：%s", w.Code, w.Body.String())
	}
	var resp struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Data) != 1 {
		t.Fatalf("列表接口返回无法解析：%v %s", err, w.Body.String())
	}
	return w.Body.String(), resp.Data[0]
}

func storedChild(t *testing.T, m *config.Manager) config.WebChild {
	t.Helper()
	return m.Get().WebServices[0].Children[0]
}

// 列表接口不能把后端令牌与口令哈希原样发给前端（审计 S-01）。
func TestWebServicesListMasksSecrets(t *testing.T) {
	manager, router, hash := newWebSecretTest(t)
	body, _ := listWebServices(t, router)
	if strings.Contains(body, "TOP-SECRET") || strings.Contains(body, hash) {
		t.Fatalf("列表接口泄露了凭证：%s", body)
	}
	if !strings.Contains(body, maskedSecret) {
		t.Fatalf("应以占位符表示已设置：%s", body)
	}
	// 脱敏不能改到正在运行的配置上。
	if ch := storedChild(t, manager); ch.Headers["Authorization"] != wsSecretToken || ch.Access.BasicAuthPass != hash {
		t.Fatalf("脱敏改动了共享配置：%+v", ch)
	}
}

// 前端的编辑方式是"拿列表里那一行、改几个字段、整行 PUT 回来"：占位符必须还原成原值，
// 口令哈希也不能被当成明文再哈希一遍。
func TestWebServicesSaveRestoresMaskedSecrets(t *testing.T) {
	manager, router, hash := newWebSecretTest(t)
	_, item := listWebServices(t, router)
	item["name"] = "改了名字"
	raw, _ := json.Marshal(item)
	if w := performJSONRequest(router, http.MethodPut, "/webservices/ws1", string(raw)); w.Code != http.StatusOK {
		t.Fatalf("保存失败 %d：%s", w.Code, w.Body.String())
	}
	ch := storedChild(t, manager)
	if ch.Headers["Authorization"] != wsSecretToken {
		t.Fatalf("请求头没有还原：%q", ch.Headers["Authorization"])
	}
	if ch.Access.BasicAuthPass != hash {
		t.Fatalf("口令哈希没有原样还原：%q", ch.Access.BasicAuthPass)
	}
	if manager.Get().WebServices[0].Name != "改了名字" {
		t.Fatal("其它字段的修改应照常保存")
	}

	// 只换端口：同一台后端，令牌照常沿用。
	child := item["children"].([]any)[0].(map[string]any)
	child["upstreams"] = []any{map[string]any{"url": "http://10.0.0.5:9090", "weight": 1}}
	raw, _ = json.Marshal(item)
	if w := performJSONRequest(router, http.MethodPut, "/webservices/ws1", string(raw)); w.Code != http.StatusOK {
		t.Fatalf("保存失败 %d：%s", w.Code, w.Body.String())
	}
	if storedChild(t, manager).Headers["Authorization"] != wsSecretToken {
		t.Fatal("只换端口不该丢掉令牌")
	}
}

// 后端换到另一台主机时，占位符不能还原成旧令牌：否则一条被盗的会话把后端改成自己的服务器，
// 再从前端发一个请求，存着的令牌就到了对方手里。Basic 口令是访客侧的，不受影响。
func TestWebServicesSaveDoesNotCarryHeadersToNewHost(t *testing.T) {
	manager, router, hash := newWebSecretTest(t)
	_, item := listWebServices(t, router)
	child := item["children"].([]any)[0].(map[string]any)
	child["upstreams"] = []any{map[string]any{"url": "http://attacker.example.net", "weight": 1}}
	raw, _ := json.Marshal(item)
	if w := performJSONRequest(router, http.MethodPut, "/webservices/ws1", string(raw)); w.Code != http.StatusOK {
		t.Fatalf("保存失败 %d：%s", w.Code, w.Body.String())
	}
	ch := storedChild(t, manager)
	if v, ok := ch.Headers["Authorization"]; ok {
		t.Fatalf("换了后端主机，旧令牌不应沿用，实际 %q", v)
	}
	if ch.Access.BasicAuthPass != hash {
		t.Fatal("Basic 口令不应受后端更换影响")
	}
}

// 认不出的子项（新建的、直接调接口构造的）没有可还原的值：占位符一律不能落盘。
// Basic 口令的占位符若被当成明文哈希进去，站点口令就成了 "******"。
func TestWebServicesPlaceholderNeverStored(t *testing.T) {
	manager, router, _ := newWebSecretTest(t)
	_, item := listWebServices(t, router)
	delete(item, "id")
	item["port"] = 18081
	child := item["children"].([]any)[0].(map[string]any)
	child["id"] = "brand-new"
	child["domains"] = []any{"other.example.com"}
	raw, _ := json.Marshal(item)
	w := performJSONRequest(router, http.MethodPost, "/webservices", string(raw))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "口令") {
		t.Fatalf("开着 Basic 认证却没有真实口令，应当 400，实际 %d：%s", w.Code, w.Body.String())
	}
	if n := len(manager.Get().WebServices); n != 1 {
		t.Fatalf("被拒的新建不应落盘，实际 %d 条", n)
	}

	cfg := &config.Config{}
	ws := config.WebService{Children: []config.WebChild{{ID: "x", Headers: map[string]string{"X-Api-Key": maskedSecret}}}}
	restoreWebServiceSecrets(cfg, &ws)
	if _, ok := ws.Children[0].Headers["X-Api-Key"]; ok {
		t.Fatal("没有可还原的值时，请求头占位符应被丢弃")
	}
}
