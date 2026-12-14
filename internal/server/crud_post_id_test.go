package server

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// POST 新建时，请求体里的 id 是客户端给的：normalize 必须看不到它。原先它要等
// normalize、validate 都跑完才被换成新 ID，于是带上别人的 ID 就能让占位符被还原成
// 那一条的真实凭证、复制进新建的条目里。

func TestCreateWithForgedIDDoesNotCloneWebServiceSecrets(t *testing.T) {
	manager, router, _ := newWebSecretTest(t)
	_, item := listWebServices(t, router) // id 还是 ws1，凭证全是占位符
	item["port"] = 18082
	ch := item["children"].([]any)[0].(map[string]any)
	ch["domains"] = []any{"clone.example.com"}
	ch["access"].(map[string]any)["basicAuth"] = false
	raw, _ := json.Marshal(item)
	if w := performJSONRequest(router, http.MethodPost, "/webservices", string(raw)); w.Code != http.StatusOK {
		t.Fatalf("新建失败 %d：%s", w.Code, w.Body.String())
	}
	cfg := manager.Get()
	if len(cfg.WebServices) != 2 {
		t.Fatalf("应有两条服务，实际 %d", len(cfg.WebServices))
	}
	orig, clone := cfg.WebServices[0], cfg.WebServices[1]
	if clone.ID == orig.ID {
		t.Fatal("新建的条目沿用了请求体里的 ID")
	}
	if v, ok := clone.Children[0].Headers["Authorization"]; ok {
		t.Fatalf("伪造 ID 把别人的令牌复制进了新条目：%q", v)
	}
	if clone.Children[0].Access.BasicAuthPass != "" {
		t.Fatal("伪造 ID 把别人的口令哈希复制进了新条目")
	}
	if clone.Children[0].ID == orig.Children[0].ID {
		t.Fatalf("两条服务的子项 ID 撞在一起：%s", clone.Children[0].ID)
	}
}

func TestCredentialPlaceholderRestore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Update(func(c *config.Config) {
		c.Credentials = []config.Credential{{ID: "cr1", Name: "主账号", Provider: "cloudflare",
			Secrets: map[string]string{"apiToken": "REAL-TOKEN"}}}
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{deps: Deps{Config: manager, Log: logx.New(logx.Options{})}}
	router := gin.New()
	s.registerResourceRoutes(router.Group(""))

	// 伪造 ID 新建：占位符不能被还原，也不能原样落盘。
	w := performJSONRequest(router, http.MethodPost, "/credentials",
		`{"id":"cr1","name":"克隆","provider":"cloudflare","secrets":{"apiToken":"******"}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("新建失败 %d：%s", w.Code, w.Body.String())
	}
	clone := manager.Get().Credentials[1]
	if v, ok := clone.Secrets["apiToken"]; ok {
		t.Fatalf("新建的凭证不该带上别人的密钥或占位符，实际 %q", v)
	}

	// 同一服务商下编辑：照常还原。
	if w := performJSONRequest(router, http.MethodPut, "/credentials/cr1",
		`{"name":"改名","provider":"cloudflare","secrets":{"apiToken":"******"}}`); w.Code != http.StatusOK {
		t.Fatalf("保存失败 %d：%s", w.Code, w.Body.String())
	}
	if got := manager.Get().Credentials[0].Secrets["apiToken"]; got != "REAL-TOKEN" {
		t.Fatalf("同服务商编辑应还原密钥，实际 %q", got)
	}

	// 换了服务商：不还原，免得把 A 家的密钥发给 B 家。
	if w := performJSONRequest(router, http.MethodPut, "/credentials/cr1",
		`{"name":"改名","provider":"godaddy","secrets":{"apiToken":"******"}}`); w.Code != http.StatusOK {
		t.Fatalf("保存失败 %d：%s", w.Code, w.Body.String())
	}
	if v, ok := manager.Get().Credentials[0].Secrets["apiToken"]; ok {
		t.Fatalf("换服务商后不应沿用旧密钥，实际 %q", v)
	}
}
