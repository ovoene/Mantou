package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// 审计 L-04：Web 服务与消息路由保存时会查"这个域名是不是面板的"，反方向却没人查——
// 先给 Web 服务配上一个域名、再把面板域名改成它，两边都能保存成功。
func TestCheckPanelDomainUnclaimed(t *testing.T) {
	cfg := domainCfg()
	cfg.WebServices = []config.WebService{
		wsParent("ws-on", 443, wsChild("on", true, "site.example.com")),
		{ID: "ws-off", Name: "停用", Enabled: false, Port: 8443, Children: []config.WebChild{wsChild("off", true, "idle.example.com")}},
	}
	cfg.Webhook.Enabled = true
	cfg.Webhook.Domain = "hook.example.com"
	cases := map[string]string{
		"Site.Example.com": "Web 服务",
		"hook.example.com": "消息路由",
		"idle.example.com": "", // 停用的父项不占监听
		"free.example.com": "",
	}
	for domain, want := range cases {
		err := checkPanelDomainUnclaimed(cfg, domain)
		if want == "" && err != nil {
			t.Errorf("%s 应可用，实际 %v", domain, err)
		}
		if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s 应因 %s 占用被拒，实际 %v", domain, want, err)
		}
	}
}

// 接在设置接口上：被占用的域名不能保存为面板域名。
func TestUpdateSettingsRejectsPanelDomainClaimedByWebService(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Update(func(c *config.Config) {
		c.WebServices = []config.WebService{wsParent("ws1", 443, wsChild("c1", true, "site.example.com"))}
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{deps: Deps{Config: manager, Log: logx.New(logx.Options{}), RestartPanel: func() {}}}
	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)
	ctx.Request = httptest.NewRequest(http.MethodPut, "/settings",
		strings.NewReader(`{"panel":{"https":{"enabled":true,"certId":"x","domain":"site.example.com"}}}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	s.handleUpdateSettings(ctx)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Web 服务") {
		t.Fatalf("被 Web 服务占用的域名应当 400 并指出占用方，实际 %d：%s", w.Code, w.Body.String())
	}
	if manager.Get().Panel.HTTPS.Enabled {
		t.Fatal("被拒的设置不应落盘")
	}
}
