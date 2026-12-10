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

// 只提交 security 里的其他项、没带 blockPrivateNetwork 时，内网防护不得被顺手关掉。
// 早先这个字段按值接收，「没带」与「关掉」分不出来。
func TestUpdateSettingsKeepsBlockPrivateNetworkWhenOmitted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := config.NewManager(filepath.Join(t.TempDir(), "config.json"))
	if err := cfg.Load(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Update(func(c *config.Config) { c.Settings.Security.BlockPrivateNetwork = true }); err != nil {
		t.Fatal(err)
	}
	s := &Server{deps: Deps{Config: cfg, Log: logx.New(logx.Options{})}}

	put := func(body string) {
		t.Helper()
		w := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(w)
		ctx.Request = httptest.NewRequest(http.MethodPut, "/settings", strings.NewReader(body))
		ctx.Request.Header.Set("Content-Type", "application/json")
		s.handleUpdateSettings(ctx)
		if w.Code != http.StatusOK {
			t.Fatalf("%s → %d: %s", body, w.Code, w.Body.String())
		}
	}

	put(`{"security":{}}`)
	if !cfg.Snapshot().Settings.Security.BlockPrivateNetwork {
		t.Fatal("没带 blockPrivateNetwork 的提交把内网防护关掉了")
	}
	put(`{"security":{"blockPrivateNetwork":false}}`)
	if cfg.Snapshot().Settings.Security.BlockPrivateNetwork {
		t.Fatal("明确提交 false 时应当关闭")
	}
}
