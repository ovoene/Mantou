package server

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
)

// TestImportSanitizesAppearance 锁定导入路径上的外观校验：
// 整份配置由 Replace 原子替换，不经过保存外观接口的 sanitizeAppearance，
// 所以导入流程必须自己补跑一遍——否则手改过的、来自旧版本或第三方的备份
// 能把不认识的吉祥物、javascript: 背景图、越界数值直接写进配置。
func TestImportSanitizesAppearance(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("MANTOU_MASTER_KEY", "")

	source, sourceManager, sourceDir := newE2EEnv(t)
	seedFullConfig(t, sourceManager, sourceDir)
	// 直接改源配置：手工编辑 config.json 就是这个效果，不经过任何接口校验。
	if err := sourceManager.Update(func(cfg *config.Config) {
		a := &cfg.Settings.Appearance
		a.Mascot = "unicorn"
		a.ThemeMode = "neon"
		a.Background = config.AppearanceBackground{Type: "image", Value: "javascript:alert(1)", Blur: 999}
		a.Card.Radius = 999
	}); err != nil {
		t.Fatal(err)
	}
	backup := exportBackup(t, source)

	target, targetManager, _ := newE2EEnv(t)
	seedLocalAdmin(t, targetManager)
	if rec := importBackup(t, target, backup); rec.Code != http.StatusOK {
		t.Fatalf("导入失败: %d %s", rec.Code, rec.Body.String())
	}

	a := targetManager.Snapshot().Settings.Appearance
	if a.Mascot != "cat" {
		t.Errorf("不认识的吉祥物导入后是 %q，应回落到 cat", a.Mascot)
	}
	if a.ThemeMode != "auto" {
		t.Errorf("非法主题模式导入后是 %q，应回落到 auto", a.ThemeMode)
	}
	if a.Background.Value != "" {
		t.Errorf("不安全的背景图引用导入后是 %q，应被清空", a.Background.Value)
	}
	if a.Background.Blur != 40 || a.Card.Radius != 40 {
		t.Errorf("越界数值没有夹回范围：背景模糊 %d、卡片圆角 %d，应均为 40", a.Background.Blur, a.Card.Radius)
	}
}

// TestImportKeepsValidMascot 合法的吉祥物必须原样随备份过去：校验只纠正非法值，不能把用户的选择重置掉。
func TestImportKeepsValidMascot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("MANTOU_MASTER_KEY", "")

	source, sourceManager, sourceDir := newE2EEnv(t)
	seedFullConfig(t, sourceManager, sourceDir)
	if err := sourceManager.Update(func(cfg *config.Config) {
		cfg.Settings.Appearance.Mascot = "panda"
	}); err != nil {
		t.Fatal(err)
	}
	backup := exportBackup(t, source)

	target, targetManager, _ := newE2EEnv(t)
	seedLocalAdmin(t, targetManager)
	if rec := importBackup(t, target, backup); rec.Code != http.StatusOK {
		t.Fatalf("导入失败: %d %s", rec.Code, rec.Body.String())
	}
	if got := targetManager.Snapshot().Settings.Appearance.Mascot; got != "panda" {
		t.Errorf("吉祥物导入后是 %q，应为 panda", got)
	}
}
