package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
)

// handleGetAppearance 返回当前外观配置。
func (s *Server) handleGetAppearance(c *gin.Context) {
	cfg := s.deps.Config.Snapshot()
	respondOK(c, cfg.Settings.Appearance)
}

// handleUpdateAppearance 覆盖保存外观配置（对应需求 §6.6）。
// 前端传入完整的 Appearance 对象，这里做基本范围校验后整体替换。
func (s *Server) handleUpdateAppearance(c *gin.Context) {
	var in config.Appearance
	if err := c.ShouldBindJSON(&in); err != nil {
		respondError(c, http.StatusBadRequest, "请求参数无效")
		return
	}
	sanitizeAppearance(&in)

	// 保存前快照旧的背景引用：仅当旧值为 data/uploads 物理文件引用，且与新值不同
	// （换图或改为渐变）时，才在配置落盘后回收旧文件。
	old := s.deps.Config.Snapshot().Settings.Appearance.Background

	err := s.deps.Config.Update(func(cfg *config.Config) {
		cfg.Settings.Appearance = in
	})
	if err != nil {
		respondError(c, http.StatusInternalServerError, "保存外观失败")
		return
	}

	// 关键：先确保新配置已成功落盘，再删除旧背景图文件。
	// 这样即便删文件失败，配置仍指向有效的新图；不会出现「旧图已删、新图未落盘」的孤儿/断引用。
	if s.deps.DataDir != "" &&
		strings.HasPrefix(old.Value, "/uploads/") && old.Value != in.Background.Value {
		_ = removeBackgroundFile(s.deps.DataDir, old.Value)
	}

	respondOK(c, in)
}

// validMascots 可选的吉祥物形象，第一个是默认值。
// 与前端 web/src/stores/appearanceTypes.ts 的 MASCOTS 必须一致。
var validMascots = []string{"cat", "dog", "bunny", "panda", "chick"}

// sanitizeAppearance 修正越界数值，避免前端异常值破坏界面。
func sanitizeAppearance(a *config.Appearance) {
	// 吉祥物只收认得的几种，其余（空串、手改的值、导入的第三方备份）一律回落到默认。
	if !slices.Contains(validMascots, a.Mascot) {
		a.Mascot = validMascots[0]
	}

	if a.ThemeMode != "light" && a.ThemeMode != "dark" && a.ThemeMode != "auto" {
		a.ThemeMode = "auto"
	}

	// 背景图只收站内上传（/uploads/...）或 https 外链（审计 S-07）：导入一份第三方外观备份
	// 不该能把 javascript:、data:、http: 或夹着控制字符的值写进配置。不合格就清空，
	// 界面上表现为"没设背景图"，比渲染一个来路不明的值安全。
	if a.Background.Type == "image" && !safeBackgroundRef(a.Background.Value) {
		a.Background.Value = ""
	}
	a.Background.Blur = clampInt(a.Background.Blur, 0, 40)
	a.Background.OverlayOpacity = clampFloat(a.Background.OverlayOpacity, 0, 1)

	a.Card.Opacity = clampFloat(a.Card.Opacity, 0, 1)
	a.Card.Blur = clampInt(a.Card.Blur, 0, 40)
	a.Card.Radius = clampInt(a.Card.Radius, 0, 40)

	if a.Font.Scale == 0 {
		a.Font.Scale = 1
	}
	a.Font.Scale = clampFloat(a.Font.Scale, 0.8, 1.6)
	if a.Font.Weight != 0 {
		a.Font.Weight = clampInt(a.Font.Weight, 300, 700)
	}
}

// safeBackgroundRef 判断背景图引用是否可用：/uploads/ 下的站内路径或 https 外链，且不含控制字符与引号、反斜杠。
func safeBackgroundRef(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	if strings.ContainsAny(v, `"'\<>`) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	if strings.HasPrefix(v, "/uploads/") {
		return !strings.Contains(v, "..")
	}
	return len(v) > len("https://") && strings.EqualFold(v[:len("https://")], "https://")
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
