package auth

import (
	"net/http"
	"net/url"
	"strings"
)

// 面板会话 Cookie 的名字。定义在这里而不是 internal/server，是因为 Web 服务的反向代理
// 也要认得它们（见 StripPanelCookies），而 webservice 不能反向依赖 server 包。
// 三个名字各自的角色见 internal/server/middleware.go 那一段说明。
const (
	PanelCookie       = "mantou_sess"           // 非 TLS 连接（写 + 读）
	PanelCookieSecure = "__Host-mantou_session" // TLS 连接（写 + 读）
	PanelCookieLegacy = "mantou_session"        // 修复前的旧名字（只读，永不写入）
)

// PanelCookieNames 全部三个面板会话 Cookie 名。
var PanelCookieNames = [3]string{PanelCookie, PanelCookieSecure, PanelCookieLegacy}

// isLiveValue 面板读 Cookie 时走的是 gin 的 c.Cookie，它会先做一次 URL 解码，
// 所以原值与解码后的值都试一遍，免得一条编码过的会话从这里溜过去。
func isLiveValue(v string, isLive func(string) bool) bool {
	if v == "" {
		return false
	}
	if isLive(v) {
		return true
	}
	if u, err := url.QueryUnescape(v); err == nil && u != v {
		return isLive(u)
	}
	return false
}

func isPanelCookie(name string) bool {
	for _, n := range PanelCookieNames {
		if name == n {
			return true
		}
	}
	return false
}

// StripPanelCookies 从请求头里删掉"本机面板正在使用的"会话 Cookie，其余 Cookie 一个字节都不动。
//
// 为什么需要：Cookie 不按端口隔离。用同一个主机名访问面板（:25666）与本机某个反代站点
// （:443）时，浏览器会把面板的会话 Cookie 一并带给那个站点，反代若原样转发，后端应用
// 就拿到了一条可以直接重放的面板会话。后端可能是第三方程序、可能记录请求头、也可能
// 已被攻破——面板的凭据不该出现在那里。
//
// 为什么不按名字一刀切：反代的后端也可能是另一台 mantou 面板，它的会话 Cookie 与本机
// 同名。按名字删会让那台面板永远登录不上。isLive 判断一个 Cookie 值是不是本机会话表里
// 的一条活会话——只有那些拿去重放才能登进本机面板，才需要删；别处签发的原样转发。
// 不看签名而看会话表：用本机完整备份恢复出来的实例与本机共用签名密钥，但会话表各在
// 各的内存里，按会话表判断不会误伤它。isLive 为 nil（本进程没有面板会话表）时什么都不删。
//
// 逐段切分而不是 r.Cookies() 再重新序列化：后者会按 Go 的规则改写值（丢弃不合规的段、
// 去引号），后端看到的 Cookie 会与浏览器发出的不一致。
func StripPanelCookies(h http.Header, isLive func(token string) bool) {
	if isLive == nil {
		return
	}
	vals := h.Values("Cookie")
	if len(vals) == 0 {
		return
	}
	var kept []string
	removed := false
	for _, line := range vals {
		for _, part := range strings.Split(line, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			name, val := p, ""
			if i := strings.IndexByte(p, '='); i >= 0 {
				name, val = strings.TrimSpace(p[:i]), strings.Trim(strings.TrimSpace(p[i+1:]), `"`)
			}
			if isPanelCookie(name) && isLiveValue(val, isLive) {
				removed = true
				continue
			}
			kept = append(kept, p)
		}
	}
	if !removed {
		return
	}
	if len(kept) == 0 {
		h.Del("Cookie")
		return
	}
	h.Set("Cookie", strings.Join(kept, "; "))
}
