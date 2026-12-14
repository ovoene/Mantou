package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// 登录设备管理：看得见「现在有哪些地方登录着这个面板」，并能把可疑的那条踢下去。
//
// 会话表本来只在改密码时才整体清空（见 revokeAll）。怀疑某台设备不该在线时，
// 管理员除了改密码或重启面板没有别的办法，而且也看不到到底有几处登录着。
// 这里把表里已有的信息摆出来，再加两个动作：
//   - 踢掉某一条：对方下一次请求即收到 401、回到登录页；
//   - 注销其他所有设备：只留当前这台浏览器。
//
// 两个动作都不需要再验一次密码：它们只会让别人掉线，不会让任何人多拿到权限——
// 被盗的会话最多能把管理员踢下线，而管理员重新登录后照样可以把它踢回去，
// 真要切断还得改密码（改密码会顺带注销所有其他会话）。

// handleListSessions 列出仍有效的登录会话。当前会话排第一并带 current 标记。
func (s *Server) handleListSessions(c *gin.Context) {
	cfg := s.deps.Config.Snapshot()
	idle := time.Duration(cfg.Auth.SessionIdleMinutes) * time.Minute
	respondOK(c, gin.H{
		"sessions": s.sessions.list(s.extractToken(c), idle),
		// 服务器此刻的时间：前端据此显示「3 分钟前」。拿浏览器自己的时钟去减，
		// 两边的时钟差（虚拟机休眠、时区设错）会原样显示成「几小时前」或负数。
		"now": time.Now().Unix(),
	})
}

// handleRevokeSession 把一条会话踢下线。编号放在请求体里：它虽然不是凭据，
// 也没有理由进地址栏与访问日志。
func (s *Server) handleRevokeSession(c *gin.Context) {
	var req struct {
		ID string `json:"id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		respondError(c, http.StatusBadRequest, "缺少会话编号")
		return
	}
	removed, self := s.sessions.revokeID(strings.TrimSpace(req.ID), s.extractToken(c))
	if self {
		respondError(c, http.StatusBadRequest, "这是当前正在使用的会话，如需退出请点「退出登录」")
		return
	}
	if !removed {
		respondError(c, http.StatusNotFound, "该会话已不存在（可能已退出或过期）")
		return
	}
	if s.deps.Log != nil {
		s.deps.Log.Warn("已将一处登录设备踢下线", "operator", operator(c), "ip", c.ClientIP())
	}
	respondOK(c, gin.H{"ok": true})
}

// handleRevokeOtherSessions 注销除当前浏览器以外的所有会话，返回被注销的条数。
func (s *Server) handleRevokeOtherSessions(c *gin.Context) {
	cur := s.extractToken(c)
	if cur == "" {
		// 走到这里说明鉴权中间件放行了一条拿不到令牌的请求——不应发生；
		// 真发生了也绝不能把空串传给 revokeAll（那会连调用方自己一起清掉）。
		respondError(c, http.StatusUnauthorized, "会话无效")
		return
	}
	n := s.sessions.revokeAll(cur)
	if s.deps.Log != nil && n > 0 {
		s.deps.Log.Warn("已注销其他所有登录设备", "operator", operator(c), "ip", c.ClientIP(), "count", n)
	}
	respondOK(c, gin.H{"ok": true, "revoked": n})
}
