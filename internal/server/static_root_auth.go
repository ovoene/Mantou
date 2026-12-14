package server

import (
	"net/http"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"mantou/internal/config"
)

// 静态站点根目录的密码复核（审计 N-03）。
//
// 静态站点就是"把服务器上这个目录发到公网上"。CheckStaticRoot 挡住的是一份系统目录名单，
// 名单之外的一切——某个用户的家目录、另一个程序的安装目录、挂在 /mnt 下的备份盘——
// 都只能交给管理员自己判断。问题在于"管理员"在这里只是"手里有一条会话的人"：
// 一条被盗的 Cookie 就能新建一个静态站点、把根目录指到想读的地方，再从前端把文件一件件
// 下载走。这和加密导出、导出证书私钥是同一类事——把服务器上的东西拿出去，
// 那几处都要求当场再交一遍当前密码，这里原先不要求。
//
// 做法与上传更新包那条一样（见 api_update_auth.go）：保存前先验一次密码，
// 通过了给这条会话发一份一次性授权，紧接着那一次"引入了新根目录"的保存用掉它。
// 只有**引入新根目录**的保存才问：改名、改域名、开关子项、改缓存这些占绝大多数的保存
// 不受影响；根目录已经出现在当前配置里（哪个服务、哪个子项、启用与否都算）的不算新，
// 因为它当初就是这样验过才进来的。导入备份另有一道本机管理员密码校验，不经过这里。

// staticRootKey 根目录的比较口径：去首尾空白、Clean；Windows 上路径不分大小写。
func staticRootKey(root string) string {
	root = strings.TrimSpace(root)
	if root == "" {
		return ""
	}
	root = filepath.Clean(root)
	if runtime.GOOS == "windows" {
		root = strings.ToLower(root)
	}
	return root
}

// newStaticRoots 返回 ws 里那些当前配置中还没有的静态根目录（原样写法，去重排序）。
func newStaticRoots(cfg *config.Config, ws *config.WebService) []string {
	known := make(map[string]bool)
	if cfg != nil {
		for _, svc := range cfg.WebServices {
			for _, ch := range svc.Children {
				if k := staticRootKey(ch.Static.Root); k != "" {
					known[k] = true
				}
			}
		}
	}
	seen := make(map[string]bool)
	var out []string
	for _, ch := range ws.Children {
		if ch.Type != "static" {
			continue
		}
		k := staticRootKey(ch.Static.Root)
		if k == "" || known[k] || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, strings.TrimSpace(ch.Static.Root))
	}
	sort.Strings(out)
	return out
}

// errStaticRootReauth 引入了新根目录、这条会话手上却没有授权。
// 403 而不是 401：会话是好的，401 会被前端拦截器当成登录失效把人踢回登录页。
type errStaticRootReauth struct{ roots []string }

func (e errStaticRootReauth) Error() string {
	return "设置新的静态站点根目录需要先验证当前密码：" + strings.Join(e.roots, "、")
}

func (errStaticRootReauth) httpStatus() int { return http.StatusForbidden }

// authorizeStaticRoots 是 Web 服务 CRUD 的 authorize 钩子，跑在写锁里、校验之后。
//
// 放在写锁里、而不是处理器开头：
//   - 比对用的是写锁下的最新配置，并发的另一个保存刚引入的根目录在这里已经算"已有"；
//   - 授权只在这次保存确定要落盘时才用掉。放在校验之前的话，一次端口冲突就会白白
//     烧掉一份授权，用户改完端口再存，又得重新输一遍密码。
func (s *Server) authorizeStaticRoots(c *gin.Context, cfg *config.Config, ws *config.WebService) error {
	roots := newStaticRoots(cfg, ws)
	// 手上有授权就一并用掉，哪怕这次其实用不着：前端的判断只会比这里严（见 WebServices.vue
	// 的 rootKey），它多问了一次密码时，这份授权不该在之后几分钟里一直挂着，
	// 让下一次真引入新目录的保存不问密码就过去。
	granted := s.staticRootAuth.consume(s.reauthKey(c), time.Now())
	if len(roots) == 0 {
		return nil
	}
	if !granted {
		return errStaticRootReauth{roots: roots}
	}
	if s.deps.Log != nil {
		s.deps.Log.Info("Web 服务：已凭密码复核引入新的静态站点根目录", "service", ws.Name,
			"roots", strings.Join(roots, "、"), "operator", operator(c), "ip", c.ClientIP())
	}
	return nil
}

// handleStaticRootAuth 保存引入新根目录的 Web 服务之前验一次当前密码，通过则发一份一次性授权。
// 失败计数与其余几处复核共用（见 reauth.go）。
func (s *Server) handleStaticRootAuth(c *gin.Context) {
	if !s.reauthAllowed(c) {
		return
	}
	defer s.reauthDone(c)
	var req selfUpdateAuthReq
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, "请求参数无效")
		return
	}
	cfg := s.deps.Config.Snapshot()
	if !adminCredentialsOK(cfg.Auth, req.Account, req.Password) {
		s.reauthFail(c)
		s.deps.Log.Warn("Web 服务：设置静态站点根目录前的密码验证失败", "operator", operator(c), "ip", c.ClientIP())
		respondError(c, http.StatusForbidden, "密码不正确")
		return
	}
	s.reauthOK(c)
	now := time.Now()
	until := s.staticRootAuth.grant(s.reauthKey(c), now)
	respondOK(c, gin.H{"expiresIn": int(until.Sub(now) / time.Second)})
}
