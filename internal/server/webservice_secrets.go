package server

import (
	"net/url"
	"strings"

	"mantou/internal/config"
)

// Web 服务列表接口里的两类凭证（审计 S-01）：
//
//	子项的自定义请求头  反代逐请求带给后端，常见形态就是 Authorization: Bearer …、X-Api-Key。
//	                   落盘时按凭证加密（config 的 aadWebHeader），接口却原样回给了前端。
//	Basic 认证口令哈希  bcrypt 哈希，拿去离线猜口令；界面只用它判断"是否已设置"。
//
// 面板里其它带凭证的资源（域名服务商凭证、通知目标、ACME 账户）都是"列表脱敏、保存时
// 按占位符还原"，导出备份另要求复核密码；Web 服务是唯一的例外——光凭一条会话，
// 列表接口就把这些值全给了出去，等于绕开了导出那道复核。
//
// 个性路径（EntryPath）同样按凭证加密落盘，但列表里的前端地址链接要用它拼出入口，
// 它本来就是要给管理员看、点得开的东西，所以不在脱敏之列。

// maskWebServices 返回脱敏后的副本。子项切片与请求头 map 都重新分配：
// 传进来的是共享配置快照，原地改就改到了正在运行的配置上。
func maskWebServices(source []config.WebService) []config.WebService {
	out := append([]config.WebService(nil), source...)
	for i := range out {
		if len(out[i].Children) == 0 {
			continue
		}
		children := append([]config.WebChild(nil), out[i].Children...)
		for j := range children {
			ch := &children[j]
			if ch.Access.BasicAuthPass != "" {
				ch.Access.BasicAuthPass = maskedSecret
			}
			if len(ch.Headers) > 0 {
				masked := make(map[string]string, len(ch.Headers))
				for k := range ch.Headers {
					masked[k] = maskedSecret
				}
				ch.Headers = masked
			}
		}
		out[i].Children = children
	}
	return out
}

// restoreWebServiceSecrets 把保存请求里的脱敏占位符还原成已存储的真实值，
// 返回因后端主机更换而没有沿用的请求头（"子项 的请求头 名称"，只有名字、没有值）。
//
// 只在同一个 Web 服务、同一个子项 ID 下还原：子项 ID 全局唯一（见 normalizeWebChildIDs），
// 认不出的子项（新建的、直接调接口构造的）没有可还原的值，占位符一律不能落盘——
// Basic 口令的占位符若被当成明文哈希进去，站点口令就成了 "******"。
//
// 请求头只在后端主机没换时还原，与通知目标"地址改了就不沿用旧凭证"同一个道理
// （见 restoreTargetSecrets）：它们是发往这台后端的凭证。否则一条被盗的会话把后端改成
// 自己的服务器、请求头原样留着占位符，再从前端发一个请求，存着的令牌就送到了对方手里，
// 脱敏形同虚设。只换端口、协议或路径不算换主机。界面上没有编辑请求头的地方，
// 所以换了主机时丢弃占位符（调用方记一条日志）而不是报错——报错的话，用户在界面上改后端地址
// 会被一个界面上改不了的东西挡住。
//
// Basic 口令不受后端更换影响：它是访客进站时校验的，不会发给后端。
func restoreWebServiceSecrets(cfg *config.Config, ws *config.WebService) (dropped []string) {
	var stored *config.WebService
	if cfg != nil && ws.ID != "" {
		for i := range cfg.WebServices {
			if cfg.WebServices[i].ID == ws.ID {
				stored = &cfg.WebServices[i]
				break
			}
		}
	}
	prevByID := make(map[string]*config.WebChild)
	if stored != nil {
		for j := range stored.Children {
			prevByID[stored.Children[j].ID] = &stored.Children[j]
		}
	}
	for i := range ws.Children {
		ch := &ws.Children[i]
		prev := prevByID[strings.TrimSpace(ch.ID)]
		if ch.Access.BasicAuthPass == maskedSecret {
			ch.Access.BasicAuthPass = ""
			if prev != nil {
				ch.Access.BasicAuthPass = prev.Access.BasicAuthPass
			}
		}
		sameHosts := prev != nil && upstreamHostsWithin(ch.Upstreams, prev.Upstreams)
		for k, v := range ch.Headers {
			if v != maskedSecret {
				continue
			}
			if sameHosts {
				if old, ok := prev.Headers[k]; ok {
					ch.Headers[k] = old
					continue
				}
			}
			delete(ch.Headers, k)
			if prev != nil {
				dropped = append(dropped, childLabel(*ch)+" 的请求头 "+k)
			}
		}
	}
	return dropped
}

// upstreamHostsWithin 报告 next 里每个后端的主机名是否都出现在 prev 里（不区分大小写，
// 不看协议、端口与路径）。认不出主机名的地址按"换了主机"算。
func upstreamHostsWithin(next, prev []config.WebUpstream) bool {
	known := make(map[string]bool, len(prev))
	for _, u := range prev {
		if h := upstreamHost(u.URL); h != "" {
			known[h] = true
		}
	}
	for _, u := range next {
		h := upstreamHost(u.URL)
		if h == "" || !known[h] {
			return false
		}
	}
	return true
}

func upstreamHost(raw string) string {
	u, err := url.Parse(normalizeBackendURL(strings.TrimSpace(raw)))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}
