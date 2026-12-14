package server

import (
	"strings"
	"testing"

	"mantou/internal/config"
)

func TestNormalizeEntryPath(t *testing.T) {
	domains := []string{"i.ovoeve.com", "vault.example.com"}
	cases := map[string]string{
		"":                  "",
		"  ":                "",
		"/":                 "",
		"//":                "",
		"gate":              "/gate",
		"  /gate  ":         "/gate",
		"/gate/":            "/gate/",
		"a/b":               "/a/b",
		"/abc_DEF-123.~xyz": "/abc_DEF-123.~xyz",
		// 多余的斜杠
		"//gate":  "/gate",
		"///a//b": "/a/b",
		"/gate//": "/gate/",
		// 查询串与片段
		"/gate?from=x": "/gate",
		"gate#top":     "/gate",
		// 完整网址
		"https://i.ovoeve.com/gate":        "/gate",
		"http://i.ovoeve.com:18788/gate":   "/gate",
		"https://I.OVOEVE.COM/gate/?a=1#b": "/gate/",
		"https://other.example.org/x":      "/x", // 网址里写的是哪个域名都无所谓，只取路径
		"https://i.ovoeve.com":             "",
		"https://i.ovoeve.com/":            "",
		// 「域名 + 路径」：只认本子项的前端域名
		"i.ovoeve.com/gate":       "/gate",
		"I.OVOEVE.COM./gate":      "/gate",
		"i.ovoeve.com:18788/gate": "/gate",
		"vault.example.com/a/b":   "/a/b",
		"i.ovoeve.com":            "",
		"v1.2/x":                  "/v1.2/x", // 不是本子项的域名：当路径处理，不吃掉
		"other.example.org/x":     "/other.example.org/x",
		// 只认 http / https 网址；别的协议不猜，留给校验报错
		"HTTPS://i.ovoeve.com/gate": "/gate",
		"abc://i.ovoeve.com/gate":   "/abc:/i.ovoeve.com/gate",
		// 网址里的编码保留原样（不解码成 "/" 改掉路径含义），交给校验拒掉 "%"
		"https://i.ovoeve.com/a%2Fb": "/a%2Fb",
	}
	for in, want := range cases {
		if got := normalizeEntryPath(in, domains); got != want {
			t.Errorf("normalizeEntryPath(%q) = %q，期望 %q", in, got, want)
		}
	}
}

func TestCheckEntryPath(t *testing.T) {
	ok := []string{"", "/", "/gate", "/gate/", "/a/b/c", "/abc_DEF-123.~xyz", "/" + strings.Repeat("a", maxEntryPathLen-1)}
	for _, p := range ok {
		if err := checkEntryPath(p); err != nil {
			t.Errorf("checkEntryPath(%q) 报错 %v，期望通过", p, err)
		}
	}
	bad := []string{
		"gate",       // 没有开头的 /（规范化会补，这里测的是兜底）
		"//evil.com", // 协议相对
		"/a//b",      // 空段
		"/a/../b",    // 回溯
		"/./a",       // 当前目录段
		"/a?b=1",     // 查询串
		"/a#b",       // 片段
		"/a%2Fb",     // 编码
		"/a b",       // 空白
		"/中文",        // 非 ASCII
		"/a\\b",      // 反斜杠
		"/abc:/x",    // 非 http 网址整理后留下的冒号
		"/" + strings.Repeat("a", maxEntryPathLen), // 超长
	}
	for _, p := range bad {
		if err := checkEntryPath(p); err == nil {
			t.Errorf("checkEntryPath(%q) 通过了，期望拒绝", p)
		}
	}
}

// 保存链路：normalize 之后 validate，规范化的结果能过校验、非法值被拦下且报错里点名子项。
func TestValidateWebServiceEntryPath(t *testing.T) {
	cfg := &config.Config{}
	mk := func(entry string) config.WebService {
		return config.WebService{
			ID: "ws1", Port: 18788,
			Children: []config.WebChild{{
				ID: "c1", Note: "Passw", Type: "proxy", Domains: []string{"vault.example.com"},
				EntryPath: entry,
				Upstreams: []config.WebUpstream{{URL: "http://192.168.8.2:8788", Weight: 1}},
			}},
		}
	}

	ws := mk("gate-0123456789abcdef")
	normalizeWebService(&ws)
	if got := ws.Children[0].EntryPath; got != "/gate-0123456789abcdef" {
		t.Fatalf("规范化后 EntryPath = %q", got)
	}
	if err := validateWebService(cfg, ws, t.TempDir()); err != nil {
		t.Fatalf("合法个性路径被拒：%v", err)
	}

	// 粘贴完整网址：保存链路上同样取出路径（域名大小写与末尾点由 normalizeWebService 先规范）。
	ws = mk("https://Vault.Example.com:18788//gate-0123456789abcdef?x=1")
	normalizeWebService(&ws)
	if got := ws.Children[0].EntryPath; got != "/gate-0123456789abcdef" {
		t.Fatalf("完整网址规范化后 EntryPath = %q", got)
	}
	if err := validateWebService(cfg, ws, t.TempDir()); err != nil {
		t.Fatalf("规范化后的个性路径被拒：%v", err)
	}

	// 非反代子项上残留的个性路径（填过再切了类型）保存时清掉，哪怕它本身不合法——
	// 面板上那个输入框只在反代下显示，留着就是一个找不到在哪改的报错。
	for _, typ := range []string{"static", "redirect"} {
		ws = mk("/中文 不合法")
		ws.Children[0].Type = typ
		ws.Children[0].Static.Root = t.TempDir()
		ws.Children[0].Redirect.Target = "https://example.com"
		normalizeWebService(&ws)
		if got := ws.Children[0].EntryPath; got != "" {
			t.Fatalf("%s 子项的个性路径没被清掉：%q", typ, got)
		}
		if err := validateWebService(cfg, ws, t.TempDir()); err != nil && strings.Contains(err.Error(), "个性路径") {
			t.Fatalf("%s 子项因看不见的个性路径被拒：%v", typ, err)
		}
	}

	ws = mk("/a/../b")
	normalizeWebService(&ws)
	err := validateWebService(cfg, ws, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "个性路径") || !strings.Contains(err.Error(), "Passw") {
		t.Fatalf("非法个性路径的报错 = %v，期望点名子项与个性路径", err)
	}
}
