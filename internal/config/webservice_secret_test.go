package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 这两个常量同时充当测试数据与"明文有没有漏进 config.json"的搜索串。
const (
	testWebEntryPath = "/gate-明文不得落盘-9J0K"
	testWebHeader    = "Bearer 反代请求头明文不得落盘-1L2M"
)

func webServiceWithSecrets() WebService {
	return WebService{
		ID: "ws1", Name: "Passw", Enabled: true, Port: 18788,
		Children: []WebChild{{
			ID: "c1", Note: "密码库", Enabled: true, Type: "proxy",
			Domains:   []string{"vault.example.com"},
			EntryPath: testWebEntryPath,
			Headers:   map[string]string{"Authorization": testWebHeader},
			Upstreams: []WebUpstream{{URL: "http://192.168.8.2:8788", Weight: 1}},
		}},
	}
}

func newWebServiceSecretManager(t *testing.T) (*Manager, string) {
	t.Helper()
	t.Setenv(masterKeyEnv, "")
	path := filepath.Join(t.TempDir(), "config.json")
	manager := NewManager(path)
	if err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Update(func(cfg *Config) {
		cfg.WebServices = []WebService{webServiceWithSecrets()}
	}); err != nil {
		t.Fatal(err)
	}
	return manager, path
}

func assertWebSecretsPlain(t *testing.T, cfg *Config, when string) {
	t.Helper()
	if len(cfg.WebServices) != 1 || len(cfg.WebServices[0].Children) != 1 {
		t.Fatalf("%s：Web 服务结构不对：%+v", when, cfg.WebServices)
	}
	ch := cfg.WebServices[0].Children[0]
	if ch.EntryPath != testWebEntryPath {
		t.Fatalf("%s：个性路径不是明文：%q", when, ch.EntryPath)
	}
	if got := ch.Headers["Authorization"]; got != testWebHeader {
		t.Fatalf("%s：请求头不是明文：%q", when, got)
	}
}

// 落盘是密文，内存是明文；备注、域名、后端地址这些排障要看的字段保持明文。
func TestWebServiceSecretsEncryptedAndMemoryPlaintext(t *testing.T) {
	manager, path := newWebServiceSecretManager(t)

	raw := readRaw(t, path)
	for _, secret := range []string{testWebEntryPath, testWebHeader, "明文不得落盘"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("敏感值以明文出现在 config.json 中：%q", secret)
		}
	}
	for _, plain := range []string{"密码库", "vault.example.com", "192.168.8.2:8788"} {
		if !strings.Contains(raw, plain) {
			t.Fatalf("排障字段 %q 应保持明文", plain)
		}
	}
	assertWebSecretsPlain(t, manager.Get(), "保存后内存")
}

// 子项是嵌套切片、Headers 是 map：configForDisk 少复制一层，加密就会改到内存那份。
// 连续保存多次再重新加载，必须还原出原始明文（被就地改过的话会拿到多次加密的结果）。
func TestRepeatedSavesDoNotCorruptWebServiceSecrets(t *testing.T) {
	manager, path := newWebServiceSecretManager(t)
	for i := 0; i < 3; i++ {
		if err := manager.Update(func(cfg *Config) { cfg.Update.About = strings.Repeat("y", i+1) }); err != nil {
			t.Fatal(err)
		}
		assertWebSecretsPlain(t, manager.Get(), "连续保存中的内存")
	}

	t.Setenv(masterKeyEnv, "")
	reloaded := NewManager(path)
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	assertWebSecretsPlain(t, reloaded.Get(), "重新加载后")
}

// 升级前的旧配置里这两个字段是明文：照常读入，下一次保存时自动加密。
func TestLegacyPlainWebServiceSecretsGetSealedOnSave(t *testing.T) {
	manager, path := newWebServiceSecretManager(t)
	_ = manager
	// 模拟旧版本写出的文件：把个性路径的密文换回明文。
	data := readRaw(t, path)
	start := strings.Index(data, `"entryPath": "enc:v1:`)
	if start < 0 {
		t.Fatalf("没找到加密后的个性路径，文件内容：\n%s", data)
	}
	end := strings.Index(data[start+len(`"entryPath": "`):], `"`) + start + len(`"entryPath": "`)
	data = data[:start] + `"entryPath": "` + testWebEntryPath + data[end:]
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readRaw(t, path), testWebEntryPath) {
		t.Fatal("测试准备失败：明文没写进去")
	}

	t.Setenv(masterKeyEnv, "")
	reloaded := NewManager(path)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("明文个性路径的旧配置读不进来：%v", err)
	}
	assertWebSecretsPlain(t, reloaded.Get(), "读入旧配置后")
	if err := reloaded.Update(func(cfg *Config) { cfg.Update.About = "touch" }); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readRaw(t, path), testWebEntryPath) {
		t.Fatal("保存后个性路径仍以明文落盘")
	}
}

// hasSealedSecret 要认得新加的字段：只有这两个字段是密文时，丢了主密钥也必须报错，
// 而不是生成一把新钥匙、让个性路径静默变成解不开的乱码。
func TestHasSealedSecretSeesWebServiceFields(t *testing.T) {
	cfg := &Config{WebServices: []WebService{webServiceWithSecrets()}}
	if hasSealedSecret(cfg) {
		t.Fatal("明文配置被误判为含密文")
	}
	cfg.WebServices[0].Children[0].EntryPath = sealPrefix + "AAAA"
	if !hasSealedSecret(cfg) {
		t.Fatal("个性路径是密文时 hasSealedSecret 没认出来")
	}
	cfg.WebServices[0].Children[0].EntryPath = ""
	cfg.WebServices[0].Children[0].Headers["Authorization"] = sealPrefix + "AAAA"
	if !hasSealedSecret(cfg) {
		t.Fatal("请求头是密文时 hasSealedSecret 没认出来")
	}
}

// 子项真正被探测要父项与子项的探测开关都开着；零值（升级前的配置）等于全开。
func TestWebChildProbeEnabledUnder(t *testing.T) {
	for _, c := range []struct {
		parentOff, childOff, want bool
	}{{false, false, true}, {false, true, false}, {true, false, false}, {true, true, false}} {
		ws := WebService{ProbeDisabled: c.parentOff}
		ch := WebChild{ProbeDisabled: c.childOff}
		if got := ch.ProbeEnabledUnder(ws); got != c.want {
			t.Errorf("父关=%v 子关=%v：期望 %v，实际 %v", c.parentOff, c.childOff, c.want, got)
		}
	}
}
