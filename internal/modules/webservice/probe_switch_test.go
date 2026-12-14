package webservice

import (
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// 后端探测开关：父项与子项各一个，子项真正被探测要两者都开着（config.WebChild.ProbeEnabledUnder）。

func probeFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// probeSwitchCfg 一个父项、两个静态子项（a、b），根目录都指向同一个临时目录（探测只看目录在不在）。
func probeSwitchCfg(port int, root string, parentOff, aOff bool, interval int) *config.Config {
	child := func(id string, off bool) config.WebChild {
		return config.WebChild{ID: id, Enabled: true, Type: "static", Domains: []string{id + ".example.com"},
			TLSMinVersion: "1.2", ProbeDisabled: off, Static: config.WebStatic{Root: root, Index: "index.html"}}
	}
	cfg := &config.Config{}
	cfg.Panel.Port = 1
	cfg.WebServices = []config.WebService{{ID: "ws", Name: "站点", Enabled: true, Port: port, IPFamily: "v4",
		ProbeInterval: interval, ProbeDisabled: parentOff,
		Children: []config.WebChild{child("a", aOff), child("b", false)}}}
	return cfg
}

func newProbeSwitchModule(t *testing.T) *Module {
	t.Helper()
	m := New(logx.New(logx.Options{}))
	m.SetDataDir(t.TempDir())
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func probedIDs(m *Module) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ids []string
	for _, pt := range m.probeTargets {
		ids = append(ids, pt.childID)
	}
	sort.Strings(ids)
	return ids
}

func TestProbeSwitchSelectsTargets(t *testing.T) {
	m := newProbeSwitchModule(t)
	port, root := probeFreePort(t), t.TempDir()
	for _, c := range []struct {
		name            string
		parentOff, aOff bool
		want            string
	}{
		{"父开子全开", false, false, "[a b]"},
		{"父开、a 单独关", false, true, "[b]"},
		{"父关：子项一律不探", true, false, "[]"},
		{"父关、子项自己也关", true, true, "[]"},
	} {
		if err := m.Reload(probeSwitchCfg(port, root, c.parentOff, c.aOff, 60)); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(probedIDs(m)); got != c.want {
			t.Errorf("%s：探测目标应为 %s，实际 %s", c.name, c.want, got)
		}
	}
}

// 拨探测开关、改探测间隔都不该把监听关掉重建——那会断掉正在进行的反代连接。
func TestProbeSwitchKeepsListener(t *testing.T) {
	m := newProbeSwitchModule(t)
	port, root := probeFreePort(t), t.TempDir()
	key := fmt.Sprintf("v4|%d", port)
	server := func() *listenServer {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.servers[key]
	}
	if err := m.Reload(probeSwitchCfg(port, root, false, false, 60)); err != nil {
		t.Fatal(err)
	}
	before := server()
	if before == nil {
		t.Fatal("监听没有起来")
	}
	for _, cfg := range []*config.Config{
		probeSwitchCfg(port, root, true, false, 60),  // 关父项
		probeSwitchCfg(port, root, false, true, 60),  // 开父项、关一个子项
		probeSwitchCfg(port, root, false, false, 15), // 改探测间隔
	} {
		if err := m.Reload(cfg); err != nil {
			t.Fatal(err)
		}
		if server() != before {
			t.Fatal("只改了探测设置，监听却被重建了")
		}
	}
	if got := fmt.Sprint(probedIDs(m)); got != "[a b]" {
		t.Fatalf("走快速路径的那次保存也必须让探测设置生效，实际探测目标 %s", got)
	}
}

// 关掉探测后，界面上不能还挂着关之前最后那次的结果；那一刻还在路上的那次探测也不能再写回来。
func TestProbeOffClearsLinkStatus(t *testing.T) {
	m := newProbeSwitchModule(t)
	port, root := probeFreePort(t), t.TempDir()
	if err := m.Reload(probeSwitchCfg(port, root, false, false, 60)); err != nil {
		t.Fatal(err)
	}
	m.statMu.Lock()
	m.linkStatus["a"] = linkState{LastErr: time.Now().UnixMilli(), LastStatus: 502}
	m.statMu.Unlock()

	if err := m.Reload(probeSwitchCfg(port, root, false, true, 60)); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.ChildStatus()["a"]; ok {
		t.Fatal("关了探测的子项还留着旧的链接状态")
	}
	m.probeAndRecord(probeTarget{childID: "a", typ: "static", root: root, service: "站点 / a"})
	if _, ok := m.ChildStatus()["a"]; ok {
		t.Fatal("关探测之前出发的那次探测，结果被写回来了")
	}
}

// 没变就不重排：保存一个无关的设置，不该把全部后端立刻重探一遍。
func TestRefreshProbeTargetsReportsChanges(t *testing.T) {
	m := newProbeSwitchModule(t)
	groups := func(interval time.Duration, noProbe bool) map[string]*wsGroup {
		ch := config.WebChild{ID: "a", Type: "static", Static: config.WebStatic{Root: "/srv/a"}}
		return map[string]*wsGroup{"g": {bindings: []childBinding{{service: "站点 / a", child: ch,
			probeInterval: interval, noProbe: noProbe}}}}
	}
	refresh := func(g map[string]*wsGroup) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.refreshProbeTargets(g)
	}
	if !refresh(groups(time.Minute, false)) {
		t.Fatal("首次刷新应报告有变化")
	}
	m.probeMu.Lock()
	m.probeNext["a"] = time.Now().Add(time.Hour)
	m.probeMu.Unlock()
	if refresh(groups(time.Minute, false)) {
		t.Fatal("配置没变却报告了变化")
	}
	m.probeMu.Lock()
	_, kept := m.probeNext["a"]
	m.probeMu.Unlock()
	if !kept {
		t.Fatal("配置没变，排期不该被清掉")
	}
	if !refresh(groups(15*time.Second, false)) {
		t.Fatal("探测间隔变了应报告变化")
	}
	if !refresh(groups(15*time.Second, true)) {
		t.Fatal("关掉探测应报告变化")
	}
	if got := fmt.Sprint(probedIDs(m)); got != "[]" {
		t.Fatalf("关掉探测后不应再有目标，实际 %s", got)
	}
}

// 探测开关不进监听指纹：只差探测设置的两份分组，指纹必须相同。
func TestGroupSignatureIgnoresProbeSettings(t *testing.T) {
	ch := config.WebChild{ID: "a", Type: "static", Static: config.WebStatic{Root: "/srv/a"}}
	off := ch
	off.ProbeDisabled = true
	a := &wsGroup{family: "v4", port: 80, bindings: []childBinding{{service: "s", child: ch, probeInterval: time.Minute}}}
	b := &wsGroup{family: "v4", port: 80, bindings: []childBinding{{service: "s", child: off, probeInterval: 15 * time.Second, noProbe: true}}}
	if groupSignature(a) != groupSignature(b) {
		t.Fatal("只差探测设置，监听指纹却不同")
	}
	if b.bindings[0].noProbe != true || !b.bindings[0].child.ProbeDisabled {
		t.Fatal("算指纹不该改动传进来的分组")
	}
	c := &wsGroup{family: "v4", port: 81, bindings: a.bindings}
	if groupSignature(a) == groupSignature(c) {
		t.Fatal("端口不同，指纹应当不同")
	}
}

// 删掉、停用的子项，链接状态也要清掉（原先由 pruneLinkStatus 负责，现在并进了 refreshProbeTargets）。
func TestRemovedChildLinkStatusPruned(t *testing.T) {
	m := newProbeSwitchModule(t)
	port, root := probeFreePort(t), t.TempDir()
	cfg := probeSwitchCfg(port, root, false, false, 60)
	if err := m.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	m.statMu.Lock()
	m.linkStatus["a"] = linkState{LastOK: 1}
	m.linkStatus["b"] = linkState{LastOK: 1}
	m.statMu.Unlock()

	cfg.WebServices[0].Children[0].Enabled = false                // 停用 a
	cfg.WebServices[0].Children = cfg.WebServices[0].Children[:1] // 删掉 b
	if err := m.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if st := m.ChildStatus(); len(st) != 0 {
		t.Fatalf("停用与删掉的子项不该再留链接状态，实际 %v", st)
	}
}

// 改了探测间隔，旧排期必须作废：从 300 秒改成 15 秒，不能还要等满 300 秒才按新间隔探。
func TestProbeIntervalChangeReschedules(t *testing.T) {
	m := newProbeSwitchModule(t)
	port, root := probeFreePort(t), t.TempDir()
	if err := m.Reload(probeSwitchCfg(port, root, false, false, 300)); err != nil {
		t.Fatal(err)
	}
	m.probeSweep(time.Now()) // 按 300 秒排上期
	m.probeMu.Lock()
	next, ok := m.probeNext["a"]
	m.probeMu.Unlock()
	if !ok || time.Until(next) < 200*time.Second {
		t.Fatalf("前提不成立：a 应按 300 秒排期，实际 %v（有无 %v）", time.Until(next), ok)
	}

	if err := m.Reload(probeSwitchCfg(port, root, false, false, 15)); err != nil {
		t.Fatal(err)
	}
	// 后台那一轮随时可能被 Reload 踢醒、按新间隔重新排期，所以只断言"不再是旧的 300 秒"。
	m.probeMu.Lock()
	next, ok = m.probeNext["a"]
	m.probeMu.Unlock()
	if ok && time.Until(next) > 20*time.Second {
		t.Fatalf("改成 15 秒之后，a 还挂着旧的排期（%v 后才探）", time.Until(next).Round(time.Second))
	}
}
