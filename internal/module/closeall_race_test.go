package module

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"mantou/internal/config"
	"mantou/internal/logx"
)

// inflightModule 的 Reload 会停在 release 上，直到测试放行；并记录 Close 是否发生在 Reload 进行中。
type inflightModule struct {
	name      string
	entered   chan struct{}
	release   chan struct{}
	inReload  atomic.Bool
	overlap   atomic.Bool // Close 与 Reload 同时进行过
	reloads   atomic.Int32
	closes    atomic.Int32
	afterShut atomic.Bool // Close 之后又被 Reload 过
}

func (b *inflightModule) Name() string { return b.name }

func (b *inflightModule) Reload(*config.Config) error {
	if b.closes.Load() > 0 {
		b.afterShut.Store(true)
	}
	b.reloads.Add(1)
	b.inReload.Store(true)
	defer b.inReload.Store(false)
	if b.entered != nil {
		close(b.entered)
		<-b.release
	}
	return nil
}

func (b *inflightModule) Close() error {
	if b.inReload.Load() {
		b.overlap.Store(true)
	}
	b.closes.Add(1)
	return nil
}

// CloseAll 在一次重载进行到一半时到来：它要等手上那个模块重载完再关，
// 而且余下的模块不能再被重载（否则刚关掉的监听又被拉起来，审计 L-01）。
func TestCloseAllWaitsForInFlightReload(t *testing.T) {
	mgr := NewManager(logx.New(logx.Options{Levels: []string{"error"}}))
	slow := &inflightModule{name: "slow", entered: make(chan struct{}), release: make(chan struct{})}
	later := &inflightModule{name: "later"}
	mgr.Register(slow)
	mgr.Register(later)

	reloadDone := make(chan struct{})
	go func() { mgr.ReloadAll(&config.Config{}); close(reloadDone) }()
	<-slow.entered

	closeDone := make(chan struct{})
	go func() { mgr.CloseAll(); close(closeDone) }()
	select {
	case <-closeDone:
		t.Fatal("CloseAll 没等正在进行的重载就返回了")
	case <-time.After(200 * time.Millisecond):
	}
	close(slow.release)
	<-reloadDone
	<-closeDone

	if slow.overlap.Load() {
		t.Fatal("Close 与 Reload 在同一个模块上并发执行了")
	}
	if n := later.reloads.Load(); n != 0 {
		t.Fatalf("关闭开始之后，排在后面的模块不应再被重载（实际 %d 次）", n)
	}
	if slow.closes.Load() != 1 || later.closes.Load() != 1 {
		t.Fatalf("每个模块应被关闭恰好一次：slow=%d later=%d", slow.closes.Load(), later.closes.Load())
	}
	// 关闭之后的重载（全量与单模块）一律拒绝。
	mgr.ReloadAll(&config.Config{})
	if err := mgr.ReloadModule(later, &config.Config{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("关闭之后 ReloadModule 应返回 ErrClosed，实际 %v", err)
	}
	if slow.afterShut.Load() || later.afterShut.Load() {
		t.Fatal("模块在 Close 之后又被重载了")
	}
}

// ReloadModule 成功时记为回滚基线：之后全量重载失败，会回滚到这一份。
func TestReloadModuleRecordsRollbackBaseline(t *testing.T) {
	mgr := NewManager(logx.New(logx.Options{Levels: []string{"error"}}))
	f := &fakeModule{name: "f"}
	mgr.Register(f)
	base := &config.Config{}
	if err := mgr.ReloadModule(f, base); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failOn = true
	f.mu.Unlock()
	next := &config.Config{}
	mgr.ReloadAll(next)
	h := f.history()
	if len(h) != 3 || h[1] != next || h[2] != base {
		t.Fatalf("应依次收到 基线、新配置、回滚到基线，实际 %d 次", len(h))
	}
}
