package webhook

import (
	"sync"
	"time"
)

// authBan 按来源统计令牌校验失败，短时间内失败过多就临时拒绝该来源（审计 N-04）。
//
// 入站限流（rc.rate）默认关闭，令牌校验失败此前也不计数——一个短令牌可以被无限次地猜。
// 这里不改变默认放行的语义，只对"反复猜错"的来源加一道：authBanWindow 内失败
// authBanThreshold 次，此后 authBanFor 内该来源对所有接收器都直接 429，连令牌都不比。
//
// 零值可用（map 惰性创建），条目数有上限：满了就整表清空重来。宁可在被海量来源同时
// 扫描时漏拦一阵，也不让这张表本身成为可以撑爆内存的东西。
type authBan struct {
	mu      sync.Mutex
	entries map[string]*authBanEntry
	off     bool // 仅测试用：关掉封禁，好测封禁之外的拒收行为
}

type authBanEntry struct {
	window  time.Time
	fails   int
	blocked time.Time // 封禁截止时刻；零值表示未封禁
}

const (
	authBanWindow     = 10 * time.Minute
	authBanThreshold  = 10
	authBanFor        = 10 * time.Minute
	authBanMaxEntries = 4096
)

// blocked 判断来源此刻是否处于封禁期。
func (b *authBan) blocked(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.off {
		return false
	}
	e := b.entries[key]
	return e != nil && now.Before(e.blocked)
}

// fail 记一次失败；达到阈值即开始封禁。返回本次是否触发了封禁。
func (b *authBan) fail(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil || len(b.entries) >= authBanMaxEntries {
		b.entries = make(map[string]*authBanEntry)
	}
	e := b.entries[key]
	if e == nil {
		e = &authBanEntry{window: now}
		b.entries[key] = e
	}
	if now.Sub(e.window) > authBanWindow {
		e.window, e.fails = now, 0
	}
	e.fails++
	if e.fails >= authBanThreshold {
		e.blocked = now.Add(authBanFor)
		e.fails = 0
		e.window = now
		return true
	}
	return false
}

// ok 校验成功后清掉该来源的失败计数。
func (b *authBan) ok(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.entries[key]; e != nil && e.blocked.IsZero() {
		delete(b.entries, key)
	}
}
