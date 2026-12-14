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
// 零值可用（map 惰性创建），条目数有上限（authBanMaxEntries）。
//
// 表满时的处置（审计 L-03）：原先是整表清空重来——那等于**同时解除所有正在生效的封禁**，
// 攻击者只要用足够多的来源各猜错一次把表填满，就能把自己的封禁一起刷掉。
// 现在依次：清掉已失效的条目 → 淘汰最早开始计数、且未在封禁中的条目 → 仍腾不出位置
// （整张表都是生效中的封禁）就放弃给新来源记账。生效中的封禁永远不会因为表满而提前解除，
// 内存上限仍然是硬的。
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
	if b.entries == nil {
		b.entries = make(map[string]*authBanEntry)
	}
	e := b.entries[key]
	if e == nil {
		if len(b.entries) >= authBanMaxEntries && !b.makeRoomLocked(now) {
			return false
		}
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

// makeRoomLocked 表满时腾出至少一个位置，返回是否腾出来了；调用方须持有 b.mu。
//
// 先清已失效的（不在封禁中、计数窗口也已过去）；还不够就淘汰一条未在封禁中、
// 计数开始得最早的——它离触发封禁最远，删掉代价最小。生效中的封禁一条都不动。
func (b *authBan) makeRoomLocked(now time.Time) bool {
	var (
		victim string
		oldest time.Time
		found  bool
	)
	for k, e := range b.entries {
		if now.Before(e.blocked) {
			continue
		}
		if now.Sub(e.window) > authBanWindow {
			delete(b.entries, k)
			continue
		}
		if !found || e.window.Before(oldest) {
			victim, oldest, found = k, e.window, true
		}
	}
	if len(b.entries) < authBanMaxEntries {
		return true
	}
	if !found {
		return false
	}
	delete(b.entries, victim)
	return true
}

// ok 校验成功后清掉该来源的失败计数。
//
// 封禁已过期的条目一并删掉：原先只删"从未被封过"的（blocked 为零值），
// 被封过一次的来源即便之后一直校验成功，这条记录也永远留在表里。
func (b *authBan) ok(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.entries[key]; e != nil && !time.Now().Before(e.blocked) {
		delete(b.entries, key)
	}
}
