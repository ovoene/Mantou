package webhook

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"mantou/internal/config"
)

// 审计 N-04：同一来源连续猜错令牌 authBanThreshold 次后临时拒绝，连正确令牌也先不比。
func TestAuthBanAfterRepeatedFailures(t *testing.T) {
	h := newHarness(t, hitCfg(func(rc *config.WebhookReceiver) {
		rc.AuthType = "token"
		rc.Token = "s3cret-token-0123456789"
	}))
	for i := 0; i < authBanThreshold; i++ {
		if code, _ := h.post(t, "/hook", "{}"); code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次应 401，实际 %d", i+1, code)
		}
	}
	if code, _ := h.post(t, "/hook", "{}"); code != http.StatusTooManyRequests {
		t.Fatalf("达到阈值后应 429，实际 %d", code)
	}
}

// 审计 L-03：表满时不能整表清空——那会把生效中的封禁一起解除。
func TestAuthBanFullTableKeepsActiveBans(t *testing.T) {
	var b authBan
	now := time.Now()
	for i := 0; i < authBanThreshold; i++ {
		b.fail("attacker", now)
	}
	if !b.blocked("attacker", now) {
		t.Fatal("达到阈值后应当被封禁")
	}
	// 用海量来源各猜错一次把表填满，再多来一些。
	for i := 0; i < authBanMaxEntries+100; i++ {
		b.fail(fmt.Sprintf("src-%d", i), now)
	}
	if !b.blocked("attacker", now) {
		t.Fatal("表满之后生效中的封禁被解除了")
	}
	if n := len(b.entries); n > authBanMaxEntries {
		t.Fatalf("条目数 %d 超出上限", n)
	}
}

// 封禁过期后校验成功，记录应当被回收。
func TestAuthBanOKClearsExpiredBan(t *testing.T) {
	var b authBan
	past := time.Now().Add(-2 * authBanFor)
	for i := 0; i < authBanThreshold; i++ {
		b.fail("x", past)
	}
	b.ok("x")
	if _, ok := b.entries["x"]; ok {
		t.Fatal("封禁已过期的记录在校验成功后应被删除")
	}
}
