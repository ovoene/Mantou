package webhook

import (
	"net/http"
	"testing"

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
