package webservice

import (
	"testing"
	"time"

	"mantou/internal/auth"
)

// 账号错与账号对时，比对要做同样多的工作：早先账号错直接返回、账号对才算 bcrypt，
// 几十毫秒的耗时差足以让人逐个试出账号名。
func TestMatchBasicCredentialDoesNotRevealUser(t *testing.T) {
	hash, err := auth.HashPassword("correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	fastest := func(gotUser string) time.Duration {
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			matchBasicCredential("admin", hash, true, gotUser, "wrong-pass")
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	right, wrong := fastest("admin"), fastest("nobody")
	if wrong < right/4 {
		t.Fatalf("账号错时比对只花了 %v，账号对时 %v：耗时差会泄露账号名", wrong, right)
	}

	for _, c := range []struct {
		hashed     bool
		stored     string
		user, pass string
		want       bool
	}{
		{true, hash, "admin", "correct-horse", true},
		{true, hash, "nobody", "correct-horse", false},
		{true, hash, "admin", "wrong", false},
		{true, hash, "", "", false},
		{false, "plain-pass", "admin", "plain-pass", true},
		{false, "plain-pass", "admin", "plain-pas", false},
		{false, "plain-pass", "admi", "plain-pass", false},
	} {
		if got := matchBasicCredential("admin", c.stored, c.hashed, c.user, c.pass); got != c.want {
			t.Fatalf("hashed=%v %q/%q：得到 %v，应为 %v", c.hashed, c.user, c.pass, got, c.want)
		}
	}
}
