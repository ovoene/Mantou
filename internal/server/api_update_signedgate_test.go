package server

import (
	"strings"
	"testing"
)

// 配了签名公钥时，上传前验证过密码（一次性授权）或随包带了账户密码，都算身份已复核，
// 不能再被当成"仅凭签名"——否则降级提示让人先验证密码，验证完照样被拒。
func TestUpdateAuthMode(t *testing.T) {
	cases := []struct {
		pw, granted bool
		want        string
	}{
		{false, false, "signature"},
		{false, true, "grant"},
		{true, false, "password"},
		{true, true, "password"},
	}
	for _, c := range cases {
		if got := updateAuthMode(c.pw, c.granted); got != c.want {
			t.Errorf("updateAuthMode(%v,%v)=%q want %q", c.pw, c.granted, got, c.want)
		}
	}
}

func TestSignedUpdateGate(t *testing.T) {
	cases := []struct {
		mode, cand, cur string
		blocked         bool
	}{
		{"signature", "1.2.4", "1.2.3", false},
		{"signature", "1.2.3", "1.2.3", false},
		{"signature", "1.2.2", "1.2.3", true}, // 降级
		{"signature", "", "1.2.3", true},      // 认不出版本
		{"signature", "dev", "1.2.3", true},   // 认不出版本，且字典序上"不算降级"
		{"signature", "zzz", "1.2.3", true},   // 同上
		{"signature", "1.3.0-beta", "1.2.3", false},
		{"grant", "1.2.2", "1.2.3", false}, // 复核过身份就允许降级
		{"password", "dev", "1.2.3", false},
	}
	for _, c := range cases {
		msg := signedUpdateGate(c.mode, c.cand, c.cur)
		if (msg != "") != c.blocked {
			t.Errorf("signedUpdateGate(%q,%q,%q)=%q, blocked want %v", c.mode, c.cand, c.cur, msg, c.blocked)
		}
		if msg != "" && !strings.Contains(msg, "账户与密码") {
			t.Errorf("拒绝理由应说明如何通过身份复核：%q", msg)
		}
	}
}
