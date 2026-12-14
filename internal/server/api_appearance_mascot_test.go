package server

import (
	"testing"

	"mantou/internal/config"
)

// 吉祥物只收认得的几种，其余一律回落到默认的小猫咪；认得的值原样保留。
func TestSanitizeAppearanceMascot(t *testing.T) {
	for in, want := range map[string]string{
		"":         "cat",
		"cat":      "cat",
		"dog":      "dog",
		"bunny":    "bunny",
		"panda":    "panda",
		"chick":    "chick",
		"Dog":      "cat",
		"<script>": "cat",
		"unicorn":  "cat",
	} {
		a := config.DefaultAppearance()
		a.Mascot = in
		sanitizeAppearance(&a)
		if a.Mascot != want {
			t.Errorf("mascot %q → %q, want %q", in, a.Mascot, want)
		}
	}
	if d := config.DefaultAppearance(); d.Mascot != "cat" {
		t.Errorf("默认吉祥物应为 cat，实际 %q", d.Mascot)
	}
}
