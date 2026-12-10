package auth

import (
	"net/http"
	"testing"
)

// liveSet 模拟本机面板会话表：只有列出来的令牌算本机活会话。
func liveSet(tokens ...string) func(string) bool {
	m := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		m[t] = true
	}
	return func(v string) bool { return m[v] }
}

func TestStripPanelCookies(t *testing.T) {
	live := liveSet("LOCAL", "LOCAL2", "a/b")
	cases := []struct {
		name string
		in   []string
		want []string // nil 表示整个 Cookie 头应被删掉
	}{
		{"本机活会话", []string{"mantou_sess=LOCAL"}, nil},
		{"三种名字都认", []string{"mantou_sess=LOCAL; __Host-mantou_session=LOCAL2; mantou_session=LOCAL"}, nil},
		{"保留其他 Cookie 原文", []string{`app="x y"; mantou_sess=LOCAL; theme=dark`}, []string{`app="x y"; theme=dark`}},
		{"HTTP/2 拆成多行", []string{"a=1", "__Host-mantou_session=LOCAL2", "b=2"}, []string{"a=1; b=2"}},
		{"前缀相似但不是面板的不删", []string{"mantou_sess_x=LOCAL; xmantou_sess=LOCAL"}, []string{"mantou_sess_x=LOCAL; xmantou_sess=LOCAL"}},
		{"带引号的值", []string{`mantou_sess="LOCAL"; a=1`}, []string{"a=1"}},
		{"URL 编码过的值", []string{"mantou_sess=a%2Fb; a=1"}, []string{"a=1"}},
		// 另一台 mantou 面板（被反代的后端）签发的会话：同名但不在本机会话表里，必须原样转发。
		{"别处签发的同名会话原样转发", []string{"mantou_sess=REMOTE; a=1"}, []string{"mantou_sess=REMOTE; a=1"}},
		{"本机与别处混在一起只删本机", []string{"mantou_sess=REMOTE; __Host-mantou_session=LOCAL2"}, []string{"mantou_sess=REMOTE"}},
		{"空值不删", []string{"mantou_sess=; a=1"}, []string{"mantou_sess=; a=1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.in {
				h.Add("Cookie", v)
			}
			StripPanelCookies(h, live)
			got := h.Values("Cookie")
			if tc.want == nil {
				if len(got) != 0 {
					t.Fatalf("应删光 Cookie 头，实际 %q", got)
				}
				return
			}
			if len(got) != len(tc.want) || got[0] != tc.want[0] {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// 没有需要删的 Cookie 时请求头原样不动（包括 HTTP/2 的多行形式）；没注入判断时什么都不删。
func TestStripPanelCookiesNoop(t *testing.T) {
	h := http.Header{}
	h.Add("Cookie", "a=1")
	h.Add("Cookie", "mantou_sess=REMOTE")
	StripPanelCookies(h, liveSet("LOCAL"))
	if got := h.Values("Cookie"); len(got) != 2 {
		t.Fatalf("没有本机会话时不应改写请求头，实际 %q", got)
	}
	h2 := http.Header{}
	h2.Set("Cookie", "mantou_sess=LOCAL")
	StripPanelCookies(h2, nil)
	if got := h2.Get("Cookie"); got != "mantou_sess=LOCAL" {
		t.Fatalf("未注入会话判断时不应删任何 Cookie，实际 %q", got)
	}
}
