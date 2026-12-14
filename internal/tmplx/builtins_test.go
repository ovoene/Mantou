package tmplx

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// 内置 printf 的超大宽度：必须在分配之前就拒绝，而不是先要 1 GB 再截成 64 KB。
func TestPrintfHugeWidthRejectedWithoutAllocation(t *testing.T) {
	for _, tpl := range []string{
		`{{printf "%1000000000d" 1}}`,
		`{{printf "%.1000000000f" 1.5}}`,
		`{{printf "%*d" 1000000000 1}}`,
		`{{printf "%[1]s%[1]s" .x}}`,
	} {
		var err error
		n := allocDuring(func() { _, _, err = RenderText("p", tpl, map[string]any{"x": "a"}) })
		if err == nil {
			t.Fatalf("%s 应当报错", tpl)
		}
		if n > 16<<20 {
			t.Fatalf("%s 分配了 %d MB", tpl, n>>20)
		}
	}
}

// 反复自我拼接：没有任何循环、30 行就是 2^30 倍。每一步都被封顶后，整次渲染的分配是常数级。
func TestSelfDoublingAssignmentsBounded(t *testing.T) {
	for _, step := range []string{
		`{{$x = printf "%s%s" $x $x}}`,
		`{{$x = print $x $x}}`,
		`{{$x = println $x $x}}`,
		`{{$x = toJSON $x}}`,
		`{{$x = html $x}}{{$x = html $x}}`,
		`{{$x = js $x}}`,
		`{{$x = urlquery $x}}`,
		`{{$x = formatTime $x 0}}`,
	} {
		tpl := `{{$x := "<&>\"'Monday` + "\u0130" + `"}}` + strings.Repeat(step, 40) + `{{$x}}`
		var out string
		var err error
		n := allocDuring(func() { out, _, err = RenderText("d", tpl, nil) })
		if n > 64<<20 {
			t.Fatalf("%s：分配了 %d MB，中间值没有被封顶", step, n>>20)
		}
		if err != nil && !errors.Is(err, ErrTooLarge) {
			t.Fatalf("%s：意外错误 %v", step, err)
		}
		if len(out) > MaxRenderBytes+64 {
			t.Fatalf("%s：输出 %d 字节超出上限", step, len(out))
		}
	}
}

// 常规用法与标准库逐字节一致。
func TestGuardedBuiltinsMatchStdlib(t *testing.T) {
	cases := []struct {
		tpl  string
		want string
	}{
		{`{{printf "%05d|%-4s|%.2f|%x|%q|%%|%v" 42 "ab" 3.14159 255 "引号" .n}}`, fmt.Sprintf("%05d|%-4s|%.2f|%x|%q|%%|%v", 42, "ab", 3.14159, 255, "引号", "7")},
		{`{{printf "%d %d" 1}}`, "1 %!d(MISSING)"},
		{`{{printf "%d" 1 2 "x"}}`, "1%!(EXTRA int=2, string=x)"},
		{`{{printf "100%"}}`, "100%!(NOVERB)"},
		{`{{print 1 2 "a" "b" 3}}`, fmt.Sprint(1, 2, "a", "b", 3)},
		{`{{println 1 "a"}}`, fmt.Sprintln(1, "a")},
		{`{{html "<a href='x'>&</a>"}}`, "&lt;a href=&#39;x&#39;&gt;&amp;&lt;/a&gt;"},
		{`{{js "a'b\"c<"}}`, `a\'b\"c\u003C`},
		{`{{urlquery "a b&c"}}`, "a+b%26c"},
		{`{{html 1 2}}`, "1 2"},
	}
	for _, c := range cases {
		got, _, err := RenderText("s", c.tpl, map[string]any{"n": "7"})
		if err != nil {
			t.Fatalf("%s: %v", c.tpl, err)
		}
		if got != c.want {
			t.Fatalf("%s:\n got %q\nwant %q", c.tpl, got, c.want)
		}
	}
}

// 被封顶的中间值写出去时仍要判成截断，而不是悄悄少一截。
func TestCappedValueStillReportsTruncation(t *testing.T) {
	big := strings.Repeat("x", 200_000)
	out, _, err := RenderText("c", `{{printf "%s" .x}}`, map[string]any{"x": big})
	if !errors.Is(err, ErrTooLarge) || !strings.HasSuffix(out, "（内容过长已截断）") {
		t.Fatalf("超长结果应判为截断：err=%v", err)
	}
}

// FuncNames 只列 funcMap：被覆盖的内置函数不该出现在编辑器提示里。
func TestFuncNamesExcludesGuardedBuiltins(t *testing.T) {
	for _, n := range FuncNames() {
		if _, ok := guardedBuiltins[n]; ok {
			t.Fatalf("FuncNames 里出现了内置函数 %q", n)
		}
	}
}

// FuzzRender 任意模板 + 任意载荷：不 panic，输出不越过上限。
func FuzzRender(f *testing.F) {
	f.Add(`{{range .items}}{{printf "%-8s" .name}}{{end}}`, `{"items":[{"name":"a"}]}`)
	f.Add(`{{$x := .a}}{{$x = printf "%s%s" $x $x}}{{html $x}}`, `{"a":"<b>"}`)
	f.Add(`{{toJSONIndent .}}{{pad 9 .a}}{{replace "a" "bb" .a}}`, `{"a":"aaaa"}`)
	f.Fuzz(func(t *testing.T, tpl, payload string) {
		if len(tpl) > 4096 || len(payload) > 1<<16 {
			return
		}
		data, err := DecodeJSON([]byte(payload))
		if err != nil {
			data = nil
		}
		out, _, _ := RenderText("fuzz", tpl, data)
		if len(out) > MaxRenderBytes+128 {
			t.Fatalf("输出 %d 字节越过上限", len(out))
		}
	})
}

// TestRenderBoundsRecursiveSubTemplates 不带 range 的子模板递归也受计步预算约束（复审新增）。
// 深度 40、每层调自己两次，就是 2^40 次调用：不输出、不循环，原先一次渲染就把一个核钉死。
func TestRenderBoundsRecursiveSubTemplates(t *testing.T) {
	for _, src := range []string{
		`{{define "a"}}{{if .}}{{template "a" (slice . 1)}}{{template "a" (slice . 1)}}{{end}}{{end}}` +
			`{{template "a" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`,
		`{{block "a" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}{{if .}}{{template "a" (slice . 1)}}{{template "a" (slice . 1)}}{{end}}{{end}}`,
	} {
		tp, err := Compile("t", src)
		if err != nil {
			t.Fatalf("编译失败: %v", err)
		}
		done := make(chan error, 1)
		go func() { _, _, err := Render(tp, nil); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrTooLarge) {
				t.Fatalf("应因计步预算中止并返回 ErrTooLarge，实际 %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("递归子模板 10 秒内没有被中止：%s", src)
		}
	}

	// 正常使用 define / template 不受影响。
	tp, err := Compile("ok", `{{define "row"}}[{{.}}]{{end}}{{range .}}{{template "row" .}}{{end}}`)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := Render(tp, []any{1, 2, 3})
	if err != nil || out != "[1][2][3]" {
		t.Fatalf("正常子模板渲染异常：%q %v", out, err)
	}
}
