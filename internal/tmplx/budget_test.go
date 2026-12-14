package tmplx

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// renderWithin 在 limit 内跑完一次渲染，否则判失败（不让失控的模板把整个测试进程拖住）。
func renderWithin(t *testing.T, limit time.Duration, src string, data any) (string, error) {
	t.Helper()
	tp, err := Compile("t", src)
	if err != nil {
		t.Fatalf("编译失败: %v", err)
	}
	type res struct {
		out string
		err error
	}
	done := make(chan res, 1)
	go func() {
		out, _, err := Render(tp, data)
		done <- res{out, err}
	}()
	select {
	case r := <-done:
		return r.out, r.err
	case <-time.After(limit):
		t.Fatalf("渲染 %v 内没有结束：%.80s", limit, src)
		return "", nil
	}
}

// 自我替换：{{$x = replace "a" $x $x}} 每执行一次结果翻倍。
// 每一步都必须封顶在 renderCap 附近，而不是"写过上限才停"——那会让每一步最多超出两个上限、逐行翻倍。
func TestReplaceSelfSubstitutionStaysCapped(t *testing.T) {
	for _, step := range []string{
		`{{$x = replace "a" $x $x}}`,
		`{{$x = replace "" $x $x}}`,
		`{{$x = join $x .list}}`,
		`{{$x = pad 65537 $x}}`,
	} {
		src := `{{$x := "aaaa"}}` + strings.Repeat(step, 30) + `{{len $x}}`
		var out string
		var err error
		n := allocDuring(func() { out, err = renderWithin(t, 10*time.Second, src, map[string]any{"list": []any{"a", "b", "c"}}) })
		if err != nil {
			t.Fatalf("%s：意外错误 %v", step, err)
		}
		got, perr := strconv.Atoi(out)
		if perr != nil || got > renderCap+3 {
			t.Fatalf("%s：变量长度 %q 超出封顶 %d", step, out, renderCap+3)
		}
		if n > 64<<20 {
			t.Fatalf("%s：分配了 %d MB，中间值没有边拼边截", step, n>>20)
		}
	}
}

// replace 被截时仍要比上限多出至少一个字节，capWriter 才判得出"截断了"；且不能多出一整段。
func TestReplaceCappedBounds(t *testing.T) {
	text := strings.Repeat("ab", 1<<16)
	long := strings.Repeat("中", 30000) // 90 KB：单个 new 就超过上限
	for _, old := range []string{"a", ""} {
		got := replaceCapped(text, old, long, MaxRenderBytes)
		if len(got) <= MaxRenderBytes || len(got) > MaxRenderBytes+4 {
			t.Fatalf("old=%q：结果 %d 字节，应落在 (上限, 上限+4]", old, len(got))
		}
		if !strings.HasPrefix(strings.ReplaceAll(text[:64], old, long), got[:64]) {
			t.Fatalf("old=%q：截断前缀与标准库不一致", old)
		}
	}
	// 空 old 遇到非法 UTF-8：坏字节原样保留，不改写成 U+FFFD。
	bad := "a\xffb"
	if got, want := replaceCapped(bad, "", strings.Repeat("x", 20000), MaxRenderBytes), strings.ReplaceAll(bad, "", strings.Repeat("x", 20000)); got != want[:len(got)] {
		t.Fatalf("非法 UTF-8 的处理与标准库不一致")
	}
}

// 主模板按自己的名字递归调用自己，同样要计步（早先主模板被豁免，2^n 递归换成主模板来写就不受约束）。
func TestRenderCountsMainTemplateRecursion(t *testing.T) {
	_, err := renderWithin(t, 10*time.Second,
		`{{if .}}{{template "t" (slice . 1)}}{{template "t" (slice . 1)}}{{end}}`,
		strings.Repeat("a", 40))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("应因计步预算中止，实际 %v", err)
	}
	// 主模板正常执行只多花一步：恰好 MaxRangeSteps-1 次迭代仍然放行。
	out, err := renderWithin(t, 10*time.Second, `{{range .}}{{end}}ok`, make([]any, MaxRangeSteps-1))
	if err != nil || out != "ok" {
		t.Fatalf("预算之内的循环不应被中止：out=%q err=%v", out, err)
	}
}

// 计步之外的第二道闸：每一步里调用的函数按处理的字节数记账。
// 这些模板的迭代次数都远低于计步预算，单次调用也都很快，只有"次数 × 每次的工作量"才失控。
func TestRenderChargesPerCallWork(t *testing.T) {
	big := strings.Repeat("<&>", 20_000) // 60 KB，全是要转义的字符
	items := make([]any, 2000)
	for i := range items {
		items[i] = i
	}
	payload := map[string]any{"s": big, "items": items, "blob": strings.Repeat("x", 1<<20)}
	for _, src := range []string{
		// 审计复现：381 字节的模板，2000 次迭代 × 20 次 html，修复前跑了 3 分半钟。
		`{{range .items}}` + strings.Repeat(`{{$_ := html $.s}}`, 20) + `{{end}}done`,
		// 在循环里把整份载荷序列化一遍：看起来是正常写法，代价却是"条数 × 载荷大小"。
		`{{range .items}}{{$_ := toJSON $}}{{end}}done`,
		`{{range .items}}{{$_ := upper $.blob}}{{end}}done`,
		`{{range .items}}{{$_ := printf "%v" $}}{{end}}done`,
		`{{range .items}}{{if contains "zz" (str $)}}x{{end}}{{end}}done`,
	} {
		start := time.Now()
		out, err := renderWithin(t, 15*time.Second, src, payload)
		if !errors.Is(err, ErrTooLarge) || !strings.Contains(out, "数据量过大") {
			t.Fatalf("%.60s：应因工作量预算中止，实际 err=%v", src, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%.60s：预算没有及时生效，耗时 %v", src, d)
		}
	}
}

// 正常规模的模板不会撞上工作量预算：把一份 1 MB 的载荷完整处理几遍、循环几百条都应放行。
func TestRenderWorkBudgetLeavesNormalTemplatesAlone(t *testing.T) {
	items := make([]any, 500)
	for i := range items {
		items[i] = map[string]any{"name": "条目" + strconv.Itoa(i), "level": "warn"}
	}
	payload := map[string]any{"items": items, "blob": strings.Repeat("y", 1<<20)}
	src := `{{$n := len (toJSON .)}}{{if contains "zzz" .blob}}hit{{end}}` +
		`{{range .items}}{{upper .level}} {{pad 8 .name}} {{replace "条" "项" .name}}{{end}}`
	out, err := renderWithin(t, 10*time.Second, src, payload)
	if err != nil && !errors.Is(err, ErrTooLarge) {
		t.Fatalf("意外错误 %v", err)
	}
	if strings.Contains(out, "已中止") {
		t.Fatalf("正常模板被预算中止：%.200s", out[max(0, len(out)-200):])
	}
}

// 墙钟兜底：eq 这类内置函数无法改写记账，比较两段大字符串的代价只能靠时间上限收住。
func TestRenderDeadlineStopsUnmeteredBuiltins(t *testing.T) {
	old := renderTimeout
	renderTimeout = 200 * time.Millisecond
	defer func() { renderTimeout = old }()

	a := strings.Repeat("q", 2<<20)
	b := strings.Clone(a) // 不同的底层数组：同一指针的字符串比较是常数级的
	items := make([]any, MaxRangeSteps-10)
	payload := map[string]any{"a": a, "b": b, "items": items}
	start := time.Now()
	out, err := renderWithin(t, 30*time.Second, `{{range .items}}{{if eq $.a $.b}}{{end}}{{end}}done`, payload)
	if !errors.Is(err, ErrTooLarge) || !strings.Contains(out, "时间过长") {
		t.Fatalf("应因超时中止，实际 err=%v out=%q", err, out)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("超时兜底没有及时生效，耗时 %v", d)
	}
}

// 账本按次独立：一次渲染用掉的预算不会算到下一次头上。
func TestRenderWorkBudgetPerExecution(t *testing.T) {
	tp, err := Compile("t", `{{$_ := toJSON .}}ok`)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"blob": strings.Repeat("z", 8<<20)} // 单次 8 MB，远低于 64 MB
	for i := 0; i < 10; i++ {                                     // 合计 80 MB，若账本串台就会中止
		if out, _, err := Render(tp, payload); err != nil || out != "ok" {
			t.Fatalf("第 %d 次渲染被中止：out=%q err=%v", i+1, out, err)
		}
	}
}
