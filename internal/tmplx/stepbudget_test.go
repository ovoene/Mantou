package tmplx

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// 审计 R-01：几乎不输出的嵌套 range 不会触发输出上限，必须由循环步数预算中止。
// 4000 个元素两层嵌套是 1600 万次迭代，修复前单核约 30 秒。
func TestRenderStopsNestedRangeWithoutOutput(t *testing.T) {
	items := make([]any, 4000)
	for i := range items {
		items[i] = "a"
	}
	data := map[string]any{"body": map[string]any{"items": items}}
	tpl, err := Compile("t", `{{range $a := .body.items}}{{range $b := $.body.items}}{{if eq $a "zzz"}}x{{end}}{{end}}{{end}}done`)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, _, rerr := Render(tpl, data)
	if !errors.Is(rerr, ErrTooLarge) {
		t.Fatalf("应因循环次数超限返回 ErrTooLarge，实际 %v", rerr)
	}
	if !strings.Contains(out, "循环次数过多") {
		t.Fatalf("输出应带中止标记，实际 %q", out)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("预算没有及时生效，耗时 %v", d)
	}
}

// range 一个整数字面量（Go 1.22 起支持）同样受预算约束。
func TestRenderStopsRangeOverHugeInt(t *testing.T) {
	tpl, err := Compile("t", `{{range 1000000000}}{{end}}ok`)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, rerr := Render(tpl, nil); !errors.Is(rerr, ErrTooLarge) {
		t.Fatalf("应返回 ErrTooLarge，实际 %v", rerr)
	}
}

// define 出来的子模板里的 range 也要被计步。
func TestRenderBudgetCoversDefinedTemplates(t *testing.T) {
	tpl, err := Compile("t", `{{define "loop"}}{{range 1000000000}}{{end}}{{end}}{{template "loop"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, rerr := Render(tpl, nil); !errors.Is(rerr, ErrTooLarge) {
		t.Fatalf("应返回 ErrTooLarge，实际 %v", rerr)
	}
}

// 正常规模的循环不受影响，且计数器按次独立：同一模板并发渲染互不串台。
func TestRenderBudgetPerExecution(t *testing.T) {
	items := make([]any, 300)
	for i := range items {
		items[i] = i
	}
	tpl, err := Compile("t", `{{range .items}}{{range $.items}}{{end}}{{end}}ok`)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, _, rerr := Render(tpl, map[string]any{"items": items})
			if rerr != nil || out != "ok" {
				t.Errorf("9 万次以内的正常循环不应被中止：out=%q err=%v", out, rerr)
			}
		}()
	}
	wg.Wait()
}

// 输出写满后立即停止执行：后面的 toJSON 不应再被调用。
func TestRenderStopsAfterOutputCap(t *testing.T) {
	items := make([]any, 50000)
	for i := range items {
		items[i] = strings.Repeat("x", 64)
	}
	tpl, err := Compile("t", `{{range .items}}{{toJSON $.items}}{{end}}`)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, _, rerr := Render(tpl, map[string]any{"items": items})
	if !errors.Is(rerr, ErrTooLarge) || !strings.HasSuffix(out, "（内容过长已截断）") {
		t.Fatalf("应截断并带标记：err=%v", rerr)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("写满后仍在空转，耗时 %v", d)
	}
}
