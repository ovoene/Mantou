package tmplx

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"text/template"
	"time"
	"unicode/utf8"
)

// 本文件是一次渲染的"工作量账本"，与计步（MaxRangeSteps）、输出上限（MaxRenderBytes）并列，
// 是模板引擎的第三道闸。
//
// 计步只数循环迭代与子模板调用的**次数**，不管每一次里做了多少事：
//
//	{{range .body.items}}{{$_ := toJSON $}}{{end}}
//
// 每一步都把整份载荷（入站上限 4 MiB）序列化一遍，只用到计步预算的 1% 就是 4 GB 的工作量；
// 一份 381 字节的模板在 2000 次迭代里各调 20 次 html，实测跑了 3 分半钟。
// 载荷与条数都由外部推送决定，模板本身看起来也完全正常——这是一条可以从外部触发的 CPU 耗尽路径。
//
// 对策：
//   - 每次模板函数调用都按它实际处理的字节数（读入 + 产出）记账，合计不许超过 MaxRenderWork；
//   - 墙钟兜底：标准库的 eq / lt / index 这类内置函数没法改写记账（比较两段 2 MB 的字符串
//     就是 2 MB 的工作），它们由 renderTimeout 收住——每次循环迭代、每次子模板调用、
//     每次函数调用都会看一眼时间。
//
// 记账在 Render 里按次绑定（见 newFuncs / newGuarded 的 m 参数），编译期用的是 nil 账本，不记账。

// MaxRenderWork 单次渲染里模板函数合计最多处理多少字节。
//
// 64 MiB 是入站载荷上限（4 MiB）的 16 倍：一份正常模板把整份载荷完整处理十几遍也用不完；
// 而它在任何设备上都只是亚秒级的工作量，64 路并发同时撞上限仍然可控。
const MaxRenderWork = 64 << 20

// callCost 每次函数调用的固定记账：反射调用本身就有开销，海量的空转调用也要有代价。
const callCost = 16

// renderTimeout 单次渲染的墙钟上限，兜住记账管不到的那部分（见文件头）：
// 内置的 eq / lt / index 比较大字符串，以及 {{range}} 一个 map 时标准库每次都要做的键排序。
//
// 它只是兜底，必须比"预算之内最慢的正常渲染"宽松得多，否则在慢设备或高负载下会误伤：
// 墙钟算的是排队等 CPU 的时间，而不是这次渲染自己用掉的。实测 8 路并发、每路把 10 万步计步预算
// 用到九成，正常构建 0.3 秒、开竞态检测（约慢 10 倍）3.2 秒；2 秒的上限在后者里就把正常模板截断了。
// 10 秒对正常模板留足了余量，对失控的模板仍是有限的代价。
// 是变量只为测试能调小；生产路径不修改它。
var renderTimeout = 10 * time.Second

var (
	errWorkBudget = errors.New("模板函数处理的数据量超出上限")
	errDeadline   = errors.New("模板执行时间超出上限")
)

// meter 一次渲染的预算账本。nil 账本什么都不记（编译期占位用）。
// 一次 Execute 只在一个协程里跑，不需要锁。
type meter struct {
	steps    int
	work     int
	deadline time.Time
}

func newMeter() *meter { return &meter{deadline: time.Now().Add(renderTimeout)} }

// step 是注入到每个 range 循环体与每个子模板开头的计步函数（见 instrumentRanges）。
func (m *meter) step() (string, error) {
	if m == nil {
		return "", nil
	}
	m.steps++
	if m.steps > MaxRangeSteps {
		return "", errStepBudget
	}
	if time.Now().After(m.deadline) {
		return "", errDeadline
	}
	return "", nil
}

// charge 记一次函数调用处理了 n 字节。超出预算或超时就返回错误，Execute 随之停下。
//
// 记账发生在函数做完之后：单次调用的工作量以载荷大小为界（毫秒级），多做的那一次无关紧要，
// 而事后记账才能拿到"实际产出多长"这个最准的数。
func (m *meter) charge(n int) error {
	if m == nil {
		return nil
	}
	m.work += callCost + n
	if m.work > MaxRenderWork {
		return errWorkBudget
	}
	if time.Now().After(m.deadline) {
		return errDeadline
	}
	return nil
}

// scalarLen 标量参数的字节数：字符串与 json.Number 的解析、比较都与长度同阶。
// 集合按 0 计：不会把集合整个展开的函数（first / count / list）对它们是常数级的。
func scalarLen(v any) int {
	switch t := v.(type) {
	case string:
		return len(t)
	case json.Number:
		return len(t)
	}
	return 0
}

// strOf 是 toStr 加上它自己的记账：集合要整段序列化成 JSON（与载荷同阶），按产出长度计；
// 标量的转换是常数级（字符串原样返回，不复制）。
func strOf(v any) (string, int) {
	s := toStr(v)
	switch v.(type) {
	case []any, map[string]any:
		return s, len(s)
	}
	return s, 0
}

// capBytes 是 capStr 的 []byte 版本：先截再转字符串，免得为一段注定被截掉的 4 MB 先复制一遍。
func capBytes(b []byte) string {
	if len(b) <= renderCap {
		return string(b)
	}
	cut := renderCap
	for cut < len(b) && !utf8.RuneStart(b[cut]) {
		cut++
	}
	return string(b[:cut])
}

// appendCapped 把 s 追加进 b，但 b 不超过 max 字节（截断点向后补齐到 rune 边界，最多多出 3 字节，
// 口径与 capStr 一致）；返回 b 是否已经写满。
//
// 结果会被拼长的函数（replace / join）都用它边拼边截，而不是先整段拼好再 capStr：
// 后者在截断之前就已经把整段分配出来了，而那一整段的体积由外部载荷决定。
func appendCapped(b *strings.Builder, s string, max int) bool {
	room := max - b.Len()
	if room <= 0 {
		return true
	}
	if len(s) < room {
		b.WriteString(s)
		return false
	}
	cut := room
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	b.WriteString(s[:cut])
	return true
}

// mapStr 是 upper / lower 这类"逐字符映射"函数的记账外壳。
func mapStr(m *meter, v any, f func(string) string) (string, error) {
	s, c := strOf(v)
	out := f(s)
	return capStr(out), m.charge(c + len(s) + len(out))
}

// newFuncs 生成 funcMap：m 为 nil 时是编译期与 FuncNames 用的静态表，Render 里按次绑定真正的账本。
//
// 每一项都只是"原函数 + 记账"的外壳，函数本身的语义全在 tmplx.go 里的 tplXxx。
// 返回值多带一个 error：text/template 遇到非 nil 的第二返回值会立刻中止 Execute。
func newFuncs(m *meter) template.FuncMap {
	return template.FuncMap{
		// ---- 取值兜底 ----
		"default": func(d, v any) (any, error) { return tplDefault(d, v), m.charge(scalarLen(v)) }, // {{default "无" .备注}}
		"coalesce": func(vs ...any) (any, error) { // {{coalesce .优先 .次选 "兜底"}}
			n := 0
			for _, v := range vs {
				n += scalarLen(v)
			}
			return tplCoalesce(vs...), m.charge(n)
		},

		// ---- 字符串 ----
		// 全部经 toStr 收口，而不是直接绑 strings.ToUpper 之类：绑原型的话
		// {{upper .数量}} 会因为参数不是 string 而让整次渲染报错，而"这个字段这次是数字"
		// 完全取决于源系统，不该由模板作者承担。
		"upper": func(v any) (string, error) { return mapStr(m, v, strings.ToUpper) },
		"lower": func(v any) (string, error) { return mapStr(m, v, strings.ToLower) },
		"trim": func(v any) (string, error) {
			s, c := strOf(v)
			out := strings.TrimSpace(s)
			return out, m.charge(c + len(s) - len(out))
		},
		"contains": func(sub, v any) (bool, error) {
			s, c1 := strOf(v)
			p, c2 := strOf(sub)
			return strings.Contains(s, p), m.charge(c1 + c2 + len(s))
		},
		"hasPrefix": func(p, v any) (bool, error) {
			s, c1 := strOf(v)
			q, c2 := strOf(p)
			return strings.HasPrefix(s, q), m.charge(c1 + c2 + len(q))
		},
		"hasSuffix": func(sfx, v any) (bool, error) {
			s, c1 := strOf(v)
			q, c2 := strOf(sfx)
			return strings.HasSuffix(s, q), m.charge(c1 + c2 + len(q))
		},
		"replace": func(old, new, v any) (string, error) {
			s, c1 := strOf(v)
			o, c2 := strOf(old)
			n, c3 := strOf(new)
			out := replaceCapped(s, o, n, MaxRenderBytes)
			return out, m.charge(c1 + c2 + c3 + len(s) + len(out))
		},

		"truncate": func(n int, v any) (string, error) { // {{truncate 100 .描述}}
			s, c := strOf(v)
			out := truncateStr(n, s)
			return out, m.charge(c + len(out))
		},
		"str": func(v any) (string, error) { // 显式转字符串（比较数字与字符串时有用）
			s, c := strOf(v)
			out := capStr(s)
			return out, m.charge(c + len(out))
		},
		"pad": func(n int, v any) (string, error) { // {{pad 8 .编号}} 右侧补空格，用于对齐
			s, c := strOf(v)
			out := padStr(n, s)
			return out, m.charge(c + len(s) + len(out))
		},

		// ---- 集合 ----
		"join": func(sep string, v any) (string, error) { // {{join "、" .收件人}}
			out, work := joinCapped(sep, v)
			return out, m.charge(work)
		},
		"first": func(v any) (any, error) { return tplFirst(v), m.charge(0) },
		"last":  func(v any) (any, error) { return tplLast(v), m.charge(0) },
		// len 对 nil / 非集合会报错，count 一律给 0
		"count": func(v any) (int, error) { return tplCount(v), m.charge(scalarLen(v)) },
		// {{range list .body.items}}：一条也好、一批也好，循环写法只有一种
		"list": func(v any) ([]any, error) { return tplList(v), m.charge(0) },

		// ---- 数值 ----
		"add": func(a, b any) (float64, error) { return toNum(a) + toNum(b), m.charge(scalarLen(a) + scalarLen(b)) },
		"sub": func(a, b any) (float64, error) { return toNum(a) - toNum(b), m.charge(scalarLen(a) + scalarLen(b)) },
		"num": func(v any) (float64, error) { return toNum(v), m.charge(scalarLen(v)) },
		// fixed 保留小数位：数值直接用 {{.数值}} 会渲染成 1.234e+06 这种科学计数法
		//（JSON 数字进 Go 是 float64），在通知里是不可接受的。
		"fixed": func(n int, v any) (string, error) { return tplFixed(n, v), m.charge(scalarLen(v)) }, // {{fixed 2 .数值}}

		// ---- 时间 ----
		// now 是本表里唯一读外部状态的函数，读的只是墙上时钟：它既无法用于探测环境，
		// 也不携带任何机密，而"消息里带一个生成时间"是极常见的需求。
		"now": func() (time.Time, error) { return time.Now(), m.charge(0) },
		"formatTime": func(layout string, v any) (string, error) { // {{formatTime "2006-01-02 15:04:05" .时间}}
			raw := tplFormatTime(layout, v)
			return capStr(raw), m.charge(2*scalarLen(v) + len(layout) + len(raw))
		},

		// ---- JSON ----
		// toJSON 双用：调试时把整个对象打出来看结构，以及在自定义 HTTP 请求体里
		// 安全地插入一段可能含引号 / 换行的文本（{{toJSON .message}} 会带上引号并转义）。
		"toJSON": func(v any) (string, error) {
			b, err := json.Marshal(v)
			if err != nil {
				return "", m.charge(0)
			}
			return capBytes(b), m.charge(len(b))
		},
		"toJSONIndent": func(v any) (string, error) {
			b, err := json.Marshal(v)
			if err != nil {
				return "", m.charge(0)
			}
			out := indentJSON(b, MaxRenderBytes)
			return string(out), m.charge(len(b) + len(out))
		},
	}
}

// newGuarded 生成 guardedBuiltins（覆盖 text/template 同名内置函数的那一组，见 builtins.go）。
func newGuarded(m *meter) template.FuncMap {
	return template.FuncMap{
		"printf": func(format string, args ...any) (string, error) {
			raw, err := sprintfRaw(format, args)
			if err != nil {
				return "", err
			}
			return capStr(raw), m.charge(len(format) + len(raw))
		},
		"print": func(args ...any) (string, error) {
			raw := sprintRaw(args)
			return capStr(raw), m.charge(len(raw))
		},
		"println": func(args ...any) (string, error) {
			raw := sprintlnRaw(args)
			return capStr(raw), m.charge(len(raw))
		},
		"html":     func(args ...any) (string, error) { return escapeWith(m, args, template.HTMLEscapeString) },
		"js":       func(args ...any) (string, error) { return escapeWith(m, args, template.JSEscapeString) },
		"urlquery": func(args ...any) (string, error) { return escapeWith(m, args, url.QueryEscape) },
	}
}

// escapeWith 是 html / js / urlquery 的共同外壳：输入先封顶，转义的放大倍数就只作用在封顶后的输入上。
func escapeWith(m *meter, args []any, esc func(string) string) (string, error) {
	in, c := escInput(args)
	out := esc(in)
	return capStr(out), m.charge(c + len(in) + len(out))
}
