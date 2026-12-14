package tmplx

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"
)

// 本文件管的是 text/template **自带**的那几个会产出字符串的内置函数。
//
// funcMap 里的函数都是手工挑的，每一个都考虑过"结果会不会比输入大很多"；但标准库还自带
// printf / print / println / html / js / urlquery，它们不经过 funcMap，此前也就没人管。
// 它们的问题与 pad、replace、toJSONIndent 当初一样：capWriter 截的是**写出去**的字节，
// 而这些函数是先在内存里把整段结果拼好再交出去的——
//
//	{{printf "%1000000000d" 1}}                     一次分配 1 GB
//	{{$x = printf "%s%s" $x $x}} 连写 30 行         结果每行翻一倍，2^30 倍
//	{{html (html (html .body.text))}}               每层最多放大 6 倍
//
// 前一种模板作者边打字边预览就会撞上，后两种能把 256 MiB 的容器直接打到 OOM（审计 R-01）。
//
// 对策分两层：
//   - 同名覆盖这几个内置函数（text/template 先查用户函数表、再查内置表），
//     printf 的宽度 / 精度不许超过渲染上限，所有结果写过 renderCap 就停；
//   - funcMap 里会"放大"输入的函数（upper/lower/str/toJSON/formatTime/replace/join/pad）结果一律封顶。
//
// 于是任何一个中间值都不会超过 renderCap（外加输入载荷本身的大小），
// 怎么嵌套、怎么反复赋值，单个值的体积都是常数级的。

// renderCap 中间结果的封顶长度：比渲染上限多一个字节，
// 这样被截过的值写出去时 capWriter 仍能判出"截断了"、照常打上截断标记。
const renderCap = MaxRenderBytes + 1

// capStr 把 s 截到 renderCap 字节附近（向后补齐到 rune 边界，最多多出 3 个字节）。
// 不往回退到 rune 边界：退回去可能让长度落回 MaxRenderBytes 以内，capWriter 就判不出截断了。
func capStr(s string) string {
	if len(s) <= renderCap {
		return s
	}
	cut := renderCap
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return s[:cut]
}

// guardedBuiltins 覆盖 text/template 的同名内置函数（不记账的静态版本；执行期由 Render
// 换上记账版本，定义在 meter.go 的 newGuarded）。不进 FuncNames：
// 它们本来就能用，编辑器提示里也不该因此多出一排看起来像"新增"的函数。
var guardedBuiltins = newGuarded(nil)

// escInput 与 text/template 内置转义函数取参的口径一致：只有一个字符串参数时原样用，
// 否则按 fmt.Sprint 拼起来。结果再截一次，转义的放大倍数就只作用在封顶后的输入上。
// 第二个返回值是拼接本身处理的字节数（供记账）。
func escInput(args []any) (string, int) {
	if len(args) == 1 {
		if s, ok := args[0].(string); ok {
			return capStr(s), 0
		}
	}
	raw := sprintRaw(args)
	return capStr(raw), len(raw)
}

// isStringArg 与 fmt.Sprint 判"两个操作数之间要不要加空格"的口径一致。
func isStringArg(a any) bool {
	return a != nil && reflect.TypeOf(a).Kind() == reflect.String
}

// sprintRaw 等价于 fmt.Sprint，但拼过上限就停（结果未封顶，调用方 capStr）。
func sprintRaw(args []any) string {
	var b strings.Builder
	for k, a := range args {
		if b.Len() > MaxRenderBytes {
			break
		}
		if k > 0 && !isStringArg(args[k-1]) && !isStringArg(a) {
			b.WriteByte(' ')
		}
		fmt.Fprint(&b, a)
	}
	return b.String()
}

// sprintlnRaw 等价于 fmt.Sprintln，但拼过上限就停（结果未封顶，调用方 capStr）。
func sprintlnRaw(args []any) string {
	var b strings.Builder
	for k, a := range args {
		if b.Len() > MaxRenderBytes {
			break
		}
		if k > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprint(&b, a)
	}
	if b.Len() <= MaxRenderBytes {
		b.WriteByte('\n')
	}
	return b.String()
}

var (
	errFmtWidth = fmt.Errorf("printf 的宽度或精度不能超过 %d", MaxRenderBytes)
	errFmtStar  = errors.New("printf 不支持用 * 从参数取宽度或精度，请直接写数字")
	errFmtIndex = errors.New("printf 不支持 %[n] 形式的显式参数序号")
)

// sprintfRaw 等价于 fmt.Sprintf（结果未封顶，调用方 capStr），有三处收紧：
//
//   - 宽度、精度不许超过 MaxRenderBytes。fmt 的补齐是在交出结果之前整段分配好的，
//     {{printf "%1000000000d" 1}} 光这一句就要 1 GB。超过渲染上限的部分反正写不出去，
//     直接报错比悄悄夹小更好懂——模板作者能立刻看到哪一句写错了。
//   - 不收 * 与 %[n]。前者让宽度从参数里来（等于绕开上一条），后者让同一个参数被引用任意次；
//     两者在消息模板里都几乎用不到。
//   - 按"一个占位符一段"逐段格式化，结果写过上限就停：格式串里写一万个 %s、
//     每个都指向一份 1 MB 的字段，整段拼出来就是 10 GB。
//
// 其余行为（各占位符的输出、缺参数时的 %!d(MISSING)、多余参数的 %!(EXTRA …)）与 fmt 一致。
func sprintfRaw(format string, args []any) (string, error) {
	var b strings.Builder
	ai := 0
	for i := 0; i < len(format); {
		if b.Len() > MaxRenderBytes {
			return b.String(), nil
		}
		j := strings.IndexByte(format[i:], '%')
		if j < 0 {
			b.WriteString(format[i:])
			break
		}
		b.WriteString(format[i : i+j])
		i += j
		end, verb, err := scanVerb(format, i)
		if err != nil {
			return "", err
		}
		spec := format[i:end]
		i = end
		switch {
		case verb == 0:
			b.WriteString("%!(NOVERB)")
		case verb == '%':
			b.WriteByte('%')
		case ai < len(args):
			fmt.Fprintf(&b, spec, args[ai])
			ai++
		default:
			b.WriteString("%!" + string(verb) + "(MISSING)")
		}
	}
	if ai < len(args) && b.Len() <= MaxRenderBytes {
		b.WriteString("%!(EXTRA ")
		for k, a := range args[ai:] {
			if k > 0 {
				b.WriteString(", ")
			}
			if a == nil {
				b.WriteString("<nil>")
			} else {
				fmt.Fprintf(&b, "%T=%v", a, a)
			}
			if b.Len() > MaxRenderBytes {
				break
			}
		}
		b.WriteByte(')')
	}
	return b.String(), nil
}

// scanVerb 从 format[i]（必定是 '%'）开始读完一个占位符，返回它结束的位置与动词；
// 读到串尾也没有动词时 verb 为 0。
func scanVerb(format string, i int) (end int, verb rune, err error) {
	i++ // 跳过 '%'
	for i < len(format) && strings.IndexByte("+-# 0", format[i]) >= 0 {
		i++
	}
	readNum := func() error {
		n := 0
		for i < len(format) && format[i] >= '0' && format[i] <= '9' {
			n = n*10 + int(format[i]-'0')
			if n > MaxRenderBytes {
				return errFmtWidth
			}
			i++
		}
		return nil
	}
	check := func() error {
		if i < len(format) {
			switch format[i] {
			case '*':
				return errFmtStar
			case '[':
				return errFmtIndex
			}
		}
		return nil
	}
	if err := check(); err != nil {
		return 0, 0, err
	}
	if err := readNum(); err != nil {
		return 0, 0, err
	}
	if i < len(format) && format[i] == '.' {
		i++
		if err := check(); err != nil {
			return 0, 0, err
		}
		if err := readNum(); err != nil {
			return 0, 0, err
		}
	}
	if err := check(); err != nil {
		return 0, 0, err
	}
	if i >= len(format) {
		return i, 0, nil
	}
	r, size := utf8.DecodeRuneInString(format[i:])
	return i + size, r, nil
}
