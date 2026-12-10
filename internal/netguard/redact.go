package netguard

import (
	"errors"
	"net/url"
)

// RedactURLError 把 http.Client 返回的 *url.Error 里的完整地址换成只到主机名的形式，
// 其余原样保留（包括 Unwrap 链：errors.Is(err, ErrBlocked) 照常成立）。
//
// 为什么需要：*url.Error 的文字是 `Post "<完整 URL>": <原因>`，而很多出站地址本身就是凭据——
// 钉钉的 access_token、企业微信的 key、Bark 的设备键、Telegram 的 bot token，
// 阿里云 API 的 AccessKeyId 与签名，全都在查询串或路径里。这些地址在配置里是加密落盘、
// 在列表接口里是打码的，可一次投递失败就会把它们原样写进日志、运行态文件和界面上的状态栏，
// 前面那两层保护等于白做。
//
// 只留 scheme://host：主机名对排查问题足够（"连不上哪台机器"），路径与查询串里没有
// 排障需要、却最可能藏着密钥。userinfo 一并丢掉。
func RedactURLError(err error) error {
	var ue *url.Error
	if err == nil || !errors.As(err, &ue) {
		return err
	}
	red := *ue
	red.URL = RedactURL(ue.URL)
	if error(ue) == err {
		return &red
	}
	// url.Error 被别的错误包在里面：外层的文字里已经嵌着完整地址，只换掉内层不够，
	// 退而只留内层原因（它不含地址）并标明操作与主机。
	return &url.Error{Op: ue.Op, URL: red.URL, Err: ue.Err}
}

// RedactURL 返回只到主机名的地址形式：路径或查询串非空时以 "/…" 标示已隐去。
// 解析失败时不回显原文（原文可能就是带凭据的那一串）。
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(地址已隐藏)"
	}
	out := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		out += "/…"
	}
	return out
}
