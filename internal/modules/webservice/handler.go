package webservice

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mantou/internal/auth"
	"mantou/internal/config"
	"mantou/internal/errpage"
	"mantou/internal/fsx"
	"mantou/internal/httpx"
	"mantou/internal/ipx"
	"mantou/internal/logx"
)

// 本文件是 webservice 的请求处理层：三类子项（反代 / 静态 / 重定向）各自的 http.Handler，
// 以及包裹在它们外面的计数与访问日志埋点（instrument）和响应写入器（statusWriter）。

// idleCloser 是「能主动关掉自己连接池里空闲连接」的东西，实际只有 *http.Transport。
//
// 单独起个接口是为了让 listenServer 不必知道处理器里到底藏了什么：静态站点与跳转
// 压根没有连接池，反代才有，收集端拿到 nil 就跳过。
type idleCloser interface{ CloseIdleConnections() }

// buildChildHandler 依据子项类型构造处理器（反向代理 / 静态站点 / 重定向），
// 叠加访问控制中间件，最外层再包裹连接计数与访问日志。
//
// 第二个返回值是这个子项的连接池（只有反代有，其余为 nil）：监听被关闭或重建时
// 要就地把它池子里的空闲连接关掉，否则那些 socket 得等 IdleConnTimeout 到期。
func buildChildHandler(m *Module, service string, ch config.WebChild) (http.Handler, idleCloser) {
	var base http.Handler
	var idle idleCloser
	switch ch.Type {
	case "static":
		// Intercept 贴着文件服务器：http.FileServer 找不到文件时写的是
		// "404 page not found" 一行纯文本，那正是要换掉的"默认显示"。
		// 必须在压缩之内（更靠里），否则扣下来的响应体是压过的。
		base = errpage.Intercept(staticHandlerIn(ch, m.DataDir()))
		if ch.Static.Gzip {
			// 只压静态路径，且包在访问控制之内：
			//   - 不包反向代理——后端很可能已经压过（重复压缩纯耗 CPU，还要处理 Content-Encoding
			//     协商），对 SSE 这类流式响应加压缩还会破坏实时性；
			//   - 包在访问控制之内，所以 403/429 这类小错误页也不会走压缩。
			// 压不压的五道闸在 internal/httpx，与面板共用同一份判定。
			base = httpx.WithGzip(base)
		}
	case "redirect":
		base = redirectHandler(ch)
	default: // proxy
		var tr *http.Transport
		base, tr = proxyHandler(m, service, ch)
		if tr != nil {
			idle = tr
		}
	}
	h := applyMiddleware(m, service, ch, base)
	counter := m.connCounter(ch.ID)
	return m.instrument(service, ch, counter, h), idle
}

// instrument 包裹子项处理器：仅负责统计活跃连接数，以及（在开启「记录访问日志」时）记录
// 三类事件——连接 / 断开 / 错误；每类按 IP（连接/断开）或签名（错误）在 10 分钟窗口内仅首条，杜绝刷屏。
// 「链接状态」（前端到后端是否正常访问）由周期主动探测 (runProbe) 统一维护，与本路径完全解耦：
// 即便零访问、或访问日志开关关闭、或受 10/s 写速限速压制，链接状态仍独立、准时地反映后端可达性。
// 开关关闭时不写任何访问日志（含环形缓冲）。
func (m *Module) instrument(service string, ch config.WebChild, counter *int64, next http.Handler) http.Handler {
	logAccess := ch.Proxy.AccessLog
	childID := ch.ID
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(counter, 1)
		defer atomic.AddInt64(counter, -1)
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK, wg: newWriteGuard(w, r)}
		// 兜底撤闸：Write / ReadFrom 里每段都是"上闸—写—撤闸"配对的，唯一漏掉的可能是
		// 中途 panic。写超时设在连接上，带着它离场会让这条 keep-alive 连接上的下一个请求
		// 一开始就撞到一个已经过期的超时。
		defer sw.wg.disarm()
		next.ServeHTTP(sw, r)
		dur := time.Since(start).Milliseconds()
		now := time.Now()
		ip := remoteIP(r)
		// 扫描封禁记账（见 scanban.go）。必须放在下面那条 403 的提前 return 之前——
		// IP 规则拒绝正好是扫描器最常撞上的一种 403，从这里漏掉它等于把最该记的那批放过去。
		// 闸门本身在监听层（见 listenServer.handler），这里只负责记账。
		if scanBanCountable(sw) {
			if until, newly := m.scanBan.strike(r, now); newly {
				m.recordScanBan(service, childID, ip, until)
			}
		}
		// 判定事件类型：客户端主动挂断 → 断开；状态码 ≥400 → 错误；其余 → 连接（新连接 / 在途活动）。
		kind := eventConnect
		status := 0
		var sig, reason string
		switch {
		case sw.clientAborted:
			kind = eventDisconnect
		case sw.status >= 400:
			// 403 专属 IP 规则拒绝（见 withIPFilter），已由 recordDenied 记为独立的 denied 事件，
			// 此处不再作为通用 error 重复记录，避免一条拒绝产生两条日志。
			if sw.status == http.StatusForbidden {
				return
			}
			kind = eventError
			status = sw.status
			// 路径进的是抑制表的键（那张表最多 8192 条），而它的长度由请求方决定：
			// 不截断的话，一批各不相同的超长路径就能把这张"有界"的表撑到几个 GB。
			// 截短只会让超长路径共用一个去重窗口，那正是想要的效果。
			sig = childID + "\x00" + clampAccessField(r.URL.Path) + "\x00" + strconv.Itoa(sw.status)
			// 具体原因：优先取上游 err.Error()（ErrorHandler 捕获），
			// 回退到 http.StatusText（如后端直返 404/500 时无上游 err）。
			reason = sw.errMsg
			if reason == "" {
				reason = http.StatusText(status)
			}
		}
		// 注：链接状态（linkStatus）不再由逐请求驱动，改由周期主动探测 (runProbe) 统一写入，
		// 与真实流量、10/s 日志限速完全解耦；此处只负责「访问日志」三类事件的记录与限速。
		// 访问日志开关关闭：完全不写任何访问/连接/错误日志。
		if !logAccess {
			return
		}
		// 抑制：连接/断开按「IP + 子项」去重（同一 IP 访问不同服务各自独立计窗口，
		//   既避免单服务被同一 IP 刷屏，又不会吞掉其它子项的访问记录）；错误按签名去重。
		key := kind + "\x00" + ip + "\x00" + childID
		if kind == eventError {
			key = eventError + "\x00" + sig
		}
		if !m.suppressor.allow(key, now) {
			return
		}
		// 全局访问日志写速限速：每秒最多 logGlobalRPS 条。
		// 即便海量不同 IP 各自通过去重（每个都是新 key），实际落盘/入缓冲的写速也被压到该值，
		// 与抑制表、环形缓冲共同构成「内存有界 + 写速有界」双保险。
		if !m.logRate.allow(now) {
			return
		}
		entry := AccessEntry{
			Time:    now.UnixMilli(),
			ChildID: childID,
			Service: service,
			Method:  eventLabel(kind), // 前端「请求」列以事件类型标注
			// Host 与 Reason 的内容由请求方决定，进环形缓冲之前先截断（见 clampAccessField）。
			Host:   clampAccessField(r.Host),
			Status: status,
			DurMS:  dur,
			Remote: ip,
			Event:  kind,
			Reason: clampAccessField(reason),
		}
		m.recordAccess(entry)
		parent, child := splitService(service)
		switch kind {
		case eventConnect:
			m.log.Info(accessSentence("访问了", ip, parent, child, 0, ""), "childId", childID)
		case eventDisconnect:
			m.log.Info(accessSentence("断开了", ip, parent, child, 0, ""), "childId", childID)
		default: // eventError
			m.log.Warn(accessSentence("访问", ip, parent, child, status, reason), "childId", childID, "status", status)
		}
	})
}

func staticHandler(ch config.WebChild) http.Handler { return staticHandlerIn(ch, "") }

// staticHandlerIn 构建静态站点处理器。dataDir 是本进程实际的数据目录。
//
// 防御性校验：即便配置绕过了保存期校验（手改配置、旧版本导入），运行期也按与保存时
// 完全相同的规则（fsx.CheckStaticRoot：系统敏感目录、数据目录、符号链接解析）再判一次。
// 早先这里只认 "/data"，原生部署的数据目录（./data、/var/lib/mantou）完全不拦（审计 S-01）。
func staticHandlerIn(ch config.WebChild, dataDir string) http.Handler {
	root := ch.Static.Root
	if err := fsx.CheckStaticRoot(root, dataDir); err != nil {
		// 原因只进日志。这一页是给公网访客看的，写上"去哪个页面改哪个字段"等于
		// 把管理面的存在与位置告诉正在扫路径的人；管理员从日志与站点配置页都能看到真因。
		logx.L().Warn("静态站点的根目录配置不合法，该子项将对访客返回 500",
			"childId", ch.ID, "root", root, "reason", err.Error())
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			errpage.Write(w, r, errpage.Page{
				Status: http.StatusInternalServerError,
				Title:  "站点配置不可用",
				Detail: "这个站点暂时无法提供服务。",
				Hint:   "请稍后再试，或联系站点管理员。",
			})
		})
	}
	index := ch.Static.Index
	if index == "" {
		index = "index.html"
	}
	return &staticFiles{root: root, index: index, spa: ch.Static.SPAFallback, dirList: ch.Static.DirList}
}

// staticFiles 提供静态站点的文件。刻意不把请求整个交给 http.FileServer：
//   - 路径先规范化再落到磁盘。原先 SPA 回退那步是 os.Stat(root + r.URL.Path)，
//     ".." 会把它带到站点外，于是响应码成了"这个绝对路径在宿主机上存不存在"的探针；
//   - 目录默认不列清单（列表会把备份文件、子目录一并交给访客）；
//   - 点开头的文件默认不发（.git/、.env 这类），.well-known 例外；
//   - 配置里那个 Index 文件名真正生效——FileServer 只认死了的 index.html。
type staticFiles struct {
	root    string
	index   string
	spa     bool
	dirList bool // 允许列目录
}

func (s *staticFiles) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel, ok := cleanSitePath(r.URL.Path)
	if !ok || hiddenSitePath(rel) {
		// 与"文件不存在"同一个出口：拒绝的理由不该从状态码里读出来。
		s.miss(w, r)
		return
	}
	f, st, err := s.open(rel)
	if err != nil {
		s.miss(w, r)
		return
	}
	defer f.Close()
	if st.IsDir() {
		// 目录必须带尾斜杠，否则页面内的相对链接会少拼一层（标准库同样这么跳）。
		if !strings.HasSuffix(r.URL.Path, "/") {
			redirectToDir(w, r, rel)
			return
		}
		s.serveDir(w, r, rel)
		return
	}
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

// open 打开站点内的一个路径。
//
// 用 os.Root（Go 1.24 起）而不是 http.Dir：后者只把**路径字符串**收敛在根目录以内，
// 落到磁盘那一步照样跟着符号链接走。于是站点根里一条 `pub -> /etc` 就能让访客读到
// 站点外的文件，而路径检查全都是过的（"/pub/passwd" 本身规规矩矩）。
// os.Root 交给内核判定（Linux 上 openat2 + RESOLVE_BENEATH），指向根外的链接直接打不开，
// 指向根内的相对链接仍然能用——`current -> releases/v3` 这类正常用法不受影响。
//
// 已知的行为收窄：os.Root 把**绝对路径的链接目标**一律判成逃逸，哪怕目标就在根里
// （它的约束模型是逐段 openat + 不许离开根，绝对路径在这个模型里没法表达）。
// 所以站点根内写成 `current -> /srv/www/releases/v3` 的链接改动后取不到，改成相对目标即可。
// 不为它加回退（失败后用 EvalSymlinks 判一下是否仍在根内、再按普通路径打开）是刻意的：
// 那会在"检查"与"打开"之间留一个可替换链接的时间窗，而能往站点根里写链接的人正是
// 这条缺陷唯一的攻击者。
//
// 每个请求开一次根句柄再关掉，而不是在构造时开一个长期持有：
//   - 静态站点的处理器随配置重载重建，长期句柄要跟着加一条关闭路径，而它没有；
//   - Windows 上长期持有目录句柄会影响管理员改名/删除那个目录；
//   - 代价是每个请求多一次 open+close，与它本来就要做的 open/stat/read/close 相比可以忽略。
//
// 另一个好处是不必再自己挡 Windows 的反斜杠：os.Root 不接受非 "/" 分隔符的路径。
func (s *staticFiles) open(rel string) (http.File, os.FileInfo, error) {
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	f, err := root.Open(rootRel(rel))
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, st, nil
}

// rootRel 把站点内的绝对路径（cleanSitePath 的产物，形如 "/a/b"）换成 os.Root 要的相对形式。
// 根目录自身写成 "."：os.Root 拒绝绝对路径，也拒绝空串。
func rootRel(rel string) string {
	p := strings.TrimPrefix(rel, "/")
	if p == "" {
		return "."
	}
	return p
}

// serveDir 处理命中目录的请求：先找本目录的 Index 文件，其次才考虑列清单。
func (s *staticFiles) serveDir(w http.ResponseWriter, r *http.Request, rel string) {
	if f, st, err := s.open(path.Join(rel, s.index)); err == nil {
		defer f.Close()
		if !st.IsDir() {
			http.ServeContent(w, r, st.Name(), st.ModTime(), f)
			return
		}
	}
	if s.dirList {
		s.listDir(w, r, rel)
		return
	}
	s.miss(w, r)
}

// listDir 列出一个目录。
//
// 原先这一步是把整个请求交回 http.FileServer 去列。那样等于在这个处理器的正中间开了个
// 旁路：FileServer 会拿 r.URL.Path 重新解析一遍路径、重新开文件，上面那几道
// （cleanSitePath、hiddenSitePath、os.Root 的根内约束）在这条分支上一条都不生效。
// 于是"目录默认不列清单"这句话在开了列表之后连带把别的硬化也一起关掉了。
//
// 自己列还顺手解决一件事：点开头的条目不写进清单。它们本来就取不到（hiddenSitePath 会拒），
// 把名字列出来只是白告诉访客这里有个 .env。
func (s *staticFiles) listDir(w http.ResponseWriter, r *http.Request, rel string) {
	f, _, err := s.open(rel)
	if err != nil {
		s.miss(w, r)
		return
	}
	defer f.Close()
	ents, err := f.Readdir(-1)
	if err != nil {
		s.miss(w, r)
		return
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })

	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
	b.WriteString("<title>")
	b.WriteString(html.EscapeString(rel))
	b.WriteString("</title></head><body><pre>\n")
	for _, e := range ents {
		name := e.Name()
		if hiddenSitePath(name) {
			continue
		}
		if e.IsDir() {
			name += "/"
		}
		// href 用 url.URL 转义（路径里可能有空格、井号、问号），显示文本用 HTML 转义。
		// 两种转义不能混用：拿转义后的 HTML 当 href，或拿原始名字当 HTML，都会出问题。
		href := (&url.URL{Path: name}).String()
		b.WriteString("<a href=\"")
		b.WriteString(html.EscapeString(href))
		b.WriteString("\">")
		b.WriteString(html.EscapeString(name))
		b.WriteString("</a>\n")
	}
	b.WriteString("</pre></body></html>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// 目录清单随文件增删而变，不该被缓存住。
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, b.String())
	}
}

// miss 是所有"给不出这个路径"的统一出口：SPA 站回站点首页交给前端路由认路，
// 否则 404。
func (s *staticFiles) miss(w http.ResponseWriter, r *http.Request) {
	if s.spa {
		if f, st, err := s.open(s.index); err == nil {
			defer f.Close()
			if !st.IsDir() {
				http.ServeContent(w, r, st.Name(), st.ModTime(), f)
				return
			}
		}
	}
	http.NotFound(w, r)
}

// cleanSitePath 把请求路径规范化成站点内的相对路径；含 ".." 段一律判否。
// 浏览器发出请求前就会自己规范化掉 ".."，所以带着它到达的请求本就不是正常访问。
func cleanSitePath(p string) (string, bool) {
	if p == "" {
		return "/", true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", false
		}
	}
	return path.Clean("/" + p), true
}

// hiddenSitePath 判断路径里有没有点开头的文件名。默认不发这类文件：静态根目录
// 常常就是一个项目目录，.git/config 与 .env 都在里面。.well-known 是公认的例外
// （证书校验、各类站点声明文件都放在那儿）。
func hiddenSitePath(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if len(seg) > 1 && seg[0] == '.' && seg != ".well-known" {
			return true
		}
	}
	return false
}

// redirectToDir 给目录补上尾斜杠，与标准库一致用 301。
//
// Location 用 cleanSitePath 归一化后的 rel 重建，而**不是**照抄 r.URL.EscapedPath()：
// 后者是客户端原样递上来的路径，"//evil.example" 这种写法会被浏览器当作协议相对 URL，
// 于是这一跳成了开放重定向（要够到还得站点根里恰好有个同名目录，但把客户端输入直接
// 回写进 Location 本身就不该做）。rel 出自 path.Clean("/"+p)，必然以单个 "/" 开头。
func redirectToDir(w http.ResponseWriter, r *http.Request, rel string) {
	target := rel
	if !strings.HasSuffix(target, "/") {
		// rel 已经是 "/" 时不能再拼一道：Location: "//" 又变回协议相对 URL。
		target += "/"
	}
	loc := (&url.URL{Path: target}).String()
	if q := r.URL.RawQuery; q != "" {
		loc += "?" + q
	}
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusMovedPermanently)
}

// maxUpstreamWeight 单个后端的权重上限：防止用户填入超大权重使加权展开表过度膨胀。
const maxUpstreamWeight = 128

// proxyMaxIdleConnsPerHost 反代到单个后端保持的最大空闲连接数。
// 标准库默认仅 2，反代高并发下会频繁新建/关闭到后端的连接；这里显式放大以复用连接、降低握手开销。
const proxyMaxIdleConnsPerHost = 128

// proxyCopyBufSize ReverseProxy 复制响应体所用缓冲区大小（与标准库默认值一致）。
const proxyCopyBufSize = 32 * 1024

// proxyBufferPool 为所有反代子项共享的响应体复制缓冲池。
// 标准库在 BufferPool 为 nil 时对「每个请求」都新分配 32 KB；高并发下这部分内存
// 全部落到堆上并推高 GC 频率。改为 sync.Pool 复用后，稳态分配量与并发数成正比而非请求数。
// 注意：走 sendfile/ReadFrom 快路径的响应不会用到这里的缓冲（无需分配）。
var proxyBufferPool = &bufferPool{
	pool: sync.Pool{New: func() any {
		b := make([]byte, proxyCopyBufSize)
		return &b
	}},
}

// bufferPool 实现 httputil.BufferPool。
type bufferPool struct {
	pool sync.Pool
}

func (p *bufferPool) Get() []byte {
	return *(p.pool.Get().(*[]byte))
}

func (p *bufferPool) Put(b []byte) {
	if cap(b) < proxyCopyBufSize {
		return // 非本池分配的短缓冲不回收，避免污染池内元素尺寸
	}
	b = b[:proxyCopyBufSize]
	p.pool.Put(&b)
}

// proxyHandler 构造反向代理处理器，并把它用的连接池一并交出去（见 buildChildHandler）。
//
// 收 *Module 而不是只收 log：下面那条 Transport 的拨号钩子是 m 的方法（见 dialguard.go），
// 它要在拨号时读模块里那份面板端口。
func proxyHandler(m *Module, service string, ch config.WebChild) (http.Handler, *http.Transport) {
	// 收集有效后端及其权重：权重 ≤0 视为 1，并夹到上限，避免超大权重撑爆下方展开表。
	type upstream struct {
		url    *url.URL
		weight int
	}
	var ups []upstream
	for _, up := range ch.Upstreams {
		raw := strings.TrimSpace(up.URL)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		w := up.Weight
		if w <= 0 {
			w = 1
		} else if w > maxUpstreamWeight {
			w = maxUpstreamWeight
		}
		ups = append(ups, upstream{url: u, weight: w})
	}
	if len(ups) == 0 {
		// 同 staticHandler：真因进日志，页面上不提管理面。
		m.log.Warn("反向代理站点没有可用后端，该子项将对访客返回 502",
			"service", service, "childId", ch.ID)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			errpage.Write(w, r, errpage.Page{
				Status: http.StatusBadGateway,
				Title:  "站点暂时不可用",
				Detail: "这个站点后面没有可以处理请求的服务。",
				Hint:   "请稍后再试，或联系站点管理员。",
			})
		}), nil
	}

	// 将后端按权重展开成一张选择表：权重为 n 的后端出现 n 次。
	// 轮询按序号取模、iphash 按客户端 IP 哈希取模，都落到此表即可同时兼顾「加权」。
	var ring []*url.URL
	for _, u := range ups {
		for k := 0; k < u.weight; k++ {
			ring = append(ring, u.url)
		}
	}

	// preserveHost=true 时透传客户端原始 Host；默认（false）改写为上游目标 Host。
	preserveHost := ch.Proxy.PreserveHost
	// trustProxy 决定客户端送来的 X-Forwarded-* 采信不采信（见下面 Director 里那段）。
	// 与入站侧的 HTTPS 判定用的是同一个开关（见 middleware.go 的 forwardedHTTPS）。
	trustProxy := ch.TrustProxyHeaders
	// iphash：同一来源 IP 稳定落到同一后端（会话保持）；其余（含空/roundrobin）按加权轮询。
	useIPHash := strings.EqualFold(strings.TrimSpace(ch.LB), "iphash")

	var idx uint32
	pick := func(req *http.Request) *url.URL {
		if len(ring) == 1 {
			return ring[0]
		}
		if useIPHash {
			return ring[hashString(ipx.RemoteHost(req.RemoteAddr))%uint32(len(ring))]
		}
		// 取模在 uint32 上做，不要先转 int：32 位平台上 int 是 32 位有符号数，
		// 计数器绕过 2^31 之后 int(i) 变负数，索引直接 panic（约 21 亿个请求一次，
		// 一个跑得久的站点是够得着的）。
		i := atomic.AddUint32(&idx, 1) - 1
		return ring[i%uint32(len(ring))]
	}

	proxy := &httputil.ReverseProxy{
		// 改写钩子用 Rewrite 而不是 Director（审计 L-03）。两者都能改出站请求，
		// 差别在钩子跑在 ReverseProxy 内部的哪一步，而这个差别正好落在下面几十行
		// 最在意的那几个头上：
		//
		// Director 跑完之后，标准库还会做两件事——先按**访客送来的** Connection 头
		// 删「逐跳头」，再往 X-Forwarded-For 追加一次对端 IP。于是：
		//   一、访客发一个 `Connection: X-Real-IP, X-Api-Key`，就能把我们刚注入的
		//      X-Real-IP 与用户配在 ch.Headers 里的头删掉——删哪几个由访客点名。
		//      后端于是退回「拿不到来源」「请求没带凭证」的分支，而访问日志这边
		//      一切正常。标准库自己把 Director 的文档写成「This function is insecure」，
		//      列的第一条就是这个。
		//   二、我们设好的 XFF 会被再追加一次对端 IP，后端看到 `1.2.3.4, 1.2.3.4`：
		//      按「最左即原始客户端」读还对，但链条长度多了一跳，而后端的 IP 名单、
		//      限流与审计读的正是这一栏。
		// 两条都由 forwardedheaders_test.go 钉住。
		//
		// Rewrite 这条路上，删逐跳头在**调用之前**完成，钩子里设的头没人再动，
		// 也没有那次自动追加。代价有两处，都在下面处理：标准库会先删掉访客送来的
		// Forwarded / X-Forwarded-*（所以「信任上游代理头」那一路要从 pr.In 取原值），
		// 并对出站查询串跑一次 cleanQueryParams——只有出现 `;`、非法 %XX、或参数
		// 超过一万个时才会重编码，正常查询串原样通过。
		//
		// pr.In 是访客送来的那份（只读），pr.Out 是要发给后端的那份。凡「访客说的」
		// 都从 in 取、凡「我们发出去的」都写进 out，两者不再共用一个变量。
		Rewrite: func(pr *httputil.ProxyRequest) {
			in, out := pr.In, pr.Out
			// 访客请求的那个 Host 要在改写之前存下来：X-Forwarded-Host 说的是
			// "访客访问的是哪个域名"，而 preserveHost 关着时 out.Host 一会儿就被
			// 换成上游地址了。
			origHost := in.Host
			t := pick(in)
			out.URL.Scheme = t.Scheme
			out.URL.Host = t.Host
			if !preserveHost {
				out.Host = t.Host
			}
			if t.Path != "" && t.Path != "/" {
				// Path 与 RawPath 必须一起改：只改 Path 的话 RawPath 与之对不上，
				// url 包会丢弃 RawPath、按 Path 重新编码，访客请求里的 %2F 于是被还原成 /
				// ——/repo/a%2Fb/file 到了后端就成了 /base/repo/a/b/file，
				// GitLab、镜像仓库这类把 %2F 当作名字一部分的后端会找错资源（实测复现）。
				out.URL.Path, out.URL.RawPath = joinURLPath(t, out.URL)
			}
			for k, v := range ch.Headers {
				out.Header.Set(k, v)
			}
			// 注入 X-Forwarded-*：让后端拿到真实客户端 IP（去掉端口）与原始协议/域名。
			//
			// 客户端自己送来的这几个头默认**不采信**：谁都能填，而后端普遍按"XFF 最左
			// 即原始客户端"读，于是原样往后追加等于让请求方自称是谁——后端的 IP 名单、
			// 限流、审计全部跟着失真，而这几样恰恰是它们该挡住的东西。
			// 只有开了「信任上游代理头」才说明 mantou 前面真有一层可信代理，
			// 那时才该保留它送来的链条（与入站侧的 HTTPS 判定同一个开关）。
			// 本机面板的会话 Cookie 不往后端送（见 auth.StripPanelCookies）：Cookie 不分端口，
			// 同主机名下访问反代站点时，浏览器会把面板的会话也一起带过来。
			auth.StripPanelCookies(out.Header, m.panelSessionCheck())
			clientHost := ipx.RemoteHost(in.RemoteAddr)
			if prior := in.Header.Get("X-Forwarded-For"); trustProxy && prior != "" {
				out.Header.Set("X-Forwarded-For", prior+", "+clientHost)
			} else {
				out.Header.Set("X-Forwarded-For", clientHost)
			}
			proto := "http"
			if in.TLS != nil {
				proto = "https"
			}
			if trustProxy {
				if given := forwardedProto(in.Header.Get("X-Forwarded-Proto")); given != "" {
					proto = given
				}
			}
			out.Header.Set("X-Forwarded-Proto", proto)
			if origHost != "" {
				out.Header.Set("X-Forwarded-Host", origHost)
			}
			if trustProxy {
				// 访客送来的 Forwarded（RFC 7239 的写法）已被标准库删掉，而这条开关
				// 说的正是"前面那层代理可信"，于是把原值照原样带给后端。
				if fwd := in.Header.Values("Forwarded"); len(fwd) > 0 {
					out.Header["Forwarded"] = append([]string(nil), fwd...)
				}
			} else {
				// 同一件事的另外两种写法：nginx 系的后端读 X-Real-IP，
				// RFC 7239 的读 Forwarded。只按住 XFF 而放这两个原样过去，等于没按住。
				// Forwarded 不必再删一次——Rewrite 这条路上标准库已经删过（见上）。
				out.Header.Set("X-Real-IP", clientHost)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// 客户端主动断开（context canceled 等）属正常行为：不回写 502、不告警，
			// 交由 instrument 记为「断开」事件，避免误报为后端错误。
			if isClientAbort(err) {
				if sw, ok := w.(*statusWriter); ok {
					sw.clientAborted = true
				}
				return
			}
			// 真实后端错误：回写 502 给客户端；不在此告警，统一由 instrument 以「错误」
			// 事件记录（按签名去重），避免与访问日志重复记录而刷屏。
			// 同时捕获 err.Error() 到 sw.errMsg，供 instrument 写入 Reason 字段。
			if sw, ok := w.(*statusWriter); ok {
				sw.errMsg = err.Error()
			}
			// 刻意不把 err.Error() 印到页面上：那句话里带着后端的内网地址与端口，
			// 而这一页是对公网访客展示的。原因照常进访问日志与「错误」事件（sw.errMsg）。
			errpage.Write(w, r, errpage.Page{
				Status: http.StatusBadGateway,
				Title:  "后端暂时不可用",
				Detail: "站点收到了你的请求，但它后面的服务没有正常响应。",
				Hint:   "请稍后再试，或联系站点管理员。",
			})
		},
	}

	// 上游把朴素错误（如后端 Go 程序的 "404 page not found"）原样透传上来时，
	// 换成统一卡片页。改写的门槛全在 errpage.Rewritable 里：接口调用、
	// 后端自带的错误页、流式与大响应体一律不动，见那里的四道闸。
	proxy.ModifyResponse = errpage.RewriteUpstream

	// 统一设置连接池（无论是否忽略后端证书校验），显式放大每后端空闲连接数。
	// MaxIdleConns 是「全局」上限，若小于 MaxIdleConnsPerHost×后端数，多后端场景下
	// 会先撞上全局上限而把刚放回池的连接直接关掉（每后端 128 永远达不到），
	// 表现为高并发下持续重建后端连接。这里按实际后端数推导，保证两者不互相掐死，
	// 同时仍是确定性上界（不用 0/无限制，避免空闲连接无边界占用内存与后端句柄）。
	idleHosts := make(map[string]struct{}, len(ups))
	for _, u := range ups {
		idleHosts[u.url.Host] = struct{}{}
	}
	maxIdleConns := proxyMaxIdleConnsPerHost * len(idleHosts)
	transport := &http.Transport{
		// 刻意不用 http.ProxyFromEnvironment：反代的上游多半在内网，而宿主机上的
		// HTTP_PROXY / HTTPS_PROXY / ALL_PROXY 通常是给别的用途设的（机场、公司网关）。
		// 采信它等于把本该直连内网的流量静默拐进一个第三方代理——请求头里带着
		// Basic 认证与业务令牌，而界面上没有任何地方看得出这件事。
		Proxy: nil,
		// 拨号钩子是两道合起来的一道闸（见 dialguard.go）：
		//
		// 一、只拦链路本地（169.254.0.0/16 与 fe80::/10），内网地址一律放过——
		// 反代内网服务正是这个功能的用途，拦掉就没有功能了。留这一道窄的是因为
		// 169.254.169.254 是各家云的实例元数据端点，一条指向它的后端等于把这台机器的
		// 云凭证接口发布到公网，而它在界面上与任何一条正常的内网反代毫无区别
		// （为什么不含 ULA、为什么解析不出 IP 时放过，见 netguard.BlockLinkLocal）。
		//
		// 二、拦下「解析后指向本机面板管理端口」的后端。保存期与 Reload 期都判过一次，
		// 但两处都不查 DNS，于是后端写成一个解析到本机的域名时能绕过去；拨号期拿到的是
		// 已经解析好的地址，是唯一补得上的地方（见 dialguard.go 文件头）。
		//
		// 拦下时的原因会经 sw.errMsg 进访问日志的 Reason 字段（502 页面本身不印，
		// 那上面不该出现后端地址），ErrLinkLocalBlocked 与 ErrPanelPortDial 的文案
		// 在那里可直接认出是哪一道。
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   m.dialGuard,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxIdleConns,
		MaxIdleConnsPerHost:   proxyMaxIdleConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if ch.Proxy.InsecureSkipVerify {
		// 忽略后端 TLS 证书校验（自签后端场景），由用户显式开启。
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	}
	proxy.Transport = transport
	proxy.BufferPool = proxyBufferPool
	return proxy, transport
}

// hashString 返回字符串的 FNV-1a 32 位哈希，用于 iphash 负载均衡按来源稳定分桶。
func hashString(s string) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	h := uint32(offset32)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= prime32
	}
	return h
}

// forwardedProto 读上游代理声明的协议，只认 http / https 两个值，其余（空串、
// 逗号链、随手填的垃圾）一律返回空串交回调用方兜底。
// 只在子项开了「信任上游代理头」时才会被调用。
func forwardedProto(v string) string {
	p := strings.ToLower(strings.TrimSpace(strings.SplitN(v, ",", 2)[0]))
	if p == "http" || p == "https" {
		return p
	}
	return ""
}

// redirectHandler 依据配置发起 30x 跳转，可选保留原始路径与查询串。
func redirectHandler(ch config.WebChild) http.Handler {
	target := strings.TrimSpace(ch.Redirect.Target)
	code := ch.Redirect.Code
	switch code {
	case 301, 302, 307, 308:
	default:
		code = http.StatusFound // 302
	}
	keepPath := ch.Redirect.KeepPath
	keepQuery := ch.Redirect.KeepQuery
	if target == "" {
		// 同 staticHandler：真因进日志，页面上不提管理面。
		logx.L().Warn("跳转站点没有填目标地址，该子项将对访客返回 500", "childId", ch.ID)
	} else if reason := checkRedirectTarget(target); reason != "" {
		// 目标不合法的处置与"没填"完全相同：装载时留下真因，运行期给访客一页 500。
		// 清空 target 是让下面那个 if 接手，不必再多一个状态。
		logx.L().Warn("跳转站点的目标地址不合法，该子项将对访客返回 500",
			"childId", ch.ID, "target", target, "reason", reason)
		target = ""
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if target == "" {
			errpage.Write(w, r, errpage.Page{
				Status: http.StatusInternalServerError,
				Title:  "站点配置不可用",
				Detail: "这个站点暂时无法提供服务。",
				Hint:   "请稍后再试，或联系站点管理员。",
			})
			return
		}
		loc := target
		// 用 EscapedPath 而不是 Path：Path 是解码后的形态，拿它拼跳转地址会把
		// 段内的 %2F 变成真的斜杠（/a%2Fb → /a/b），到了目标那边就是另一个路径。
		if p := r.URL.EscapedPath(); keepPath && p != "" && p != "/" {
			loc = singleJoin(strings.TrimRight(target, "/"), p)
		}
		if keepQuery && r.URL.RawQuery != "" {
			if strings.Contains(loc, "?") {
				loc += "&" + r.URL.RawQuery
			} else {
				loc += "?" + r.URL.RawQuery
			}
		}
		http.Redirect(w, r, loc, code)
	})
}

// checkRedirectTarget 校验跳转目标：必须是带主机名的 http / https 绝对地址。
// 合法返回空串，否则返回不合法的原因（进日志，不给访客看）。
//
// 口径与 probeRedirect 一处对齐（见 probe.go）：那里早就要求 http/https + 非空 Host，
// 而这里从前什么都不查——同一个配置字段，探测说它不合法、处理器照样拿它发 302。
//
// 这道闸真正挡住的是**协议相对地址**。目标写成 "/" 或 "//host"、再开上「保留原始路径」，
// 拼出来的 Location 就会以 "//" 开头：浏览器把它读成"沿用当前协议的另一个站点"，
// 于是访客带着本站域名下的 Referer 被送去任意外站——一个能被拿去做钓鱼跳板的开放重定向。
// 保存接口那侧也会拦（见 normalizeBackendURL 与 validateWebService），但配置还能被手改，
// 而运行期这一处是最后一道。
func checkRedirectTarget(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return "URL 解析失败：" + err.Error()
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "只支持 http / https 目标"
	}
	if u.Host == "" {
		return "缺少目标主机名"
	}
	return ""
}

// statusWriter 包裹 ResponseWriter 以捕获状态码，同时透传 Flush/Hijack，
// 保证流式响应与 WebSocket 升级（反向代理）不受影响。
// 另外它是响应体写入停滞超时的落点（见 wg 与 conntrack.go 的 writeGuard）。
type statusWriter struct {
	http.ResponseWriter
	status        int
	wrote         bool
	clientAborted bool   // 反向代理过程中客户端主动断开（context canceled 等）
	errMsg        string // 上游错误原文（ErrorHandler 捕获的 err.Error()），供 instrument 写入 AccessEntry.Reason
	// wg 写入停滞超时。nil 表示这次响应不设（协议升级请求，或直接组装 statusWriter 的测试），
	// 它的全部方法都对 nil 安全，所以下面不必逐处判空。
	wg *writeGuard
}

func (s *statusWriter) WriteHeader(code int) {
	if !s.wrote {
		s.status = code
		s.wrote = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wrote {
		s.wrote = true
	}
	// 写之前上闸、写完立刻撤（见 conntrack.go 的 writeGuard）。故意不写成 defer：
	// 这是每个响应体分片都会走一遍的热路径，而 defer 在这里除了排版好看没有别的用处
	// ——真正需要兜住 panic 的那一处在 instrument 里（那里有一条 defer sw.wg.disarm()）。
	s.wg.arm()
	n, err := s.ResponseWriter.Write(b)
	s.wg.disarm()
	return n, err
}

// Flush 同样要上闸。这不是为了对称好看，而是补一个真实的缺口：
//
// net/http 的 *response 先把小块写进一个 2 KB 的 bufio，只有攒够或显式 Flush 时才真正
// 往 socket 上写。于是「小块 + Flush」这种形态（SSE、以及 ReverseProxy 给流式响应装的
// maxLatencyWriter）里，那次**会阻塞的**写落在 Flush 里而不是 Write 里——只管 Write 的话，
// 一个订了 SSE 之后就不再 recv 的客户端照样能把一条连接和一个 goroutine 无限期占住，
// 正是 writeGuard 要防的那件事。大块写（≥2 KB，静态文件与反代的 32 KiB 复制缓冲）绕过
// 缓冲直接下到 socket，那一侧由 Write 管着。
//
// 撤闸之后两次 Flush 之间的空闲照旧不受管辖，SSE 干等下一个事件不会被切。
func (s *statusWriter) Flush() {
	f, ok := s.ResponseWriter.(http.Flusher)
	if !ok {
		return
	}
	s.wg.arm()
	f.Flush()
	s.wg.disarm()
}

// ReadFrom 把响应体复制委托给底层 ResponseWriter 的 io.ReaderFrom 实现。
// 这对静态文件服务至关重要：net/http 的 *response 实现了 io.ReaderFrom，当源是 *os.File
// 时会走 sendfile(2) 零拷贝；若包装层只提供 Write，http.ServeContent 内部的 io.Copy 就会
// 退化为「用户态 32 KB 缓冲循环」，大文件下载的吞吐与 CPU 占用都明显变差。
//
// 分段是写入停滞超时的需要：sendfile 一次调用能把整个文件推完，不分段就等于给整次下载
// 设了一个总时限（见 writeChunkBytes）。分段之后每段之前重新上闸，"有进展就续期"这个
// 语义在零拷贝路径上同样成立，而每段仍然是一次真正的 sendfile。
func (s *statusWriter) ReadFrom(src io.Reader) (int64, error) {
	if !s.wrote {
		s.wrote = true
		if s.status == 0 {
			s.status = http.StatusOK
		}
	}
	rf, ok := s.ResponseWriter.(io.ReaderFrom)
	if !ok {
		// 底层没有 ReaderFrom：退回逐块写，让每块都经过上面那个带闸的 Write。
		// 必须套一层只有 Write 的壳——io.Copy 会优先挑 dst 的 ReadFrom，
		// 直接传 s 进去就是自己调自己，无限递归。
		return io.Copy(writeOnly{w: s}, src)
	}
	if s.wg == nil {
		return rf.ReadFrom(src) // 这次响应没有这道闸，原样委托，一次推完
	}
	// src 已经是 *io.LimitedReader 时**借用**它、只改 N，不再往外包一层。
	//
	// 这一步是零拷贝能不能成立的关键：net.sendFile 只认得剥掉**一层**
	// *io.LimitedReader 之后是不是 *os.File，多包一层它就认不出来，于是静默退化成
	// 用户态复制循环。而 http.ServeContent 一律走 io.CopyN，所以这条路上传进来的
	// 正是 *io.LimitedReader{R: *os.File}——恰好是必须小心的那种形态。
	// 另外 sendfile 自己会把 lr.N 减掉已写的字节数，所以每段之后要按 full 重新算。
	if lr, isLimited := src.(*io.LimitedReader); isLimited {
		var total int64
		for lr.N > 0 {
			full := lr.N
			if full > writeChunkBytes {
				lr.N = writeChunkBytes
			}
			s.wg.arm()
			n, err := rf.ReadFrom(lr)
			s.wg.disarm()
			total += n
			lr.N = full - n
			if err != nil {
				return total, err
			}
			if n == 0 {
				return total, nil // 源提前枯竭：再转一圈也拿不到东西，避免空转
			}
		}
		return total, nil
	}
	// 其余来源（反代已由自己的复制循环走 Write，这里主要是测试与将来的调用方）：
	// 复用同一个 LimitedReader，每段重设额度，避免每段一次分配。
	lr := &io.LimitedReader{R: src}
	var total int64
	for {
		lr.N = writeChunkBytes
		s.wg.arm()
		n, err := rf.ReadFrom(lr)
		s.wg.disarm()
		total += n
		if err != nil {
			return total, err
		}
		if n < writeChunkBytes {
			return total, nil // 没把这一段填满 == 源到底了
		}
	}
}

// Unwrap 供 http.ResponseController 穿透包装层访问底层 ResponseWriter，
// 使 SetReadDeadline/SetWriteDeadline/Flush 等控制接口在被包装后依然生效（Go 1.20+）。
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := s.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("底层 ResponseWriter 不支持 Hijack")
}

// joinURLPath 把上游地址自带的路径 a 与访客请求的路径 b 拼起来，同时给出 Path 与 RawPath。
// 与标准库 httputil.NewSingleHostReverseProxy 的同名内部函数同一口径：两边都没有特殊编码时
// RawPath 留空（url 包会按 Path 自行编码）；任一边有时，按编码后的形态判断斜杠、分别拼出两份。
func joinURLPath(a, b *url.URL) (path, rawpath string) {
	if a.RawPath == "" && b.RawPath == "" {
		return singleJoin(a.Path, b.Path), ""
	}
	apath, bpath := a.EscapedPath(), b.EscapedPath()
	aslash := strings.HasSuffix(apath, "/")
	bslash := strings.HasPrefix(bpath, "/")
	switch {
	case aslash && bslash:
		return a.Path + strings.TrimPrefix(b.Path, "/"), apath + bpath[1:]
	case !aslash && !bslash:
		return a.Path + "/" + b.Path, apath + "/" + bpath
	}
	return a.Path + b.Path, apath + bpath
}

func singleJoin(a, b string) string {
	aslash := len(a) > 0 && a[len(a)-1] == '/'
	bslash := len(b) > 0 && b[0] == '/'
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}
