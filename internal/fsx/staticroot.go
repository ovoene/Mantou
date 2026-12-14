package fsx

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// 静态站点根目录的校验放在这里，而不是只放在 API 层：它要被三处共用——
// 保存时（API 校验）、导入备份时（导入不走 API 校验）、以及运行期 webservice 构建处理器时
// （手改配置、旧版本留下的配置都不经过前两道）。三处各写一份口径必然分叉，
// 审计 S-01 正是"运行期那份只认 /data，原生部署的数据目录完全不拦"。

// ErrStaticRootData 静态根目录是数据目录、或包含数据目录。
var ErrStaticRootData = errors.New("静态站点根目录不能是数据目录、也不能包含数据目录（那里有配置与证书私钥）")

// sensitiveSystemRoots 这些目录连同它们下面的一切都不可能是网站内容，一律拒收。
//
// 面板通常以 root 运行，这些目录对静态处理器是真的读得动，逐个的理由：
//
//	/etc          /etc/shadow 是密码哈希，/etc/ssh/ssh_host_*_key 是主机私钥
//	/root         root 的家目录（.ssh/id_*、.bash_history 里常有明文密码）
//	/proc /sys    内核给出的进程与硬件状态；/proc/self/environ 是本进程的全部环境变量
//	/dev          设备结点；块设备的"文件大小"就是整块盘，等于挂一份裸盘镜像给人下载
//	/boot         内核与引导配置
//	/run /var/run 运行期状态；/run/secrets 是容器编排注入的机密
//	/var/backups  Debian/Ubuntu 在这里放 shadow.bak、passwd.bak
//	/var/lib      各服务的数据库与状态（docker、数据库、包管理器）
//	/var/log      日志里常有令牌、内网地址与登录记录
//	/var/spool    各用户的 crontab、待投递与打印队列（审计 N-03 补入，下两条同）
//	/var/mail     本机各用户的邮箱，系统通知、密码重置邮件都在里面
//	/usr/local/etc  FreeBSD 与 Homebrew 的配置目录（FreeBSD 的 sshd 主机私钥就在 ssh/ 下）。
//	              /usr 下其余位置照旧不拦，/usr/share/nginx/html 这类是正经的站点根
//	/windows      Windows 系统目录（System32\config\SAM 是本机账户数据库）
//	/programdata  Windows 全机程序数据（ssh\ssh_host_*_key 是 OpenSSH 主机私钥，各服务的配置与凭据）
//	/var/db       macOS 的目录服务数据，/var/db/dslocal 里存着本机账户的口令哈希
//	/private/...  macOS 上 /etc、/var 是指向 /private/etc、/private/var 的链接。
//	              填链接路径会被解析出真实路径一起校验，但直接填真实路径时，
//	              名单里只写 /etc、/var/... 是拦不住的，所以真实路径也要逐条列出
//
// /private 本身与 /private/var 不必单列：它们包着上面的条目，由 enclosesSensitiveRoot 拦下。
//
// /home、/srv、/opt、/usr、/var/www 下全是正经的站点根，不拦；它们里面的 .ssh 之类
// 点开头的目录由静态处理器的隐藏路径规则挡住（webservice 的 hiddenSitePath）。
var sensitiveSystemRoots = []string{
	"/etc", "/root", "/proc", "/sys", "/dev", "/boot",
	"/run", "/var/run", "/var/backups", "/var/lib", "/var/log", "/var/db",
	"/var/spool", "/var/mail", "/usr/local/etc",
	"/windows", "/programdata",
	"/private/etc", "/private/var/root", "/private/var/run", "/private/var/backups",
	"/private/var/lib", "/private/var/log", "/private/var/db", "/private/var/spool", "/private/var/mail",
}

// CheckStaticRoot 校验静态站点根目录，防止通过静态服务暴露系统敏感目录或本程序的数据目录。
//
// 比较之前先把两边都解析成真实路径（EvalSymlinks）：根目录本身是一条指向 /etc 或数据目录的
// 符号链接时，字符串比较全都会通过，而 os.Root 只管根目录**里面**的链接，管不到根目录自己。
// 路径不存在时退回字符串形式比较（站点目录可以先配后建）。
func CheckStaticRoot(root, dataDir string) error {
	if strings.TrimSpace(root) == "" {
		return fmt.Errorf("静态站点根目录不能为空")
	}
	if runtime.GOOS == "windows" {
		if err := checkWindowsRootSyntax(root); err != nil {
			return err
		}
	}
	for _, cand := range candidatePaths(root) {
		if err := checkStaticRootPath(cand, dataDir); err != nil {
			return err
		}
	}
	return nil
}

// checkWindowsRootSyntax 拒收 Windows 上那些"与普通盘符路径指向同一处、字符串却比不上"的写法（审计 S-02）。
//
// 后面几道判断都是字符串层面的（剥盘符、比前缀），而 Win32 打开路径前还会自己再规范化一遍，
// 两边口径一错开就是一条绕过：
//
//   - 设备路径 \\?\C:\、\\.\C:\：原先只比对四种固定前缀，混写斜杠（\/?\C:\Windows）就能绕开；
//     而且这类路径的卷名是一长串、不是 "C:"，剥不掉，于是 /windows 那条也比不上。一律拒收。
//   - UNC 路径（\\主机\共享\…）：从 NAS 共享发布站点是正当用法，保留；但管理共享（C$、ADMIN$
//     这类以 $ 结尾的隐藏共享，等于整块盘）与指回本机的 UNC（localhost、回环地址、本机名）
//     就是换个写法去读本机任意目录，绕开了后面全部的系统目录判断，拒收。
//   - 首尾空白：Windows 不认为它们是路径的一部分，但这里的字符串比较会。
//   - 盘符之外的冒号：C:\Windows::$INDEX_ALLOCATION 这类 NTFS 流语法同样指向 C:\Windows。
//   - 以 "." 或空格结尾的路径段：Win32 打开时会把它们去掉，C:\Windows. 就是 C:\Windows。
func checkWindowsRootSyntax(root string) error {
	if root != strings.TrimSpace(root) {
		return errors.New("静态站点根目录首尾不能有空白字符")
	}
	slash := filepath.ToSlash(root)
	if strings.HasPrefix(slash, "//") {
		parts := strings.SplitN(slash[2:], "/", 3)
		host := parts[0]
		if host == "?" || host == "." {
			return errors.New(`静态站点根目录不支持 \\?\ 或 \\.\ 形式的设备路径，请填写普通的盘符路径`)
		}
		if host == "" || len(parts) < 2 || parts[1] == "" {
			return errors.New(`网络路径要写成 \\主机\共享名\目录 的形式`)
		}
		if strings.HasSuffix(parts[1], "$") {
			return fmt.Errorf(`静态站点根目录不能是管理共享或隐藏共享（%s 以 $ 结尾，通常对应整块磁盘）`, parts[1])
		}
		if uncHostIsLocal(host) {
			return errors.New(`静态站点根目录不能是指回本机的网络路径，请直接填写本机的盘符路径`)
		}
	}
	if i := strings.IndexByte(slash, ':'); i >= 0 && (i != 1 || strings.IndexByte(slash[i+1:], ':') >= 0) {
		return errors.New("静态站点根目录里只允许盘符后面的那一个冒号")
	}
	for _, seg := range strings.Split(slash, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return fmt.Errorf(`静态站点根目录的路径段不能以 "." 或空格结尾（Windows 打开时会忽略它们）：%s`, seg)
		}
	}
	return nil
}

// uncHostIsLocal UNC 主机名是否指回本机：localhost、回环地址、本机主机名，
// 以及 Windows 把 IPv6 字面量写进 UNC 时用的 *.ipv6-literal.net 回环形式。
func uncHostIsLocal(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	switch h {
	case "localhost", "0--1.ipv6-literal.net":
		return true
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return true
	}
	if name, err := os.Hostname(); err == nil && strings.EqualFold(h, name) {
		return true
	}
	return false
}

// candidatePaths 返回需要逐一校验的路径形态：清理后的原样、它的绝对形式，
// 以及符号链接解析后的真实路径（同样取绝对形式）。
//
// 绝对形式不能省。系统目录那几道判断只认绝对路径（见 normalizeRootPath），
// 而静态处理器打开相对路径时按进程工作目录解析：README 给的 systemd 单元没写
// WorkingDirectory，工作目录就是 "/"，于是填一个 "etc" 实际服务的就是 /etc；
// 容器里 WORKDIR 是 /app，"../etc" 同理。只校验字符串原样，这两种写法都能整条绕过。
// 这里用与运行期同一个工作目录把它补成绝对路径，校验的就是真正会被打开的那个目录。
// 相对路径本身仍然收（./www 这类写法照常可用），只是不再能借它躲开校验。
func candidatePaths(p string) []string {
	clean := filepath.Clean(p)
	out := []string{clean}
	add := func(q string) {
		q = filepath.Clean(q)
		if !slices.Contains(out, q) {
			out = append(out, q)
		}
	}
	if abs, err := filepath.Abs(clean); err == nil {
		add(abs)
	}
	if real, err := filepath.EvalSymlinks(clean); err == nil {
		add(real)
		if abs, err := filepath.Abs(real); err == nil {
			add(abs)
		}
	}
	return out
}

func checkStaticRootPath(clean, dataDir string) error {
	slash := filepath.ToSlash(clean)
	switch slash {
	case "/", ".", "..":
		return fmt.Errorf("静态站点根目录不能是系统根目录")
	}
	if vol := filepath.VolumeName(clean); vol != "" {
		switch filepath.ToSlash(strings.TrimPrefix(clean, vol)) {
		case "", ".", "/":
			return fmt.Errorf("静态站点根目录不能是系统根目录")
		}
	}
	if hit := SensitiveSystemRoot(clean); hit != "" {
		return fmt.Errorf("静态站点根目录不能是系统目录 %s 或它下面的路径（那里是系统凭据与内核/设备结点，不是网站内容）", hit)
	}
	if hit := enclosesSensitiveRoot(clean); hit != "" {
		return fmt.Errorf("静态站点根目录 %s 包含了系统目录 %s（把它当站点根，等于把下面的系统目录一起公开），请指向具体的网站目录", filepath.ToSlash(clean), hit)
	}
	// 容器镜像里数据目录固定挂在 /data，这一条对任何平台都先拦一道。
	if slash == "/data" || strings.HasPrefix(slash, "/data/") {
		return ErrStaticRootData
	}
	if dataDir != "" {
		for _, d := range candidatePaths(dataDir) {
			// 两个方向都拦：根目录落在数据目录里面（直接暴露），
			// 以及数据目录落在根目录里面（把整个项目目录当站点根，data/ 成了它的子路径）。
			if PathContains(d, clean) || PathContains(clean, d) {
				return ErrStaticRootData
			}
		}
	}
	return nil
}

// wholeTreeRoots 这几个目录**本身**不能当站点根，但它们下面的子目录可以。
//
// 与 sensitiveSystemRoots 的区别在于粒度：/home/alice/www、/usr/share/nginx/html 都是
// 再正常不过的网站目录，不能连子路径一起拦；可把 /home 或 C:\Users 整个当站点根，
// 就是把所有用户的家目录（文档、下载、浏览器配置）一并公开。
// 比较时折叠大小写：macOS 的 /Users 与 Windows 的 C:\Users 都在大小写不敏感的文件系统上。
var wholeTreeRoots = []string{"/home", "/users", "/usr"}

// enclosesSensitiveRoot 判断 clean 是否把某个系统敏感目录**包在了里面**，或本身就是
// 一个只能整棵拦的目录（见 wholeTreeRoots），命中时返回那个目录。
//
// SensitiveSystemRoot 只拦"落在敏感目录下面"的路径；反方向——站点根是敏感目录的
// 上级——它拦不住：/var 不在名单里，可把 /var 设成根，/var/log、/var/backups、/var/lib
// 就成了它的子路径照样能下。数据目录那一条两个方向都拦（见 checkStaticRootPath），
// 系统目录这里补上同一个方向。
func enclosesSensitiveRoot(clean string) string {
	p, ok := normalizeRootPath(clean)
	if !ok || p == "/" {
		return "" // 根目录由调用方单独拦
	}
	for _, root := range sensitiveSystemRoots {
		if strings.HasPrefix(root, p+"/") {
			return root
		}
	}
	lower := strings.ToLower(p)
	for _, root := range wholeTreeRoots {
		if lower == root {
			return p
		}
	}
	return ""
}

// normalizeRootPath 剥掉盘符、换成正斜杠，Windows 上折叠大小写；不是绝对路径时 ok=false。
func normalizeRootPath(clean string) (string, bool) {
	p := clean
	if vol := filepath.VolumeName(p); len(vol) == 2 && vol[1] == ':' {
		p = p[len(vol):]
	}
	p = filepath.ToSlash(p)
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p, true
}

// SensitiveSystemRoot 返回 clean（已 filepath.Clean 过的路径）落在哪个系统敏感目录下，
// 不在任何一个下面时返回空串。只判绝对路径；只有 Windows 折叠大小写。
// UNC 路径（\\主机\共享名\...）不剥卷名，归一化后以 "//" 开头，不会被误判。
func SensitiveSystemRoot(clean string) string {
	p, ok := normalizeRootPath(clean)
	if !ok {
		return ""
	}
	for _, root := range sensitiveSystemRoots {
		if p == root || strings.HasPrefix(p, root+"/") {
			return root
		}
	}
	return ""
}

// PathContains 判断 target 是不是 base 本身或它下面的东西。两边都取绝对路径再比，
// Windows 上按不区分大小写处理。
func PathContains(base, target string) bool {
	abs := func(p string) string {
		if a, err := filepath.Abs(p); err == nil {
			return a
		}
		return filepath.Clean(p)
	}
	b, t := abs(base), abs(target)
	if runtime.GOOS == "windows" {
		b, t = strings.ToLower(b), strings.ToLower(t)
	}
	return b == t || strings.HasPrefix(t, strings.TrimSuffix(b, string(filepath.Separator))+string(filepath.Separator))
}
