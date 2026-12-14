//go:build windows

package fsx

import "testing"

func TestCheckStaticRootRejectsWindowsUsers(t *testing.T) {
	data := t.TempDir()
	for _, bad := range []string{`C:\Users`, `c:\users\`, `D:\`} {
		if err := CheckStaticRoot(bad, data); err == nil {
			t.Errorf("%q 应被拒绝", bad)
		}
	}
	if err := CheckStaticRoot(`C:\Users\alice\www`, data); err != nil {
		t.Errorf("用户目录下具体的网站目录不应被拒：%v", err)
	}
}

// 审计 S-02：与普通盘符路径指向同一处、但字符串比不上的那些写法一律拒收。
func TestCheckStaticRootRejectsWindowsPathTricks(t *testing.T) {
	data := t.TempDir()
	for _, bad := range []string{
		` \\?\C:\Windows`,               // 前导空白
		`C:\Windows `,                   // 尾随空白
		`\/?\C:\Windows`,                // 混写斜杠的设备路径
		`/\.\C:\Windows`,                // 同上
		`\\?\C:\Windows`,                // 标准设备路径
		`\\localhost\C$\Windows`,        // 本机管理共享
		`\\fileserver\C$\www`,           // 远端管理共享（整块盘）
		`\\127.0.0.1\www\etc`,           // 指回本机的 UNC
		`//localhost/share/www`,         // 正斜杠写法同样认
		`\\server`,                      // 不完整的 UNC
		`C:\Windows::$INDEX_ALLOCATION`, // NTFS 流语法
		`C:\Windows.`,                   // 尾随点
		`C:\Windows.\System32`,          // 中间段尾随点
		`C:\ProgramData\ssh`,            // 全机程序数据
		`c:\programdata`,
	} {
		if err := CheckStaticRoot(bad, data); err == nil {
			t.Errorf("%q 应被拒绝", bad)
		}
	}
	for _, good := range []string{`D:\sites\www`, `C:\inetpub\wwwroot`, `.\www`, `\\nas\www\site`, `//nas/www/site`} {
		if err := CheckStaticRoot(good, data); err != nil {
			t.Errorf("%q 不应被拒：%v", good, err)
		}
	}
}
