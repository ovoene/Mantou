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
