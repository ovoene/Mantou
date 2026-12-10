package logx

import (
	"os"
	"path/filepath"
	"testing"
)

// 审计 L-03：数据目录含通配元字符时，历史备份照样能被列出与清理。
func TestBackupsWithGlobMetaInPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data[1]")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mantou.log")
	for _, n := range []string{"mantou.log.20260101-000000.000000001", "mantou.log.20260101-000000.000000002", "other.log.1"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := &RotatingFile{path: path}
	if got := r.backups(); len(got) != 2 {
		t.Fatalf("应列出 2 个备份，实际 %v", got)
	}
}

// 审计 L-03：文件句柄为 nil（上一次重开失败）时 Write 不能 panic。
func TestWriteWithNilFileDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	r := &RotatingFile{path: filepath.Join(dir, "mantou.log"), maxSize: 1 << 20}
	r.maxEntries.Store(1000)
	if _, err := r.Write([]byte("hello\n")); err != nil {
		t.Fatalf("应能重开文件后写入：%v", err)
	}
	_ = r.Close()
	// 让重开必然失败：路径指向一个目录。
	bad := &RotatingFile{path: dir, maxSize: 1 << 20}
	bad.maxEntries.Store(1000)
	if _, err := bad.Write([]byte("x\n")); err == nil {
		t.Fatal("重开失败时应返回错误而不是 panic 或静默成功")
	}
}
