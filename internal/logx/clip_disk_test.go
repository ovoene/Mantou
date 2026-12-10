package logx

import (
	"bytes"
	"strings"
	"testing"
)

// 审计 S-02：磁盘/控制台那一路也要按单值 2 KiB、单条 8 KiB 裁剪，
// 否则一个超长请求头就能撑爆日志文件、把历史审计痕迹轮转掉。
func TestFileOutputIsClipped(t *testing.T) {
	var buf bytes.Buffer
	l := New(Options{FileWriter: &buf})
	huge := strings.Repeat("A", 240<<10)
	l.Warn("已拒绝跨站状态变更请求", "origin", huge, "path", huge, "n", 3)
	if n := buf.Len(); n > 12<<10 {
		t.Fatalf("单条磁盘日志 %d 字节，超出上限", n)
	}
	if !strings.Contains(buf.String(), "已截断") {
		t.Errorf("应带裁剪标记：%s", buf.String()[:200])
	}
	if !strings.Contains(buf.String(), `"n":3`) {
		t.Errorf("非字符串字段应原样保留类型：%s", buf.String())
	}
}
