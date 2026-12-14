package server

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"mantou/internal/auth"
	"mantou/internal/config"
)

// 审计 S-01：勾了「证书」、备份里却没有证书文件这一段（旧版只含配置的备份）。
// 证书列表若照样被换进来，"文件 / ACME"方式的证书在列表里、磁盘上却没有文件，
// 面板 HTTPS 引用其中一张时下次重启就加载不了证书。必须在落盘之前拒绝。
func TestImportCertScopeWithoutCertFilesRejected(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("MANTOU_MASTER_KEY", "")

	target, targetManager, _ := newE2EEnv(t)
	seedLocalConfig(t, targetManager)
	before := targetManager.Snapshot().Certs

	backup := certlessBackup(t, []config.Certificate{
		{ID: "c-file", Name: "文件证书", Method: "file", Enabled: true},
	})
	rec := importBackupScoped(t, target, backup, "cert")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("不含证书文件的备份勾选证书应当 400，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if got := targetManager.Snapshot().Certs; len(got) != len(before) {
		t.Fatalf("被拒的导入改动了证书列表：%+v", got)
	}
}

// 路径方式的证书不依赖备份里的文件，照常放行。
func TestImportCertScopeWithoutCertFilesAllowsPathCerts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("MANTOU_MASTER_KEY", "")

	target, targetManager, _ := newE2EEnv(t)
	seedLocalConfig(t, targetManager)

	backup := certlessBackup(t, []config.Certificate{
		{ID: "c-path", Name: "路径证书", Method: "path", CertPath: "/srv/tls/a.crt", KeyPath: "/srv/tls/a.key"},
	})
	rec := importBackupScoped(t, target, backup, "cert")
	if rec.Code != http.StatusOK {
		t.Fatalf("只有路径证书时应当放行，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if got := targetManager.Snapshot().Certs; len(got) != 1 || got[0].ID != "c-path" {
		t.Fatalf("路径证书没有导入：%+v", got)
	}
}

// certlessBackup 造一份"只含配置、不含证书文件段"的加密备份（certs 传 nil）。
func certlessBackup(t *testing.T, certs []config.Certificate) []byte {
	t.Helper()
	hash, err := auth.HashPassword(e2eAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Auth.Username = "admin"
	cfg.Auth.PasswordHash = hash
	cfg.Auth.Initialized = true
	cfg.Certs = certs
	backup, err := EncryptBackup("admin", e2eAdminPassword, cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return backup
}
