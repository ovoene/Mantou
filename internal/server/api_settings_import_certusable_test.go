package server

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"

	"mantou/internal/auth"
	"mantou/internal/config"
	"mantou/internal/logx"
	"mantou/internal/modules/cert"
)

// 审计 L-02：导入备份时，启用中的面板 HTTPS 引用的证书必须真的用得上——
// 在导入后的配置里是启用的、证书对能加载、覆盖访问域名。早先只核对 ID 存在，
// 任何一条不满足，导入当时一切正常，下一次重启面板就监听不起来，进程随之退出。
func TestImportRejectsUnusablePanelCert(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("MANTOU_MASTER_KEY", "")
	certPEM, keyPEM := newBackupTestCertificate(t) // 覆盖 backup.example.com

	for _, c := range []struct {
		name     string
		enabled  bool
		domain   string
		wantCode int
	}{
		{"证书在备份里是禁用的", false, "backup.example.com", http.StatusBadRequest},
		{"证书不覆盖访问域名", true, "other.example.com", http.StatusBadRequest},
		{"启用且覆盖访问域名", true, "backup.example.com", http.StatusOK},
	} {
		t.Run(c.name, func(t *testing.T) {
			target, manager, dataDir := newE2EEnv(t)
			certModule := cert.New(logx.New(logx.Options{}), filepath.Join(dataDir, "certs"), manager)
			t.Cleanup(func() { _ = certModule.Close() })
			target.deps.Cert = certModule
			seedLocalConfig(t, manager)
			before := manager.Snapshot()

			hash, err := auth.HashPassword(e2eAdminPassword)
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Default()
			cfg.Auth.Username = "admin"
			cfg.Auth.PasswordHash = hash
			cfg.Auth.Initialized = true
			cfg.Panel.Port = before.Panel.Port
			cfg.Certs = []config.Certificate{{ID: "c1", Name: "面板证书", Method: "file", Enabled: c.enabled}}
			cfg.Panel.HTTPS = config.PanelHTTPS{Enabled: true, CertID: "c1", Domain: c.domain}
			backup, err := EncryptBackup("admin", e2eAdminPassword, cfg,
				[]CertBackup{{ID: "c1", CertPEM: string(certPEM), KeyPEM: string(keyPEM)}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := importBackupScoped(t, target, backup, "panel,cert")
			if rec.Code != c.wantCode {
				t.Fatalf("应返回 %d，实际 %d：%s", c.wantCode, rec.Code, rec.Body.String())
			}
			after := manager.Snapshot()
			if c.wantCode != http.StatusOK {
				if after.Panel.HTTPS.Enabled || len(after.Certs) != len(before.Certs) {
					t.Fatalf("被拒的导入改动了配置：https=%v certs=%d", after.Panel.HTTPS.Enabled, len(after.Certs))
				}
				if _, ok := certModule.ResolveID("c1"); ok {
					t.Fatal("被拒的导入应把证书模块一并退回导入之前")
				}
				return
			}
			if !after.Panel.HTTPS.Enabled || after.Panel.HTTPS.CertID != "c1" {
				t.Fatalf("合格的导入应生效：%+v", after.Panel.HTTPS)
			}
		})
	}
}
