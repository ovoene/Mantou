package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"mantou/internal/app"
	"mantou/internal/config"
	"mantou/internal/errpage"
	"mantou/internal/fsx"
	"mantou/internal/lockfile"
	"mantou/internal/logx"
	"mantou/internal/metrics"
	"mantou/internal/restart"
	"mantou/internal/server"
	"mantou/internal/version"
	"mantou/web"
)

const (
	// dataLockName 数据目录里的锁文件名。带前导点，与用户自己放进去的东西区分开；
	// 内容只有一个进程号，纯粹给排查的人看（见 internal/lockfile）。
	dataLockName = ".lock"

	// dataLockWait 抢数据目录锁的最长等待。
	//
	// 唯一需要等的场合是"新旧两个进程有一瞬间同时活着"：Windows 没有 exec 语义，
	// 重启只能先拉起新进程、再退掉自己（见 exec_self_windows.go）。正常路径上换进程之前
	// 会显式放锁，这几秒是那一步万一没走到时的兜底，也覆盖"外部守护把新实例拉起得
	// 比旧实例退出更早"。等不到就按"另一个实例正在运行"拒绝启动。
	dataLockWait = 3 * time.Second
)

// 版本号 / 官网地址 / 编译时间由 version 包提供：version.go 维护默认值，构建脚本
// 生成的 gen.go 经 init() 在编译期覆盖 Version / BuildTime。不再通过 -ldflags 注入，
// 以避免含空格的版本号被 shell/链接器拆断。

func main() {
	var (
		dataDir     string
		showVersion bool
	)
	flag.StringVar(&dataDir, "data", envOr("MANTOU_DATA_DIR", "data"), "数据目录（配置、日志、上传等）")
	flag.BoolVar(&showVersion, "version", false, "打印版本并退出")
	flag.Parse()

	if showVersion {
		fmt.Println("Mantou", version.Load().Version)
		return
	}

	if err := run(dataDir); err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		os.Exit(1)
	}
}

func run(dataDir string) error {
	// 数据目录 0700：里面有 config.json、master.key、证书私钥、日志与上传的图片，
	// 没有任何一项需要让同机的其他用户看见（连文件名都不必，见 fsx.DirMode）。
	//
	// 用 TightenTree 而不是 Tighten：certs/ 与 uploads/ 是「第一次写入时才建」的，
	// 光收紧 data 根管不到它们，升级上来的安装会一直等到下次续证书 / 换背景图才收紧。
	//
	// 这里不直接用 fsx.EnsureDir，是为了把「权限收紧失败」记进日志：那一步是尽力而为的，
	// 而此刻日志还没建起来（要先读配置，见下面第 2 步），所以先把结果留在手里。
	if err := os.MkdirAll(dataDir, fsx.DirMode); err != nil {
		return fmt.Errorf("创建数据目录失败: %w", err)
	}
	tightenErr := fsx.TightenTree(dataDir)

	// 数据目录单实例锁：同一个 data 目录只允许一个进程。两个进程各持一份内存配置时，
	// 谁后保存谁的算数，另一份的改动无声消失；各模块还会同时去抢同一批端口。
	// 锁由内核持有、随进程终止自动释放，没有"陈旧锁"这回事（见 internal/lockfile）。
	//
	// 拿不到锁分两种，处置完全不同：
	//   - 确实有人占着（ErrHeld）→ 拒绝启动。这是唯一安全的方向，继续跑下去就是两份配置互相覆盖。
	//   - 这个挂载点没有文件锁（NFS / CIFS / 某些 FUSE，返回 ENOLCK 之类）→ 照常启动，
	//     只在日志里记一条。那种环境里谁也拿不到锁，为一个假想风险让面板彻底起不来不划算。
	//
	// 自更新与定时重启不会被这把锁挡住：换进程之前会显式放锁（见 servePanels），
	// 而新二进制的 `-version` 冒烟测试在 main 里就返回了，根本走不到 run。
	lock, lockErr := lockfile.Acquire(filepath.Join(dataDir, dataLockName), dataLockWait)
	if errors.Is(lockErr, lockfile.ErrHeld) {
		return fmt.Errorf("%w；请先停掉那个进程，或用 -data 指定另一个数据目录", lockErr)
	}
	defer lock.Release()

	// 1. 配置。
	cfgMgr := config.NewManager(filepath.Join(dataDir, "config.json"))
	if err := cfgMgr.Load(); err != nil {
		return err
	}
	cfg := cfgMgr.Snapshot()
	// 错误页上的吉祥物跟随「设置 → 外观 → 吉祥物」。每次渲染现读一次快照（原子指针加载，不拷贝），
	// 外观保存、备份导入、恢复默认都不必再单独通知错误页。取到的值在 errpage 里还会再过一遍白名单。
	errpage.SetMascotSource(func() string { return cfgMgr.Snapshot().Settings.Appearance.Mascot })

	// 2. 日志（控制台 + 轮转文件 + 内存环形缓冲）。
	// 「日志最大条数」（cfg.Settings.Log.MaxEntries）是全程序日志量的唯一总开关，
	// 这里把同一个数字同时交给磁盘文件与内存环，两者各自独立地不超过该条数。
	// 磁盘另有固定 5MB 体积上限（logx.LogMaxSizeMB）与条数并行，先到先轮转；
	// 且不保留历史备份（logx.LogMaxBackups = 0），把日志目录占用严格限制在 5MB 以内。
	// 访问事件环由 webservice 模块在 Reload 时读取同一字段（见 Module.SetAccessCap）。
	logFile, err := logx.NewRotatingFile(filepath.Join(dataDir, "logs", "mantou.log"), cfg.Settings.Log.MaxEntries)
	if err != nil {
		return fmt.Errorf("初始化日志文件失败: %w", err)
	}
	defer logFile.Close()

	log := logx.New(logx.Options{
		Levels:     cfg.Settings.Log.Levels,
		Console:    cfg.Settings.Log.Console,
		MaxEntries: cfg.Settings.Log.MaxEntries,
		FileWriter: logFile,
	})
	logx.SetGlobal(log)
	log.Info("Mantou 启动中", "version", version.Load().Version, "dataDir", dataDir)

	// 上面那次收紧的结果，等到现在才有地方说。不当成启动失败：目录仍然可用，
	// 只是比预期宽松（多见于把 data 挂在 FAT/NTFS/CIFS 上，或目录属主是别的用户）。
	// 出错的具体是哪一层看 error 里的路径——TightenTree 走的是整棵树。
	if tightenErr != nil {
		log.Warn("数据目录权限未能收紧到 0700，同机其他用户可能可以列出其中的文件",
			"dir", dataDir, "error", tightenErr.Error())
	}
	// 同理，锁没拿到也等到现在才有地方说。ErrHeld 那一支已经在上面 return 了，
	// 走到这里的只剩"这个挂载点给不了锁"，此时第二个实例拦不住，只能把话说清楚。
	if lockErr != nil {
		log.Warn("数据目录锁不可用，无法阻止第二个进程写同一个数据目录",
			"dir", dataDir, "error", lockErr.Error())
	}

	// 上一次「导入配置」回滚到一半就被杀掉/断电的话，uploads/ 或 certs/ 只剩在
	// <目录名>.restore-old-<纳秒> 里。必须早于第 4 步：证书模块一起来就要读 certs/。
	app.ReclaimRestoreLeftovers(dataDir, log)

	// 一次性存储升级：Web 服务子项的 Basic 认证口令从明文改为 bcrypt 哈希。
	// 必须早于第 4 步的模块启动——Web 服务起来就要用这个字段校验访问了。
	app.MigrateWebBasicAuth(cfgMgr, log)

	// 手工编辑 config.json / 导入备份都不经过接口层校验，故在模块启动前把发送参数
	// 非法的网络唤醒设备禁掉：否则它们会每拍发一次注定失败（甚至打到公网）的包。
	app.SanitizeWOLDevices(cfgMgr, log)

	// 运行态（各规则的最近状态/时间戳）是合并落盘的：退出前必须把窗口内未写出的部分刷盘，
	// 否则最后几秒的状态变化会丢失。注册在日志之后，使 LIFO 顺序下本次刷盘先于日志文件关闭，
	// 失败时还能留下记录。
	defer func() {
		if err := cfgMgr.Close(); err != nil {
			log.Error("运行态落盘失败", "error", err.Error())
		}
	}()

	// 3. 指标采集。
	collector := metrics.NewCollector(180, 2*time.Second, version.Load().Version)
	collector.Start()
	defer collector.Stop()

	// 4. 功能模块（DDNS/Web 服务/端口转发/WOL/计划任务/证书）。
	application := app.Build(log, cfgMgr, dataDir)
	application.ReloadAll()
	defer application.CloseAll()

	// 5. 前端静态资源。
	webFS, err := web.FS()
	if err != nil {
		return fmt.Errorf("加载前端资源失败: %w", err)
	}

	// 6. HTTP 服务器。
	baseDeps := application.ServerDeps(server.Deps{
		Config:  cfgMgr,
		Log:     log,
		Metrics: collector,
		WebFS:   webFS,
		DataDir: dataDir,
		LogFile: logFile,
	})

	return servePanels(baseDeps, log, lock)
}

func servePanels(baseDeps server.Deps, log *logx.Logger, lock *lockfile.Lock) error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	// 自更新：请求用磁盘上已替换的新二进制替换当前进程映像（路径由 handleSelfUpdate 传入）。
	execCh := make(chan string, 1)
	baseDeps.RestartExec = func(path string) error {
		// 入队之前先确认这个二进制还拉得起来。
		//
		// 这是唯一还能说"不"的位置：一旦入队，下面的消费者会依次关掉面板监听、
		// 落盘运行态、关闭各模块，然后才执行新映像；到那一步失败就只剩 os.Exit 一条路，
		// 而调用方（立即重启 / 定时重启）想要的只是重启一次，不该因此失去整个程序。
		if err := restart.CheckExecutable(path); err != nil {
			return err
		}
		select {
		case execCh <- path:
			return nil
		default:
			return fmt.Errorf("已有待执行的进程替换请求")
		}
	}

	// stopScheduler 供换进程那一支显式收尾用（syscall.Exec 不跑 defer，见下）。
	stopScheduler := func() {}

	// 定时重启：到点了走与自更新完全相同的那条通道，只是二进制还是自己。
	// 复用 execCh 顺带带来一个好处——自更新与定时重启天然互斥，不会同时动进程。
	if exePath, err := os.Executable(); err != nil {
		// 拿不到自身路径就没法拉起新进程。这里只告警不阻止启动：
		// 定时重启不可用远不至于让整个程序起不来。
		log.Warn("无法定位程序自身路径，定时重启与手动重启将不可用", "error", err.Error())
	} else {
		scheduler := restart.New(restart.Options{
			Store: baseDeps.Config,
			Log:   log,
			Fire:  func() error { return baseDeps.RestartExec(exePath) },
		})
		scheduler.Start()
		defer scheduler.Stop()
		stopScheduler = scheduler.Stop // Stop 可重复调用（第二次是空操作）
	}

	for {
		restartCh := make(chan struct{}, 1)
		var restartOnce sync.Once
		deps := baseDeps
		deps.RestartPanel = func() {
			restartOnce.Do(func() { restartCh <- struct{}{} })
		}
		srv := server.New(deps)
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Start() }()

		select {
		case err := <-errCh:
			return err
		case sig := <-sigCh:
			log.Info("收到退出信号，正在关闭", "signal", sig.String())
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := srv.Shutdown(ctx)
			cancel()
			return err
		case <-restartCh:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := srv.Shutdown(ctx)
			cancel()
			if err != nil {
				return fmt.Errorf("优雅关闭面板失败: %w", err)
			}
			if err := <-errCh; err != nil {
				return err
			}
			log.Info("面板已在进程内重启")
		case path := <-execCh:
			// 换进程：先优雅关闭监听释放端口，再用 path 指向的二进制替换当前进程映像。
			// 三个来源共用这一条：自更新（path 是新二进制）、立即重启与定时重启（path 是自己）。
			// execSelf 成功则不返回（进程被接管，PID 不变、argv/环境保留，
			// 无论是否有外部守护都能自动重启）。
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			shErr := srv.Shutdown(ctx)
			cancel()
			if shErr != nil {
				log.Error("优雅关闭面板失败，仍尝试替换进程", "error", shErr.Error())
			}
			// 等待监听真正关闭（Start 的监听 goroutine 退出），最多再等 3s 兜底。
			select {
			case <-errCh:
			case <-time.After(3 * time.Second):
				log.Warn("等待监听关闭超时，仍尝试替换进程")
			}
			log.Info("正在用新二进制替换进程映像", "path", path)
			// syscall.Exec 不会执行 defer，必须显式收尾。
			// 一是把合并窗口内未落盘的运行态写出，否则升级后各规则的最近状态倒退；
			// 二是关闭 Web 服务 / 端口转发等模块监听，否则这些 socket 默认非 CLOEXEC
			// 会跨 exec 继承给新进程，升级后因端口仍被占用导致服务无法启动。
			if baseDeps.Config != nil {
				if e := baseDeps.Config.Close(); e != nil {
					log.Warn("运行态落盘失败", "error", e.Error())
				}
			}
			if baseDeps.Modules != nil {
				baseDeps.Modules.CloseAll()
			}
			// 后台调度器与指标采集器也显式停掉（审计 R-03）：它们在 run() 的 defer 栈里，
			// 换进程时不会执行。Windows 上父子进程有一瞬间同时活着，留着它们就多出一段
			// 两个进程同时采样、同时可能触发定时重启的窗口。
			stopScheduler()
			if baseDeps.Metrics != nil {
				baseDeps.Metrics.Stop()
			}
			// 数据目录锁：在拉起新进程之前显式放掉。
			//
			// unix 上 syscall.Exec 会关掉这个 fd（Go 开文件一律带 O_CLOEXEC），锁本来就会随之释放；
			// Windows 上 execSelf 是"先起子进程、再退自己"，两个进程有一瞬间同时活着——
			// 不先放锁，新进程要么等满 dataLockWait，要么直接判定"数据目录已被占用"而退出，
			// 那就等于一次重启把面板永久关掉了。
			if e := lock.Release(); e != nil {
				log.Warn("释放数据目录锁失败", "error", e.Error())
			}
			// 日志文件句柄最后关（审计 R-03）：Windows 上新进程启动时若立刻触发日志轮转，
			// 对一个仍被父进程打开着的 mantou.log 做 Rename 会被系统拒绝。
			// 关掉之后父进程这一侧的日志只剩控制台，所以这一步排在所有收尾日志之后。
			if baseDeps.LogFile != nil {
				_ = baseDeps.LogFile.Close()
			}
			if e := execSelf(path); e != nil {
				// 走到这里已经没有回退：监听关了、模块关了、配置管理器也 Close 了，
				// 继续留在这个循环里得到的是一个什么都不做的空壳进程。
				// 能提前拒绝的情形由 RestartExec 里的 CheckExecutable 挡在拆解之前，
				// 这里剩下的是"检查通过之后文件才出问题"那一类。
				log.Error("替换进程映像失败，进程将退出", "error", e.Error())
				os.Exit(1)
			}
		}
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
