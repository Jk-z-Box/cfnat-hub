package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jk-z-Box/cfnat-hub/internal/app"
	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hostnet"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
	updatecheck "github.com/Jk-z-Box/cfnat-hub/internal/update"
)

var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", "/etc/cfnat/config.json", "配置文件路径")
	flag.Parse()
	command := "run"
	if flag.NArg() > 0 {
		command = flag.Arg(0)
	}

	if command == "version" {
		fmt.Println(version)
		return 0
	}
	if command == "host-net" {
		return runHostNet(flag.Args()[1:])
	}
	if command == "migrate-config" {
		changed, err := config.Migrate(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "配置迁移失败: %v\n", err)
			return 2
		}
		if changed {
			fmt.Println("配置已迁移到当前版本")
		} else {
			fmt.Println("配置无需迁移")
		}
		return 0
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "配置错误: %v\n", err)
		return 2
	}
	if command == "check-config" {
		fmt.Println("配置检查通过")
		return 0
	}
	if command == "check-update" {
		result, err := updatecheck.Check(context.Background(), updatecheck.Config{Repository: cfg.Update.Repository}, version)
		if err != nil {
			fmt.Fprintf(os.Stderr, "检查更新失败: %v\n", err)
			return 1
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return 0
	}
	if command == "status" {
		app.PrintStatus(os.Stdout, cfg)
		return 0
	}
	if command == "config-set" {
		if flag.NArg() != 3 {
			fmt.Fprintln(os.Stderr, "用法: cfnat -config <路径> config-set <配置项> <值>")
			return 2
		}
		if err := config.Set(*configPath, flag.Arg(1), flag.Arg(2)); err != nil {
			fmt.Fprintf(os.Stderr, "配置修改失败: %v\n", err)
			return 2
		}
		fmt.Println("配置修改成功")
		return 0
	}

	level := slog.LevelInfo
	if cfg.LogLevel == "debug" {
		level = slog.LevelDebug
	}
	logHub := app.NewChannelLogHub()
	baseHandler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	logger := slog.New(app.NewTeeHandler(baseHandler, logHub))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	s := scanner.New(cfg, logger.With("channel", "cloudflare"))
	if command == "scan" {
		results, err := s.Scan(ctx)
		if err != nil {
			logger.Error("扫描失败", "error", err)
			return 1
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return 0
	}
	if command != "run" {
		fmt.Fprintf(os.Stderr, "未知命令 %q，可用命令: run, scan, status, config-set, check-config, check-update, migrate-config, host-net, version\n", command)
		return 2
	}

	instance := app.New(cfg, logger, s, version, *configPath)
	instance.SetLogHub(logHub)
	if err := instance.Run(ctx); err != nil {
		logger.Error("服务退出", "error", err)
		return 1
	}
	return 0
}

func runHostNet(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: cfnat host-net <status|check-prefix|enable-ipv6|renew-ipv6|rollback-ipv6|apply-request|install-helper|uninstall-helper>")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("host-net "+sub, flag.ContinueOnError)
	switch sub {
	case "status":
		iface := fs.String("iface", "", "指定检查的物理网卡")
		asJSON := fs.Bool("json", false, "输出 JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		st := hostnet.Probe(hostnet.DefaultDeps(), *iface)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		fmt.Printf("环境: %s (%s)\n网络栈: %s (%s)\n默认网卡: %s\nIPv6 就绪: %v (公网地址: %v, 默认路由: %v)\nIPv6 DNS 覆写: %v\n可自动应用: %v (helper就绪: %v)\n",
			st.Environment, st.OSName, st.Stack, st.StackDetail, st.DefaultIface,
			st.IPv6Ready, st.GlobalAddrs, st.HasDefaultV6Route, st.IPv6DNSInjected,
			st.CanAutoApply, st.HelperReady)
		if st.UnmanagedIPv6Conflict {
			fmt.Printf("配置冲突: %s\n", st.ConflictDetail)
		}
		if st.Hint != "" {
			fmt.Printf("提示: %s\n", st.Hint)
		}
		return 0
	case "check-prefix":
		ra := fs.String("ra", "", "RA IPv6 前缀 (如 2408:8256:e281:13f:1000::/68)")
		iface := fs.String("iface", "", "物理网卡名")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		res, err := hostnet.CheckPrefix(*ra, *iface)
		if err != nil {
			fmt.Println("ignore")
			return 0
		}
		fmt.Println(res)
		return 0
	case "enable-ipv6":
		iface := fs.String("iface", "", "指定物理网卡")
		keepDNS := fs.Bool("keep-dns", true, "保留原有 IPv4 DNS，不覆写 /etc/resolv.conf")
		prefixWatch := fs.Bool("prefix-watch", true, "启用 PPPoE 换前缀自动重连钩子")
		takeOver := fs.Bool("take-over", false, "接管并备份现有手工 IPv6 配置段")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		res, err := hostnet.SubmitRequest(context.Background(), hostnet.ActionRequest{
			Action:           hostnet.ActionEnableIPv6,
			Iface:            *iface,
			KeepIPv4DNS:      *keepDNS,
			PrefixWatch:      *prefixWatch,
			TakeOverExisting: *takeOver,
		})
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if err != nil || !res.OK {
			return 1
		}
		return 0
	case "renew-ipv6":
		iface := fs.String("iface", "", "指定物理网卡")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		res, err := hostnet.SubmitRequest(context.Background(), hostnet.ActionRequest{
			Action: hostnet.ActionRenewIPv6,
			Iface:  *iface,
		})
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if err != nil || !res.OK {
			return 1
		}
		return 0
	case "rollback-ipv6":
		res, err := hostnet.SubmitRequest(context.Background(), hostnet.ActionRequest{
			Action: hostnet.ActionRollbackIPv6,
		})
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if err != nil || !res.OK {
			return 1
		}
		return 0
	case "apply-request":
		if err := hostnet.ApplyPendingRequest(); err != nil {
			fmt.Fprintf(os.Stderr, "执行 host-net 请求失败: %v\n", err)
			return 1
		}
		return 0
	case "install-helper":
		if err := hostnet.InstallHelper(); err != nil {
			fmt.Fprintf(os.Stderr, "安装 cfnat-hub-net.path 失败: %v\n", err)
			return 1
		}
		fmt.Println("已安装并启用 cfnat-hub-net.path")
		return 0
	case "uninstall-helper":
		if err := hostnet.UninstallHelper(); err != nil {
			fmt.Fprintf(os.Stderr, "卸载 cfnat-hub-net.path 失败: %v\n", err)
			return 1
		}
		fmt.Println("已卸载 cfnat-hub-net.path")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "未知 host-net 子命令 %q\n", sub)
		return 2
	}
}
