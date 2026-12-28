# cfnat-hub

基于 **cfnat-linux**（节点端）与 **Shodan IP Panel**（管理端）构建的全新独立项目，全 Go 单二进制零运行时依赖。

通过公网管理端与内网节点端之间的 **WebSocket 双向实时长连接**，实现：
- **分地区黑名单 / 免测名单实时汇聚、去重与下发**（标准中国 省/市/区 三级联动 + 可选运营商）
- **Shodan IP 源集中抓取与按配置共享分发**（节点端可多选获取并本地缓存）
- **三种首次配对口令机制**（固定口令 / Google Authenticator 轮动口令 / 有时效一次性口令）+ 签发独立长期 `node_token` 自动重连
- **节点全生命周期管理**（在线状态、上报/下发/IP源细分开关、强制断开、移除并吊销凭证）
- **100% 兼容原有 `shodan-ip-panel` 与 `cfnat-linux` 部署平滑升级**（自动备份、保留全部已有配置与数据）

---

## 一键部署 / 升级命令（管理端与节点端各自独立）

> **注意**：两个一键命令相互独立，分别在对应服务器上运行；若设备上已安装原版 `shodan-ip-panel` 或 `cfnat-linux`，脚本会自动备份并无缝升级。

### 1. 管理端一键部署 / 升级（公网 VPS，Linux systemd）

```bash
curl -fsSL https://raw.githubusercontent.com/Jk-z-Box/cfnat-hub/main/server/scripts/deploy-server.sh | sudo bash
```

- 沿用目录 `/opt/shodan-ip-panel`、数据目录 `/var/lib/shodan-ip-panel`、服务 `shodan-ip-panel.service` 与管理命令 `shodan-ip-panel`。
- 升级时自动创建 `.tar.gz` 备份并兼容原 Python 版 PBKDF2 密码哈希、全部 Shodan 配置与历史结果。
- 预编译架构：`amd64` / `arm64` / `386`。
- 非交互环境变量支持：`SHODAN_PANEL_PORT`、`SHODAN_PANEL_USER`、`SHODAN_PANEL_PASS`、`SHODAN_PANEL_BIND`。

### 2. 节点端一键部署 / 升级（内网设备 / OpenWrt）

```bash
curl -fsSL https://raw.githubusercontent.com/Jk-z-Box/cfnat-hub/main/node/scripts/deploy-node.sh | sudo bash
```

- 沿用二进制 `/usr/local/bin/cfnat`、配置 `/etc/cfnat/config.json`、状态目录 `/var/lib/cfnat`、服务 `cfnat.service`（或 OpenWrt `/etc/init.d/cfnat`）及管理命令 `cfnatctl`。
- 升级时自动备份 `/etc/cfnat/config.json`，执行 `cfnat migrate-config` 自动迁移至 `config_version: 27` 并将更新源指向 `Jk-z-Box/cfnat-hub`。
- 预编译架构：`amd64` / `arm64` / `386`。

---

## 核心功能说明

### 管理端（`cfnat-hub-server`）
- **Shodan 配置管理**：每个配置新增 **「是否被节点端获取」** 开关；抓取完成或切换开关时实时推送目录与 IP 数据至已订阅的在线节点。
- **三表名单管理（黑名单 / 不免测观察 / 免测）**：
  - 完整对齐原版 `cfnat-linux` 三表互斥状态机与 CIDR 覆盖去重（默认 `黑名单 > 不免测 > 免测`，可切换为 `最新操作优先` 或 `免测优先`）。
  - 黑名单定时重测达标 → 全区统一迁入 **不免测（观察）**（绝不误进免测）；免测冷却淘汰 → 全区统一移出回到普通 IP。
  - **多节点拉黑门槛**（`blacklist_quorum`，默认 `1` 台）：同地区多台节点时可调至 `2` 台以上，凑齐票数才确认拉黑并广播，防止单机网络波动误杀。
  - **跨节点恢复冷却**（默认 `60` 分钟）：防止不同测速门槛的节点之间出现“拉黑 ↔ 恢复”乒乓震荡。
  - 管理端手动修改**默认不锁死**，仅点击 **「锁定」** 的条目拒绝节点覆盖；删除单条记录短时 `deleted` 事件强制同步清理节点本地旧记录，清空名单仅更新重置水位线——**未来新测速仍可正常重新收集**。
  - **未设置地区**的节点：不收集其名单、不向其下发地区名单，但**允许**获取管理端共享 IP 源。
- **对接口令管理**：
  - **固定口令**：自定义或随机生成，可开关。
  - **轮动口令**：RFC 6238 TOTP，Web 内置 SVG 二维码直接用 Google Authenticator 扫码绑定验证。
  - **一次性口令**：点击生成（5/10/30/60 分钟有效期），用后即焚、支持手动作废。
  - 内置防爆破限流（同一来源 IP 连续失败 5 次锁定 15 分钟）。
- **节点端管理**：展示在线状态、设备名称、地区、连接方式（PORT/CDN）、来源 IP、版本、贡献统计；支持启用/禁用、上报/下发/IP源细分开关、强制断开与移除节点。

### 节点端（`cfnat`）
- **设备登记与地区选择**：Web 界面设置设备名称（留空自动随机生成，底层绑定固定 `node_id`）；内嵌全国 34 个省级行政区标准 **省 / 市 / 区** 三级联动下拉 + 可选运营商（支持一键清空）。
- **对接方式**：
  - **端口直连**：填写管理端 `IP/域名` + `API 端口`（与管理端 Web 同端口）+ 可选 TLS（WSS）+ 口令。
  - **CDN 回源**：只需填写管理端 `域名`（不需要填 `https://`）+ 口令，自动走 `wss://<域名>/ws/node`。
- **认证与重连**：首次使用口令经 Challenge-Response HMAC-SHA256 验证后换取独立 `node_token` 持久化保存；后续断线重连（含 CDN 100s 空闲断开）仅凭 `node_token` 自动重连，内置 25s 心跳保活。
- **管理端 IP 源（可多选）**：勾选已共享的 Shodan 配置后自动拉取并缓存至 `/var/lib/cfnat/hub-sources/`，扫描时与原有 `ip_sources` 自动合并去重；即使管理端临时离线也可正常使用缓存。

---

## CDN 回源配置要点（以 Cloudflare 为例）

1. 在 Cloudflare 控制台 **Network** 中确认已开启 **WebSockets**。
2. SSL/TLS 模式建议使用 **Full** 或 **Full (Strict)**。
3. 若管理端未使用 443 / 8443 等 Cloudflare 默认代理回源端口（如默认 `8787`），请在 **Rules -> Origin Rules** 中将该域名的回源端口指向管理端实际端口（或用 Nginx/Caddy 反代 `/ws/node` 与 Web 页面，注意转发 `Upgrade`、`Connection` 头与 `CF-Connecting-IP`）。
4. 节点端选择 **CDN 回源** 模式并填入纯域名（如 `hub.example.com`）与口令即可。

---

## 目录结构

```text
cfnat-hub/
├── cmd/
│   ├── cfnat/                  # 节点端入口
│   └── cfnat-hub-server/       # 管理端入口
├── internal/
│   ├── hubproto/               # 双端共享 WebSocket 协议与 HMAC 认证
│   ├── region/                 # 内嵌全国省/市/区三级行政区划数据与运营商
│   ├── server/                 # 管理端（Shodan、WS Hub、TOTP、节点与名单管理）
│   ├── hubclient/              # 节点端 WebSocket 客户端与本地缓存
│   ├── app/ config/ scanner/   # 节点端业务、配置迁移与 Web UI
│   └── e2e/                    # 双端真实 WebSocket 端到端测试
├── server/
│   ├── dist/                   # 管理端预编译 Linux 二进制 + SHA256SUMS
│   └── scripts/                # deploy-server.sh / manager.sh / uninstall.sh
└── node/
    ├── dist/                   # 节点端预编译 Linux 二进制 + SHA256SUMS
    └── scripts/                # deploy-node.sh / install.sh / cfnatctl.sh / uninstall.sh
```

---

## 开发与测试

```bash
go test -race ./...
```

包含 Python PBKDF2 密码兼容、旧版配置平滑迁移、RFC 6238 TOTP + SVG 二维码、一次性口令防重放、防爆破限流、地区名单去重/冲突策略/墓碑防复活，以及多节点真实 WebSocket 端到端集成测试。

---

## 发版规范

节点端与管理端通过 GitHub Release 正文中的 `<!-- cfnat-hub-manifest:{...} -->` 独立维护版本号（并具备按资产前缀自动反推组件的二级防线）。**所有发版必须统一使用 `scripts/release.sh`，禁止手工调 API 发 Release：**

```bash
# 仅发节点端（自动继承上一版 server_version / server_tag，仅编译上传 cfnat-linux-* + SHA256SUMS）
./scripts/release.sh --tag v1.13.5 --scope node --notes-file notes.md

# 仅发管理端
./scripts/release.sh --tag v1.13.5 --scope server --notes-file notes.md

# 双端同时发版
./scripts/release.sh --tag v1.13.5 --scope both --notes-file notes.md

# 预检（不打 tag、不编译、不上传）
./scripts/release.sh --tag v1.13.5 --scope node --dry-run
```

---

## 致谢

- 节点端基础来自 [Jk-z-Box/cfnat-linux](https://github.com/Jk-z-Box/cfnat-linux)
- 管理端功能基于原有 `shodan-ip-panel` 重写扩展
