# cfnat-hub 零落地机流量测速 Worker

通过绑定在你自己 Cloudflare 域名下的 Worker 提供 **HTTP 流式下载** 与 **原生 WebSocket 吐流** 测速端点：
- **落地机流量 = 0**（数据在 Cloudflare 边缘直接由预分配 64KB 随机缓冲流式生成，不回源 VPS）；
- **SNI = 你自己的域名**（避开 `speed.cloudflare.com` 限速与公共源拥堵）；
- **防盗刷**：配置 `SPEED_TOKEN` Secret 后，必须携带 `X-Speed-Token` 请求头或 `?token=` 参数才返回测速流，否则直接 `403`。

## 方式一：绑定 GitHub 自动部署（推荐）
1. Cloudflare 控制台 → **Workers & Pages** → **Create** → **Connect to Git**；
2. 选择本仓库 `Jk-z-Box/cfnat-hub`（或你自己的 Fork）；
3. **Root directory（根目录）** 填写 `worker`；
4. 部署完成后进入该 Worker → **Settings → Variables and Secrets** → 添加 Secret：
   - Name: `SPEED_TOKEN`
   - Value: 任意高强度随机字符串（例如 `openssl rand -hex 16`）
5. 进入 **Settings → Domains & Routes → Add Custom Domain**，绑定你自己的子域名（例如 `speed.example.com`）。

## 方式二：网页直接复制粘贴（30 秒部署）
1. Cloudflare 控制台 → **Workers & Pages → Create Worker → Deploy** → **Edit code**；
2. 把 `worker/src/index.js`（或节点端 Web 面板里的「一键复制 Worker 脚本」）完整粘贴覆盖并点 **Deploy**；
3. 按上面第 4、5 步设置 `SPEED_TOKEN` 并绑定自定义域名。

## 方式三：Cloudflare R2 静态文件（100% 对象存储，仅 HTTP 模式）
1. Cloudflare 控制台 → **R2 → Create Bucket**；
2. 上传一个 `25MB` 随机文件（如 `speed.bin`）并绑定自定义域名；
3. 在节点端「测速筛选」选 **HTTP 下载**，测速 URL 填入 `https://你的R2域名/speed.bin`（`SPEED_TOKEN` 留空）。

## 在 cfnat-hub 节点端填写
- **HTTP 模式**：`测速模式` 选 `HTTP 下载`，URL 填 `https://speed.example.com/speed`，`SPEED_TOKEN` 填刚才设置的密钥；
- **WebSocket 模式**：`测速模式` 选 `WebSocket 吞吐`，URL 填 `wss://speed.example.com/ws`，`SPEED_TOKEN` 填刚才设置的密钥；
- 健康检查：`curl https://speed.example.com/healthz` 返回 `{"ok":true}`。
