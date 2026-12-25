# 团队账号与密钥保险箱（vault） — DooTask 插件

面向团队的账号与密钥保险箱插件，支持多保险库按成员/部门分权隔离、服务端 AES-256-GCM 强加密、共享 RFC 6238 TOTP 2FA 动态验证码、到期轮换预警与全链路不可篡改审计日志。appid `vault`，TanStack Start 单镜像全栈，遵循 DooTask 应用协议 v2（主程序 `>= 1.11.0`，`@dootask/tools` 3.x）。

## 本地参考：先读本地，别联网

查 DooTask API / 约定 / 主程序行为时优先读本机源码，**别上网搜 DooTask**：

| 代表词 | 用途 | 本机本地路径 | 在线仓库（clone 源） |
| --- | --- | --- | --- |
| `ref:dootask` | 主程序源码（含 `docs/microapp-window/contract.md`） | `/home/coder/workspaces/dootask` | `kuaifan/dootask`（公开） |
| `ref:tools` | `@dootask/tools` 3.x 前端库 + Go/Node/Python SDK | `/home/coder/workspaces/dootask-tools` | `dootask/tools`（公开） |
| `ref:appstore-docs` | 官方插件开发文档 `apps/_/README_CN.md` | `/home/coder/workspaces/dootask-appstore/appstore/apps/_/README_CN.md` | `dootask/appstore`（私有） |
| `ref:crm` | 同栈样板·TanStack Start | `/home/coder/workspaces/dootask-plugins/crm` | `dootask/crm`（公开） |

## 雷区与安全红线

- **basePath 四处必须一致**，全是 `/apps/vault`：`src/vite.config.ts` 的 `base`、`src/src/router.tsx` 的 `basepath`、`0.1.0/nginx.conf` 的 `location`、`0.1.0/config.yml` 的 `menu_items.url`。
- 容器监听 **3000**、不对外暴露端口；`nginx.conf` 须先配 `/apps/vault/assets/` 剥前缀反代到 `http://vault:3000/assets/`，再配 `/apps/vault/` 不剥前缀反代到 `http://vault:3000`。
- `DooTaskClient.get/post` 路径必须带 `/api/` 前缀（如 `/api/contacts/departments`），`0.1.0/config.yml` 的 `permissions` 不带 `api/` 前缀（如 `contacts/departments`）。
- **加密与最小暴露红线**：所有敏感字段（密码、API Key、TOTP Secret、私钥、证书、安全备注）必须在服务端用 AES-256-GCM 加密后才落 SQLite；`GET /api/items` 绝不返回任何敏感明文；显式查看/复制/取码必须走 `POST /api/items/:id/reveal` 或 `POST /api/items/:id/totp` 并同步写不可篡改 `audit_logs`；严禁在日志、错误堆栈或 OpenAPI 响应中打印明文密钥。
- **鉴权只用应用令牌（`dta_`）**：前端每次调自己后端用 `await getAppToken()` 放 `Authorization: Bearer <token>`；后端调 `users/info` 反查身份与部门列表（`department`）。
- **SQLite 单例**：`better-sqlite3`（WAL）挂在 `globalThis[Symbol.for('vault.db.singleton')]`。
- **Tailwind v4 与构建防护**：`src/src/styles.css` 使用 `@import 'tailwindcss' source('./');`，自定义基础类放 `@layer components`；`src/.gitignore` 与 `src/.dockerignore` 均排除 `node_modules`/`.output`/`.nitro`/`.tanstack`/`dist`。
- **UI 对齐**：`body` 透明、`html` 设 `color-scheme`、主色 `#84c56a`、禁止手动语言切换按钮；沉浸式顶栏用 `getCapsuleRect()` / `getSafeArea()` 对齐胶囊与安全区，弹层用 `--overlay-top` 与 `overlayCollisionPadding()`；高风险操作统一走原生 `dialog.confirm`；全局返回栈用 `connectBackLayers`。

## 命令

```bash
cd src && pnpm install && pnpm dev                             # 本地开发
cd src && npx tsc --noEmit && pnpm test && pnpm build          # 类型检查 + 单测 + 构建
docker build -t dootask/vault:0.1.0 -f src/Dockerfile src      # 本地构建镜像
```

## 目录

`src/` 源码 + Dockerfile；`0.1.0/` 版本目录（`config.yml`/`docker-compose.yml`/`nginx.conf`/`openapi.yaml`/`ai-kb/`/`CHANGELOG*.md`）；`.build.yml` 构建配置；`.github/workflows/` CI 与发版工作流。
