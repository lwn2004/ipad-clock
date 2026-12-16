# ipad-clock server（M1 后端骨架）

Cloudflare Worker + D1，纯 JS ES modules、零运行时依赖。
正式地址 `https://clock.linwn.net`，时钟页在 GitHub Pages 跨域调用设备接口。

M1 范围：健康检查、管理员初始化/登录/登出/改密码、设备配对
（申请 → 管理员认领 → 设备一次性领取令牌）、设备列表/禁用/启用、
设备状态接口占位（消息与天气、状态签名在 M2/M5 接入）。

## 本地开发

```bash
cd server
npm install          # 只装 wrangler（devDependency）
npm test             # node:test + 内存假 D1，不需要 Cloudflare
```

本地跑 Worker（本地 D1 模拟）：

```bash
cp .dev.vars.example .dev.vars   # 填本地 SETUP_TOKEN，不要提交 .dev.vars
npm run db:migrate:local
npm run dev
```

本地 `.dev.vars` 示例（自己建，不要提交）：

```
SETUP_TOKEN=本地随便填一个长随机串
```

注意：本地 `wrangler dev` 默认 http，登录 Cookie 带 `Secure`，
浏览器在 http://localhost 下一般仍会保存 Secure cookie；
若登录态存不住，用 `wrangler dev --local-protocol https` 或直接测线上。

## 首次部署（Cloudflare）

前置：`linwn.net` 的 zone 在同一个 Cloudflare 账号下。

```bash
cd server
npx wrangler login
# D1 数据库 ipad-clock-db 已创建、database_id 已填入 wrangler.toml，
# 迁移 0001 已于 2026-12-16 应用到远程库；新环境才需要：
#   npx wrangler d1 create ipad-clock-db   # 输出的 id 填进 wrangler.toml
npm run db:migrate:remote   # 已应用的迁移会跳过
npx wrangler secret put SETUP_TOKEN   # 输入一个长随机串，只用一次
npm run deploy
```

部署会按 `wrangler.toml` 的 custom domain 路由为
`clock.linwn.net` 创建 DNS 记录并签发证书。

验证：

```bash
curl https://clock.linwn.net/api/health
# {"ok":true,"server_time":...,"version":"m1"}
```

**上线前必须在 iPad 2 真机打开 `https://clock.linwn.net/api/health`**
确认证书与连通性（iOS 9 根证书库旧），通不过先解决域名/证书再继续。

## 首次创建管理员（bootstrap）

用户名固定 `admin`，密码自己设（至少 8 位）。只能成功一次，
已有管理员后接口返回 409。

```bash
curl -X POST https://clock.linwn.net/api/admin/bootstrap \
  -H 'Content-Type: application/json' \
  -H 'X-Setup-Token: <刚才设置的 SETUP_TOKEN>' \
  -d '{"password":"<管理员密码>"}'
```

成功后立刻删除初始化令牌，缩小攻击面：

```bash
npx wrangler secret delete SETUP_TOKEN
```

## 忘记密码重置

不提供网页自助找回。重置 = 直接改 D1 里的密码哈希，
或删掉管理员行后重新 bootstrap（二选一）：

方法 A（保留设备与数据，推荐）：重新设置 `SETUP_TOKEN` 后，
先删管理员与会话，再 bootstrap 新密码：

```bash
npx wrangler d1 execute ipad-clock-db --remote \
  --command "DELETE FROM admin_sessions; DELETE FROM admin_users;"
npx wrangler secret put SETUP_TOKEN
# 按上面 bootstrap 步骤创建新密码，完成后删除 SETUP_TOKEN
```

方法 B：在 Cloudflare 控制台 D1 里执行同样的两条 DELETE，
其余同上。设备令牌、消息等数据不受影响。

## 接口一览（M1）

统一错误格式：`{"error":{"code":"...","message":"..."}}`。

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/health` | 无 | 健康检查（含 D1 连通） |
| POST | `/api/admin/bootstrap` | `X-Setup-Token` 头 | 首次创建 admin |
| POST | `/api/admin/login` | 无 | 登录，5 次失败按 IP+用户名锁 15 分钟 |
| POST | `/api/admin/logout` | 会话 Cookie + `X-Requested-With` | 登出 |
| GET | `/api/admin/me` | 会话 Cookie | 当前管理员 |
| POST | `/api/admin/change-password` | 会话 + CSRF 头 | 改密码，撤销其他会话 |
| POST | `/api/admin/devices/claim` | 会话 + CSRF 头 | 输入配对码 + 设备名认领 |
| GET | `/api/admin/devices` | 会话 | 设备列表（含在线状态） |
| POST | `/api/admin/devices/:id/disable` | 会话 + CSRF 头 | 禁用设备 |
| POST | `/api/admin/devices/:id/enable` | 会话 + CSRF 头 | 启用设备 |
| POST | `/api/device/pairings` | 无（IP 限流） | 申请配对码 |
| GET | `/api/device/pairings/:id` | `X-Provisional-Secret` 头 | 查配对状态，认领后一次性下发设备令牌 |
| GET | `/api/device/state` | `Authorization: Bearer <设备令牌>` | 轮询状态（M1 占位） |

安全约定：

- 密码 PBKDF2-SHA256（100000 次迭代、随机盐）；会话/设备令牌
  服务端只存 SHA-256 哈希；比较哈希用恒定时间。
- 会话 Cookie：HttpOnly、Secure、SameSite=Lax，7 天滑动过期。
- CSRF：Cookie 鉴权的写操作必须带 `X-Requested-With` 自定义头；
  login/bootstrap 校验 Origin 同源。
- CORS：设备接口只允许 `https://lwn2004.github.io`，
  在 `wrangler.toml` 的 `ALLOWED_ORIGIN` 修改。
- 配对令牌在设备领取时才生成，明文不落库、只下发一次。
