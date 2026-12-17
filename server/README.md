# ipad-clock server（一期服务端）

Cloudflare Worker + D1，纯 JS ES modules、零运行时依赖。
部署到自己的域名（下文以 `https://clock.example.com` 占位），时钟页跨域调用设备接口。仓库不写死任何个人域名，部署配置见下。

范围：健康检查、管理员初始化/登录/登出/改密码、设备配对
（申请 → 管理员认领 → 设备一次性领取令牌）、设备列表/禁用/启用、
消息发布/预约/过期/取消/重新发布/已读、设备状态轮询与状态签名、
天气（Open-Meteo 服务端每小时抓取缓存，state 下发）、
日期提醒（二期）、暂停/恢复、备份导出/覆盖恢复、操作日志（三期）。
后台管理界面在 `admin/`（Vue 3），构建产物由本 Worker 静态资源托管，
打开 `https://clock.example.com/` 即后台。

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

前置：自有域名的 zone 在同一个 Cloudflare 账号下；先改 `wrangler.toml`：取消注释 routes 并填自己的域名、填 D1 `database_id`、`ALLOWED_ORIGIN` 填时钟页 Origin（如 `https://<user>.github.io`）。

```bash
cd admin && npm install && npm run build   # 先构建后台，产物 admin/dist
cd ../server
npx wrangler login
# 新环境先建 D1，输出的 id 填进 wrangler.toml 的 database_id：
#   npx wrangler d1 create ipad-clock-db
npm run db:migrate:remote   # 已应用的迁移会跳过
npx wrangler secret put SETUP_TOKEN   # 输入一个长随机串，只用一次
npm run deploy
```

部署会按 `wrangler.toml` 的 custom domain 路由为
所填域名创建 DNS 记录并签发证书。

验证：

```bash
curl https://clock.example.com/api/health
# {"ok":true,"server_time":...,"version":"phase3"}
```

**上线前必须在 iPad 2 真机打开 `https://clock.example.com/api/health`**
确认证书与连通性（iOS 9 根证书库旧），通不过先解决域名/证书再继续。

## 首次创建管理员（bootstrap）

用户名固定 `admin`，密码自己设（至少 8 位）。只能成功一次，
已有管理员后接口返回 409。推荐直接打开后台首页，首次设置页会引导
输入 SETUP_TOKEN 与密码；也可以用下面的 curl。

```bash
curl -X POST https://clock.example.com/api/admin/bootstrap \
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

## 接口一览

统一错误格式：`{"error":{"code":"...","message":"..."}}`。

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| GET | `/api/health` | 无 | 健康检查（含 D1 连通） |
| GET | `/api/admin/bootstrap-status` | 无 | 是否已创建管理员（只回布尔） |
| POST | `/api/admin/bootstrap` | `X-Setup-Token` 头 | 首次创建 admin |
| POST | `/api/admin/login` | 无 | 登录，5 次失败按 IP+用户名锁 15 分钟 |
| POST | `/api/admin/logout` | 会话 Cookie + `X-Requested-With` | 登出 |
| GET | `/api/admin/me` | 会话 Cookie | 当前管理员 |
| POST | `/api/admin/change-password` | 会话 + CSRF 头 | 改密码，撤销其他会话 |
| GET | `/api/admin/settings` | 会话 | 读设置（city_name/latitude/longitude 默认广州，含 paused/paused_until） |
| PUT | `/api/admin/settings` | 会话 + CSRF 头 | 写城市三字段（可部分传、整组落库；经纬度范围校验） |
| GET | `/api/admin/cities?q=` | 会话 | 城市搜索（代理 Open-Meteo Geocoding，只回名称/省/国家/经纬度） |
| GET | `/api/admin/weather` | 会话 | 当前天气缓存（无缓存 `weather:null`，含 status/error） |
| POST | `/api/admin/weather/refresh` | 会话 + CSRF 头 | 手动刷新天气（5 分钟限流回缓存，换城不受限） |
| POST | `/api/admin/devices/claim` | 会话 + CSRF 头 | 输入配对码 + 设备名认领 |
| GET | `/api/admin/devices` | 会话 | 设备列表（含在线状态） |
| POST | `/api/admin/devices/:id/disable` | 会话 + CSRF 头 | 禁用设备 |
| POST | `/api/admin/devices/:id/enable` | 会话 + CSRF 头 | 启用设备 |
| POST | `/api/device/pairings` | 无（IP 限流） | 申请配对码 |
| GET | `/api/device/pairings/:id` | `X-Provisional-Secret` 头 | 查配对状态，认领后一次性下发设备令牌 |
| POST | `/api/admin/messages` | 会话 + CSRF 头 | 创建消息并发布（立即/预约） |
| GET | `/api/admin/messages?status=&limit=&cursor=` | 会话 | 发布批次列表，发布时间倒序分页 |
| GET | `/api/admin/messages/:id` | 会话 | 单条详情（id 为发布批次 id） |
| PATCH | `/api/admin/messages/:id` | 会话 + CSRF 头 | 编辑预约中/显示中的消息 |
| POST | `/api/admin/messages/:id/cancel` | 会话 + CSRF 头 | 取消发布（幂等） |
| POST | `/api/admin/messages/:id/republish` | 会话 + CSRF 头 | 以原内容新建发布批次 |
| POST | `/api/device/messages/:id/read` | 设备令牌 | 标记已读（幂等） |
| GET | `/api/admin/reminders` | 会话 | 提醒列表（含下次日期/倒计时/年龄文案，按临近排序） |
| POST | `/api/admin/reminders` | 会话 + CSRF 头 | 新建提醒 |
| PATCH | `/api/admin/reminders/:id` | 会话 + CSRF 头 | 编辑提醒（部分字段，合并校验） |
| DELETE | `/api/admin/reminders/:id` | 会话 + CSRF 头 | 删除提醒（连同已读记录） |
| GET | `/api/admin/reminders/presets` | 会话 | 内置节日预置列表 + 启用状态 + 下次日期 |
| POST | `/api/admin/reminders/presets/:key/enable` | 会话 + CSRF 头 | 启用预置（防重复，可带 `advance_days`） |
| POST | `/api/admin/reminders/presets/:key/disable` | 会话 + CSRF 头 | 停用预置（保留行与已读，幂等） |
| POST | `/api/device/reminders/:id/read` | 设备令牌 | 标记本次提醒已读（body 带 `occurrence_date`，幂等） |
| POST | `/api/admin/pause` | 会话 + CSRF 头 | 全局暂停（`{until: epoch}` 到时自动恢复，`{until:null}`/不传=无限期） |
| POST | `/api/admin/resume` | 会话 + CSRF 头 | 恢复显示 |
| GET | `/api/admin/backup` | 会话 | 下载备份 JSON（不含密码/令牌哈希/配对码/天气缓存） |
| POST | `/api/admin/restore` | 会话 + CSRF 头 | 覆盖恢复（body 为备份 JSON，上限 5MB，先校验后 batch 事务写入） |
| GET | `/api/admin/logs?type=&limit=&cursor=` | 会话 | 操作日志倒序分页（可按类型筛选） |
| GET | `/api/device/state?since=<签名>` | 设备令牌 | 轮询状态（消息/提醒/天气/暂停），签名未变回 `changed:false` |

消息字段（创建/编辑）：

- `title` ≤40 字、`body` ≤200 字，至少一项非空；正文支持换行。
- `font_size`：`s`/`m`/`l`/`xl`，默认 `m`；`align`：`left`/`center`/`right`，默认 `center`；`bold` 布尔。
- `color` 只能取预设色板：`#ffffff` `#ffd60a` `#ff9f0a` `#ff453a` `#30d158` `#64d2ff` `#ff6482`，默认白色。
- `publish_at`（epoch 毫秒）不传=立即发布；传了必须是未来时间（过去直接 400，防后台时钟偏差误发）。
  编辑预约中消息时 `publish_at: null` 表示改成立即发布（过期时间须仍晚于现在）；显示中消息传 null 返回 400。
- 过期二选一：`expires_at`（须晚于发布时间）或 `duration_minutes`（1–43200）；都不传=永不过期。
  编辑时 `expires_at: null` 清除过期。
- 派生状态：`scheduled` 预约中 / `active` 显示中未读 / `read` 已读 / `expired` 已过期 / `cancelled` 已取消，
  优先级 cancelled > read > expired > scheduled > active（已读后过期仍显示已读；取消已读批次显示已取消）。
- 只有预约中/显示中可编辑；重新发布生成独立未读批次，编辑任一批次不改其他批次历史内容（写时复制）。
- 设备已读：已取消/未到发布时间返回 409，已过期允许（刚显示完点已读），重复已读幂等。
- 状态签名对有效未读批次（id + 更新时间）、有效提醒（id + occurrence_date
  + 更新时间）、北京时间日期、城市设置（名称+经纬度）、天气 `fetched_at`
  做 SHA-256；预约到点、过期、已读、编辑、取消、天气更新、提醒进入
  提前窗口、跨天都会自然改变签名。

天气（M5）：

- cron 每小时第 7 分钟（UTC）抓取，`wrangler.toml` 的 `[triggers]`；
  也可后台首页手动刷新。数据源 Open-Meteo forecast + air-quality，
  时区固定 Asia/Shanghai，存 `weather_cache` 单行，所有设备共用。
- 归一化字段（state 的 `weather` 与后台天气接口同结构）：
  `city_name`、`latitude`、`longitude`、`temperature`（°C）、
  `weather_code`（WMO 代码）、`is_day`（1/0）、`humidity`（%）、
  `apparent_temperature`（体感 °C）、`uv_index`、`temp_max`/`temp_min`
  （今日最高/最低 °C）、`precipitation_probability`（北京时间当前小时
  降雨概率 %，与旧时钟页直连口径一致）、`us_aqi`（美标 US AQI）、
  `fetched_at`（epoch 毫秒）。无缓存时 state 的 `weather` 为 null。
- forecast 抓取失败保留旧缓存并记 `status=error`；AQI 失败存无 AQI 的
  新数据（`us_aqi:null`），天气主体更新优先。
- 手动刷新距上次成功抓取 <5 分钟且城市未变时不打上游，直接回缓存
  并标 `refreshed:false, reason:"rate_limited"`；换城市后不受限。
- 城市三字段整组读：经纬度缺失/非法时整组回落默认广州
  （23.1291, 113.2644），避免只存了城市名却用默认坐标抓天气错位；
  部署 M5 后建议在后台设置页搜索选一次城市确认。

部署注意事项（M5 cron）：

- 用 wrangler deploy 时 `[triggers]` 随部署生效。
- 通过 Cloudflare API 上传脚本部署时，triggers 不随脚本走，部署后需
  单独设置：`PUT /accounts/{account_id}/workers/scripts/ipad-clock/schedules`
  body 为 `[{"cron":"7 * * * *"}]`（整体覆盖该 Worker 的 cron 列表）。
- 首次部署后天气缓存为空：等下一个整点过 7 分钟 cron 自动抓，
  或登录后台首页点天气卡片「立即刷新」马上抓一次。

日期提醒（二期，迁移 `0002_reminders.sql`）：

- 类型 `calendar_type`：`solar_yearly` 公历每年 / `lunar_yearly` 农历每年
  （`is_leap_month` 闰月标记）/ `once` 一次性（`once_date` 北京时间
  YYYY-MM-DD）/ `nth_weekday` 每年某月第 N 个星期几（`nth` 1–5、
  `weekday` 0=周日）。`qingming`（清明节气公式）与 `lunar_last_day`
  （除夕=腊月最后一天）只供内置预置，创建接口不接受。
- `kind`：`birthday` / `anniversary` / `festival` / `custom`；
  `start_year`（1900–2100，可空）决定年龄文案：生日「满 X 岁」、
  纪念日「第 X 年」（农历生日按农历年计）。标题 ≤40 字。
- `advance_days` 0–30（默认 0）：occurrence 在 [今天, 今天+advance_days]
  （北京时间）内且本次未读时进 state 的 `reminders` 数组
  （`id/title/kind/occurrence_date/days_until/age_text/is_today`，
  按 days_until 升序）。`enabled=false` 不进 state。
- 边界：2/29 非闰年按 2/28；农历日超过当月天数取最后一天
  （腊月三十小月年按廿九）；闰月生日当年有该闰月在闰月过、否则按
  同名正月；`nth=5` 当月无第 5 个该星期几时该年跳过。
- 已读按 (reminder_id, occurrence_date) 记录，多设备共用；
  本次已读不再显示，下一年新 occurrence 照常。
- 内置预置 19 个（春节/元宵/端午/七夕/中秋/重阳/腊八/除夕、元旦/
  情人节/妇女节/清明/劳动节/儿童节/教师节/国庆/圣诞、母亲节/父亲节），
  代码常量定义；启用即创建带 `preset_key` 的行（唯一防重复），
  停用只置 `enabled=0` 保留已读记录。
- 农历换算 `src/lunar.js` 内置 1900–2100 编码表（由时钟页同款
  lunar-typescript 数据生成，已知日期校验），零依赖、不打外部服务。

部署注意事项（二期迁移顺序）：

- 先应用迁移 `0002_reminders.sql` 再部署新 Worker 代码：
  state 接口会查 reminders 表，表不存在时轮询会 500。
  `npm run db:migrate:remote` 会按序应用未执行的迁移。
- 回滚时旧代码不查新表，多出的表无害；不要先部署代码后补迁移。

暂停/备份/日志（三期，迁移 `0003_logs.sql`）：

- 暂停存 settings 的 `paused_until`：null=未暂停、未来 epoch=暂停到
  该时刻、2100-01-01 哨兵值=无限期。暂停期间 state 的 `messages`/
  `reminders` 为空数组并带 `paused:true`、`paused_until`，天气/设置
  照常；签名纳入暂停状态，切换/到期即时变化。预约/过期照常流转，
  恢复后未过期未读继续显示；已读接口暂停期间仍可执行。
  后台读暂停状态走 `GET /api/admin/settings` 的 `paused`/`paused_until`。
- 备份结构 `{version:1, exported_at, settings, messages,
  message_publications, message_reads, reminders, reminder_reads,
  devices}`；devices 只含 id/name/status/created_at/last_seen_at。
  导出用一个 D1 batch 取 7 张表一致快照。导出自检：超过恢复上限
  （5MB 或任一表 >10000 行）时仍可下载，但响应带
  `X-Backup-Warning` 头且日志注明警告，恢复时可能被拒绝。
  恢复先完整校验（version、字段、引用完整性、各表 ≤10000 行、
  preset_key 唯一且为已知预置），请求体上限 5MB 按 UTF-8 字节数
  判（与导出警告同口径）；不合法 400 `invalid_backup` 且不改现有
  数据；合法后一个 D1 batch 清空重写业务表（事务回滚）。
  预置行日期规则错配（旧版本改过）恢复时纠正为预置定义，响应
  `warnings` 与日志警告，不整体拒绝。预置提醒 PATCH 不许把原本
  正确的规则改错（标题/提前天数等可改）；旧错配行 PATCH 时
  自动纠正回预置定义。
  已读记录引用不存在的 device_id 时置空保留已读事实。
  管理员账号/会话/日志不动；设备写入随机不可用 token_hash，
  旧令牌失效需重新配对；配对码与天气缓存一并清空。天气抓取在途
  时城市被改（恢复/换城），旧城市结果丢弃不写回缓存（写前+写后复查，写后发现城市已变回滚删除刚写的行）。
- 操作日志 `audit_logs`：登录成功/失败、改密码、消息与提醒增删改、
  预置开关、设备配对/禁用/启用、设置变更、暂停/恢复、备份导出/
  恢复、天气抓取失败。detail 为中文简述，不含密码令牌；
  写日志失败不阻塞主流程。保留 1 年。日志接口分页下推 SQL
  （类型筛选 + 行值 cursor + LIMIT）；`login_failure` 审计按 IP
  限流（10 分钟最多 20 条，防轮换用户名刷爆），`login_attempts`
  原始记录照常保留取证。
- 每小时 cron 顺带清理：日志 >1 年、过期会话、过期配对码、
  登录尝试记录 >30 天。
- 部署顺序：先应用迁移 `0003_logs.sql` 再部署新 Worker
  （`npm run db:migrate:remote` 按序应用）。日志写入本身有容错，
  迁移未应用时主流程不受影响，但日志接口会 500，仍须先迁移。

安全约定：

- 密码 PBKDF2-SHA256（100000 次迭代、随机盐）；会话/设备令牌
  服务端只存 SHA-256 哈希；比较哈希用恒定时间。
- 会话 Cookie：HttpOnly、Secure、SameSite=Lax，7 天滑动过期。
- CSRF：Cookie 鉴权的写操作必须带 `X-Requested-With` 自定义头；
  login/bootstrap 校验 Origin 同源。
- CORS：设备接口只允许环境变量 `ALLOWED_ORIGIN` 配置的 Origin（无默认值，未配置不放行跨域），
  在 `wrangler.toml` 的 `ALLOWED_ORIGIN` 修改。
- 时钟页服务器地址运行时配置（仓库不写死）：构建环境变量
  `VITE_DEVICE_API_BASE` > 设备 localStorage > URL 参数
  `?api=https://clock.example.com`（访问时存入 localStorage）；
  都没有时在 iPad 上点角落「未配对」先输入地址再配对，
  已配对设备升级后角落提示「需设置服务器地址」，输入一次即可、令牌不丢。
- 配对令牌在设备领取时才生成，明文不落库、只下发一次。
