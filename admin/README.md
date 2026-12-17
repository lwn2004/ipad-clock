# ipad-clock admin（后台管理界面）

Vue 3 + Vite，手写 CSS，移动优先。构建产物由 Cloudflare Worker
静态资源托管，与 API 同源（打开部署域名根路径即后台）。仓库不写死个人域名：消息预览的时钟页地址在后台「设置」里填写（存浏览器 localStorage），未填时用模拟预览兜底。

## 开发与构建

```bash
cd admin
npm install
npm test        # 北京时间工具函数测试
npm run dev     # 本地开发，/api 代理到 localhost:8787（wrangler dev）
npm run build   # 产物输出到 admin/dist（已 gitignore）
```

部署：先 `npm run build`，再在 `server/` 执行 `npx wrangler deploy`，
wrangler 会按 `server/wrangler.toml` 的 `[assets]` 配置自动上传
`admin/dist`。路由用 hash 路由（`#/messages` 等），不依赖服务端
fallback；assets 的 `not_found_handling = "single-page-application"`
作为双保险。

页面：首次设置（SETUP_TOKEN + 设管理员密码）、登录、首页
（设备在线/未读数/暂停开关/天气卡片，手动刷新入口在此）、消息
（筛选/新建/编辑/取消/重新发布/iframe 真实时钟页预览，加载前模拟预览兜底）、提醒
（内置节日启用/停用、自建提醒新建/编辑/删除，类型含公历每年/
农历每年含闰月/一次性/第几个星期几，列表显示下次日期与倒计时）、
设备（配对码认领/禁用/启用）、日志（类型筛选/分页加载更多）、
设置（时钟页地址/城市搜索选择存经纬度/备份导出与覆盖恢复/改密码/退出；城市只走搜索、不手动改名，
选城后自动刷新天气）。
所有时间输入与显示按北京时间（Asia/Shanghai）处理。
