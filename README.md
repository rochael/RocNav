# RocNav

轻量级私人导航与链接管理应用，Go (Gin + GORM + SQLite) 后端，React + Tailwind 前端，前端资源内嵌生成单一可执行文件，支持 TOTP 密码登录与 GitHub OAuth、链接拖拽排序、搜索与点击统计。

## 特性
- 账号体系：邮箱+密码+TOTP，GitHub OAuth 可选。
- 链接管理：分类/排序/公开私有、图标自动猜测、备注、点击统计。
- 交互：拖拽排序（分类/链接）、搜索筛选、Admin 页编辑/删除/创建。
- 部署：前端打包并通过 Go `embed` 内嵌，单文件运行；`VERSION` 注入版本信息，支持 `-ldflags` 覆盖。

## 快速开始
```bash
# 安装前端依赖并打包（首次需要）
cd web/frontend && npm install && npm run build

# 回到项目根目录，构建本机二进制
cd ../.. && make build           # 输出 bin/rocnav
# 或交叉编译 Linux amd64 静态版（需 musl 工具链）
make build-linux                 # 输出 bin/rocnav-linux

# 运行（可选覆盖监听地址）
./bin/rocnav --addr :8080
```

## 登录安全和 TOTP

- 新注册的账号请立即扫码保存密钥。个人信息页只显示绑定状态。使用初始化管理员账号时，请在「个人信息」选择「启用 TOTP」。
- 更换认证器时，依次选择「个人信息」和「重置 TOTP」，输入当前密码及原认证器的新验证码。保留原绑定，扫描新二维码，在 10 分钟内输入新验证码确认。确认前原密钥仍有效。仅使用第三方登录的账号不使用本地 TOTP。
- 密码登录、改密和重置共用验证码使用记录。仅接受当前 30 秒的验证码，每个验证码只能使用一次。刚登录时请等下一组数字再操作，确保手机与服务器时间同步。
- 每个 IP 每分钟最多发起 30 次密码登录。同一账号在 15 分钟内连续失败 5 次会锁定 15 分钟。触发限制后返回 HTTP 429 和 `Retry-After`。限速记录和待确认绑定仅保存在当前进程，重启后清空。已使用的验证码记录保存在 SQLite。

### 升级及凭据泄露处置

升级前确认能使用原认证器，备份数据库。启动新版时自动迁移数据库，旧版签发的会话全部失效。改密和确认新 TOTP 后仅当前操作会获得新会话，其他设备需要重新登录。

若怀疑账号失陷，先限制站点及 API 的公网访问，保留访问日志和数据库快照。使用新的私密 `JWT_SECRET` 启动修复版，在受控环境中更改受影响账号的密码、重置 TOTP，核对管理员列表、权限和第三方绑定，再恢复访问。单独升级不会自动更换已泄露的密码或 TOTP 密钥。`ADMIN_PASSWORD` 只用于创建初始账号，修改该变量不会更改已有账号的密码。

## 环境变量（可选）
- `ADDR`（默认`:8080`）：HTTP 监听地址。
- `TRUSTED_PROXIES` 以逗号分隔的可信反向代理 IP 或 CIDR。默认按直连地址限速，同一代理后的用户共享额度。仅当代理正确写入 `X-Forwarded-For` 时才将其加入信任列表。
- `SQLITE_PATH`（默认`data/nav.db`）：SQLite 数据文件路径。
- `JWT_SECRET` / `JWT_ISSUER` / `JWT_TTL`：JWT 配置。生产环境使用独立随机密钥，可通过 `openssl rand -hex 32` 生成。未配置或沿用公开示例值时，服务会在每次启动时生成临时密钥。
- `COOKIE_DOMAIN` / `COOKIE_SECURE`：Cookie 域与安全标记。
- `FRONTEND_ORIGIN`（默认`http://localhost:5173`）：开发时 CORS 允许源。
- GitHub OAuth：`GITHUB_CLIENT_ID`、`GITHUB_CLIENT_SECRET`、`GITHUB_REDIRECT`。
- Google OAuth：`GOOGLE_CLIENT_ID`、`GOOGLE_CLIENT_SECRET`、`GOOGLE_REDIRECT`。
- 管理员种子：`ADMIN_EMAIL`、`ADMIN_PASSWORD`。

## 版本号
- 根目录 `VERSION` 文件存储默认版本；构建时通过 `-ldflags "-X github.com/rochael/RocNav/internal/version.buildVersion=1.2.3"` 可覆盖。

## 开发提示
- 前端开发：`cd web/frontend && npm run dev`（默认走 Vite 代理 `/api`）。
- 后端仅需 Go 工具链；首次运行会自动迁移数据库并种子管理员（如提供）。
