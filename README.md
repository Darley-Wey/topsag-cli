# topsag

使用 Go 编写的 TopSAG（天融信堡垒机）非官方命令行工具。

通过独立的 `topsag` 命令登录堡垒机、查询资产、进入 SSH 或执行单次远程命令。

## 安装与构建

发布包按 macOS、Linux、Windows 以及 arm64、amd64 分别构建。下载对应平台的压缩包并校验 `checksums.txt`，解压后将 `topsag`（Windows 为 `topsag.exe`）放入已有的 PATH 目录。

从源码构建需要 Go 1.26 或更新版本：

```sh
make build
./dist/topsag --help
./install.sh                 # 安装到 ~/.local/bin/topsag
```

也可安装已有二进制：

```sh
TOPSAG_BIN_DIR=/path/to/bin ./install.sh /path/to/topsag
```

安装程序不会自动编辑 PATH。可以直接使用二进制的完整路径。

## 使用

```sh
topsag login
topsag assets
topsag assets --json
topsag ssh web
topsag ssh ops@192.0.2.10
topsag ssh -l ops 192.0.2.10
topsag ssh web 'hostname; uptime'
topsag ssh web ls -la
topsag ssh web 'exit 23'
echo $?                     # 23
topsag exec web -- 'hostname; uptime'
topsag scp ./app.tar.gz web:/tmp/
topsag scp web:/var/log/app.log ./
topsag scp -r ./dist web:/opt/app
topsag logout
```

`assets` 的 `ID` 使用堡垒机返回的原始 `_id`。`NAME` 只显示原始 `assetName` 第一个 `-` 后面的语义名称，例如 `192e0e2e10-dev-project-ragflow` 显示为 `dev-project-ragflow`。

```sh
topsag ssh dev-project-ragflow
topsag ssh 192.0.2.10
topsag ssh dev-project-ragflow uptime
```

`TARGET` 支持配置别名、原始 `_id`、精确语义名称、IP，也兼容完整 `assetName`。配置别名优先；原始 `_id` 优先于语义名称。名称/IP 匹配多个资产时拒绝连接，并列出候选项，可用完整资产名称或原始 `_id` 区分。多个授权 SSH 账号时，使用 `ACCOUNT@TARGET` 或 `-l` / `--account` 指定账号。

`assets --json` 中 `id` / `name` 与表格一致，另外保留 `asset_name` 供排查完整名称；兼容字段 `raw_id` 与 `id` 相同。没有 `-`，或分隔符两侧为空的名称保持原样。名称缩短只影响显示和目标选择，发送给堡垒机的资产 ID、名称仍使用原值。

`topsag ssh` 采用 OpenSSH `ssh` 风格的参数解析：`topsag ssh [选项] [ACCOUNT@]TARGET [COMMAND [ARG...]]`。自身选项（如 `-l`/`--account`、`-p`/`--ssh-port`、`-t`/`--tty`、`-T`/`--no-tty`、`--accept-new`、`--timeout`）写在 `TARGET` 之前；`TARGET` 之后的参数不再按选项解析，无需 `--`，会按空格拼接后交给远端 shell 执行。需要严格以单个引号字符串传入且允许选项后置时，继续使用兼容子命令 `topsag exec TARGET -- 'COMMAND'`。CLI 不会重新转义命令，也不自动重试已经发出的命令。执行远程命令时不会向终端输出会话过期重登、验证码自动刷新等客户端状态提示（仍会记录到诊断日志），保证输出只包含远端内容；这类提示仅在 `assets`、`login` 等 CLI 自身命令中写入 stderr。

```sh
topsag ssh web 'printf "%s\n" "$HOME"'
topsag ssh -T web 'cat /etc/hosts' > hosts.txt
topsag exec web --no-tty -- 'cat /etc/hosts' > hosts.txt
```

交互 SSH 支持终端原始模式、Ctrl-C 转发、窗口大小变化以及退出时恢复本地终端。连接期间同时维持 TopSAG 网页令牌心跳和 SSH 保活，连接结束后停止心跳。

### PTY 与单次命令

部分 TopSAG 部署的非 TTY 会话在输出约 8 KB 后会断开，旧实现已有此兼容处理。因此 `ssh` 远程命令和 `exec` 默认申请远端 PTY，也可显式使用 `-t` / `--tty`。

PTY 会影响换行、颜色和缓冲方式，远端通常会合并 stdout/stderr。传输二进制或需要分别重定向 stdout/stderr 时使用 `-T` / `--no-tty`，并先确认当前堡垒机支持大输出。PTY 被拒绝时直接报错，不静默降级。

远端正常退出时返回其退出码；SSH 传输失败或没有收到退出状态时返回 255，命令是否完成可能未知；取消返回 130，其他本地错误返回 1。收到失败后请先确认远端执行结果，再决定是否重试有副作用的命令。

### 文件传输（`scp`）

`topsag scp` 采用类似现代 OpenSSH `scp` 的命令行语法，底层通过堡垒机平行的 `SFTP` 入口和 SFTP subsystem 传输文件，不受非 TTY 8 KB 断连限制，支持大文件与目录递归：

```sh
topsag scp ./local.txt dev-project-ragflow:/tmp/
topsag scp dev-project-ragflow:~/remote.log ./
topsag scp -r ./dist dev-project-ragflow:/opt/app
topsag scp -q -P 2222 --account ops ./pkg.tar.gz web:/tmp/
```

- 默认选择目标资产的 `SFTP` 授权账号（可用 `--protocol SSH` 在资产未单独配置 `SFTP` 入口时指定 `SSH` 协议入口）。
- `-r` / `--recursive` 递归复制目录；`-q` / `--quiet` 静默进度输出（进度始终输出到 stderr，不污染 stdout）；`-P` / `--ssh-port` 指定堡垒机端口（默认 `ssh_port` 配置或 `2222`）。
- 递归上传拒绝符号链接，新建远端目录在发布前应用来源目录的权限。当新目录缺少所有者写权限、允许组或其他用户访问，且缺少受保护的暂存父目录时，上传会提前报错。递归下载拒绝目标树中的符号链接。新下载文件在 Unix 上仅当前用户可读写，在 Windows 上使用私有 ACL。Unix 上新建的本地目录只保留来源目录的所有者权限。文件名在目标文件系统中冲突时，命令报错。
- 文件和新建的目录树先写入目标所在文件系统的临时位置，成功后再重命名发布。传入已有目录时，递归传输失败前已经发布的项目会保留。下载覆盖会保留本地文件的访问权限，Windows 上原文件还必须属于当前用户。覆盖前会重新核对目标文件。若其他进程同时修改同一文件，请改用独立的目标路径。SFTP v3 无法确保替换后保留远端文件的访问权限，上传遇到已有文件会报错。重试部分完成的递归上传时，请指定尚未发布的文件或子目录。连接中断时，无法清理的远端暂存目录以 `.topsag-` 开头。若连接在发布确认前中断，先检查目标路径再重试。
- 传输期间同样维持 TopSAG 网页令牌心跳与 SSH 保活，并复用工具独立的 `known_hosts` 主机指纹校验。

## 配置与凭据

默认读取 `~/.config/topsag-cli/config.toml`；设置 `XDG_CONFIG_HOME` 时使用其下的 `topsag-cli/config.toml`。可通过 `TOPSAG_CONFIG` 或 `--config` 指定文件。

可以直接从命令行持久化修改连接设置，不需要先登录或连通堡垒机：

```sh
topsag config path
topsag config show
topsag config get base_url
topsag config set domain bastion.example.com
topsag config set username alice
topsag config set legacy_tls true
topsag config set insecure false
topsag config set ssh_port 2222
topsag config set language zh-cn
topsag login
```

`domain`、`url` 是 `base_url` 的别名，输入域名时自动补全 `https://`，也支持 `https://域名:端口`。`config set` 校验后立即写入选定的配置文件，保留其他设置和资产别名；TOML 注释和排版可能变化。无效值不会写入。布尔值使用 `true` / `false`，SSH 端口范围为 1–65535。

普通连接命令上的 `--url`、`--legacy-tls` 等参数只影响当前调用；使用 `config set` 持久化。`config show/get` 显示文件中的设置与内置默认值。修改域名或用户名后，凭据按新 URL 和用户名独立查找，不会把原网站的密码复制到新网站。

配置缺失、域名/DNS/网络错误、HTTPS 证书错误或 TLS 握手失败时，CLI 会在错误中列出实际使用的配置文件和对应的修改命令。指定了 `--config` 或 `TOPSAG_CONFIG` 时，引导命令也会指向该文件。错误处理不会自动修改设置或关闭校验。登录被拒绝时提示检查用户名和密码，额外网页认证仍需在网页完成；SSH 端口连接失败会给出 SSH 端口引导，避免混淆网站 HTTPS 与 SSH。

例如，需要持久化旧站点的 TLS 兼容设置时：

```sh
topsag --config ./config.toml config set legacy_tls true
```

语法有效但类型错误的单个配置项可以通过 `config set` 修复；TOML 语法损坏时会提示先修复文件，并保留原文件。

```toml
base_url = "https://bastion.example.com"
username = "alice@default"
insecure = false
language = "zh-cn"
ssh_port = 2222

[[hosts]]
name = "web"
asset_name = "web-prod"
account = "ops"
```

完整示例见 [share/config.toml.example](share/config.toml.example)。`asset_id` 使用原始 `_id`，`asset_name` 支持语义名称或完整资产名；索引从零开始，`account_index` 指原始授权账号列表中的位置，列表顺序变化会改变索引含义。

`login` 验证成功后才保存配置和凭据，并保留已有资产别名。密码和会话写入操作系统凭据存储：macOS Keychain、Windows Credential Manager、Linux Secret Service（需可用的桌面密钥环和 D-Bus）。macOS 使用系统自带的 `/usr/bin/security`，无需额外安装。`logout` 同时删除该堡垒机账号在旧版 `topsag-ssh` 和 `topsag-ssh-v2` 中的本地密码与会话。`scp` 可使用已缓存的会话；需要保存凭据时先执行 `topsag login`。

没有凭据存储服务的服务器可使用 `--no-store`；此模式完全不读取或写入密钥环，密码从 `TOPSAG_PASSWORD` 或终端输入获取。不会退回明文密码文件。

```sh
# TOPSAG_PASSWORD 由当前 shell 或 CI 的秘密管理注入
topsag assets --url https://bastion.example.com --username alice --no-store
topsag --config ./config.toml assets
topsag assets --forget-session
```

### HTTPS 与 SSH 主机指纹

默认校验 HTTPS 证书。自签名部署可显式使用 `--insecure` 或配置 `insecure = true`；`--verify-tls` 覆盖配置并恢复校验。

某些旧堡垒机仅提供 Go 默认禁用的 RSA 密钥交换套件，表现为 `tls: handshake failure`。确认需要兼容后，可使用 `--legacy-tls` 或配置 `legacy_tls = true`，额外启用 RSA/AES-GCM 套件。此选项仍要求 TLS 1.2 或更新版本，也不会关闭证书校验；RSA 密钥交换不具备前向保密性。该开关与 `--insecure` 分别控制套件兼容和证书校验。

SSH 指纹独立保存在配置文件同目录下的 `known_hosts`，可用 `--known-hosts` 指定路径。首次交互连接会显示指纹并询问是否信任；非交互连接遇到未知指纹时退出。确认服务器身份后可使用 `--accept-new` 接受新主机；已保存的指纹发生变化时仍然拒绝连接。使用默认配置目录升级时，新版对尚未保存的主机继续核对旧版 `topsag-ssh/known_hosts` 中的指纹。设置了旧版 `TOPSAG_SSH_CONFIG` 的调用会继续核对该旧配置旁的指纹。迁移其他自定义配置目录时，可通过 `--known-hosts` 指向原文件。

```sh
topsag ssh --accept-new web
topsag ssh --timeout 15s web uptime
topsag ssh -p 2222 web
```

## 诊断日志

内置基于 Go 标准库 `log/slog` 的结构化诊断日志，

默认行为为 **`warn` 级别静默落盘**（不输出到 `stderr`），按天分文件（`topsag-YYYY-MM-DD.log`，Unix 权限 `0600`，Windows 使用私有 ACL）并自动清理超过 7 天的过期日志；采用延迟建文件策略，正常成功执行不会产生空日志文件。若现有日志文件允许其他账户访问，日志写入会提示权限错误。

默认日志目录遵循各平台规范：

- macOS：`~/Library/Logs/topsag-cli/`
- Linux / Unix：`$XDG_STATE_HOME/topsag-cli/`（未设置时回退 `~/.local/state/topsag-cli/`）
- Windows：`%LOCALAPPDATA%\topsag-cli\logs\`

配置优先级为 **CLI 参数 > 环境变量 > `config.toml`**：

- CLI 参数：`--log-level`（`debug`/`info`/`warn`/`error`/`off`）、`--log-format`（`text`/`json`）、`--log-file`（显式指定单次日志文件）、`--log-stderr`（同步输出到 `stderr`）
- 环境变量：`TOPSAG_LOG_LEVEL`、`TOPSAG_LOG_FORMAT`、`TOPSAG_LOG_DIR`、`TOPSAG_LOG_FILE`、`TOPSAG_LOG_MAX_DAYS`、`TOPSAG_LOG_STDERR`
- 持久化配置：`topsag config set log_level|log_format|log_dir|log_max_days <值>`（`log_max_days` 范围为 `0–365`，`0` 表示禁用自动清理；`log_dir` 设为空串恢复系统默认目录）

交互式 `topsag ssh` 进入原始终端模式（raw TTY）时会自动暂停向 `stderr` 输出日志（同时继续完整写入日志文件），防止心跳日志破坏终端画面。

常用排障与日志查看命令：

```sh
topsag logs path                         # 输出今日日志文件路径（加 --dir 输出目录）
topsag logs show -n 100                  # 查看最近 100 行日志（支持 --all、--date YYYY-MM-DD）
topsag logs tail                         # 实时追踪今日日志（Ctrl-C 退出；--no-follow 仅输出末尾行）
topsag logs clear                        # 清理受管的按天日志文件（支持 --before-days N）
topsag --log-level debug --log-stderr assets
topsag --log-level debug --log-format json --log-file ./debug.log exec web -- 'uptime'
```

传输或服务端返回的错误正文只显示在命令错误输出中，持久化日志和日志镜像仅保留固定的错误类别。

## 开发与发布

```sh
make test                   # 本地 HTTP/SSH 集成测试及 race 检查
make check                  # go vet 和格式检查
make release VERSION=v2.0.0 # 六个平台架构的发布包与 SHA-256 校验文件
```

GitHub Actions 在 macOS、Linux 和 Windows 上运行测试。推送 `v*` 版本标签会执行测试、构建六份发布包并创建 GitHub Release；普通构建和安装不会发布任何内容。

编译通过不等于所有 TopSAG 版本均已验证。实际部署仍需验证其 SSH 算法、认证策略及 PTY 行为；本工具使用 Go SSH 库的默认算法集。
