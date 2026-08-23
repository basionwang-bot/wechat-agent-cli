# wx-cli

> 让你的微信本地数据，以可控、可搜索、可供 Agent 使用的方式留在你自己的电脑上。

`wx-cli` 是面向 macOS 与 Windows 的本地命令行工具。它读取你**有权访问**的微信本地数据，提供搜索、会话查询、跨会话时间线、媒体处理、实时监听与本地 REST API；你不需要把聊天数据库上传到云端，也不需要做一次性导出。

| 本地优先 | Agent 就绪 | 隐私边界 |
| --- | --- | --- |
| 数据库、密钥与缓存默认只在本机 | CLI、JSON、REST API、SSE 与项目内置 Skills | 从最小范围查询开始，支持隐藏联系人与群聊 |

> [!IMPORTANT]
> 仅处理你本人有权访问的微信数据。密钥、解密缓存、媒体文件和导出内容都属于敏感数据：不要提交到 Git、粘贴到聊天中，或上传给第三方服务。

## 你能用它做什么

| 场景 | 能力 |
| --- | --- |
| 找回一段对话 | 按联系人、群聊、时间范围、消息类型查询；全局关键词搜索 |
| 给 Agent 补全上下文 | 按时间取得跨会话消息时间线，或持续订阅新消息 |
| 做个人知识库与跟进 | 提取待办、承诺、线索、项目动态与客户上下文 |
| 处理聊天里的内容 | 定位一条已下载附件，解密图片、提取语音、读取视频与文件元数据 |
| 接入自己的程序 | 本机 REST API、SSE 事件流与结构化 JSON 输出 |
| 控制暴露范围 | 隐藏指定联系人、群聊、标签或群成员；默认查询自动过滤 |

```text
WeChat（本机） → wx-cli（本机） → CLI / JSON / REST API / SSE → 你选择接入的 Agent 或程序
```

这不是把微信“搬上云”的工具，而是为你自己的本机工作流提供一层可审计的数据能力。

## 支持范围

| 平台 | 架构 | 微信版本 | 密钥提取方式 |
| --- | --- | --- | --- |
| macOS | Apple Silicon（arm64） | 4.1.7.x、4.1.8.x；4.1.12.x 为实验性支持 | 默认使用临时微信影子副本与 LLDB；不修改官方 App |
| Windows | x64 | 4.1.12.x（`Weixin.exe`）；4.0.x 可回退经典扫描 | 扫描运行时 `Config.Cipher` 对象；无需调试器或重登 |

4.1.12 的候选密钥必须通过数据库首页 HMAC 校验才会保存；校验失败会安全退出，不会写入错误密钥。

> [!NOTE]
> macOS 预编译版本见 [Releases](https://github.com/basionwang-bot/wechat-agent-cli/releases/latest)。Windows 目前请从源码构建；核心链路已接入，但仍建议在你的实际微信版本与环境中先运行 `doctor` 验证。

## 快速开始

### macOS：安装并检查环境

```bash
# 从 Release 下载 macOS arm64 二进制
curl -fSL "$(curl -fsSL https://api.github.com/repos/basionwang-bot/wechat-agent-cli/releases/latest \
  | grep -o '"browser_download_url": "[^"]*macos-arm64[^"]*"' \
  | cut -d'"' -f4)" -o wx-cli.tar.gz
tar xzf wx-cli.tar.gz
mkdir -p ~/.local/bin
mv wx-cli ~/.local/bin/
chmod +x ~/.local/bin/wx-cli

# 建议在首次读取前先检查
wx-cli doctor
wx-cli status
```

从源码构建也可以：

```bash
cargo build --release
./target/release/wx-cli doctor
```

### Windows：从源码构建

Windows 需要 Rust 的 MSVC 工具链与 Visual Studio 2022 C++ 生成工具。SQLCipher 依赖 OpenSSL；安装开发版 OpenSSL 后，按你的安装路径设置变量：

```powershell
winget install Rustlang.Rustup

$env:OPENSSL_LIB_DIR = 'C:\OpenSSL-Win64\lib\VC\x64\MD'
$env:OPENSSL_INCLUDE_DIR = 'C:\OpenSSL-Win64\include'

# 语音功能默认关闭，避免 silk-rs / libclang 依赖
cargo build --release --no-default-features
.\target\release\wx-cli.exe doctor
```

`libcrypto-4-x64.dll` 需要与 `wx-cli.exe` 同目录，或位于 `PATH` 中。安装 LLVM 后，可用 `--features audio` 启用语音转 MP3/OGG。

### 第一次读取：先知道会发生什么

```bash
wx-cli key extract --timeout 120
wx-cli key list
wx-cli sessions --limit 10
```

- **macOS**：默认流程会启动一个临时、可丢弃的微信影子副本，并在完成后重新打开官方微信；仅修改缓存中的副本，不修改 `/Applications/WeChat.app`。它可能要求配置 LLDB、Python、`DevToolsSecurity` 与 `_developer` 组，先以 `wx-cli doctor` 的结果为准。
- **Windows**：`key extract` 与 `key scan` 都是只读内存扫描入口。通常同用户进程可直接读取；若 `doctor` 提示没有读取进程内存的权限，再以管理员身份运行。

## 最常用的命令

```bash
# 先定位范围
wx-cli sessions --limit 10
wx-cli contacts --search 张三

# 读与找
wx-cli query 张三 --limit 20
wx-cli query 周末爬山群 --type text
wx-cli search "合同" --limit 20
wx-cli query 张三 --since 1772600000 --until 1772700000

# 结构化结果与增量处理
wx-cli query 张三 --format json --limit 50
wx-cli query 张三 --after-sort-seq 1773421188000 --limit 20
wx-cli watch --poll --poll-ms 3000

# 导出、媒体与附件
wx-cli export 张三 -o /tmp/export --all --format json
wx-cli decode-image input.dat -d <account_data_dir> -o output.png
wx-cli attachment "项目群" --server-id <server_id>
```

| 命令 | 说明 |
| --- | --- |
| `status` / `doctor` | 查看微信、账号、缓存与环境条件 |
| `key extract` / `key list` | 提取并检查数据库密钥 |
| `sessions` / `contacts` | 查看最近会话、搜索联系人 |
| `query` / `search` | 查询单个会话、搜索所有会话 |
| `export` | 导出一个明确指定的会话 |
| `attachment` | 仅定位一条已下载附件，不复制、不批量扫描 |
| `watch` | 监听新消息；支持轮询或文件事件模式 |
| `server run` | 启动默认仅监听 `127.0.0.1:9100` 的本地 API |

所有查询命令加 `--format json` 都会返回结构化结果；JSON 写入 stdout，诊断信息写入 stderr，方便在脚本或 Agent 中消费。

## 给 Codex 与其他 Agent 使用

克隆仓库后，用 Codex 打开该目录，或从目录中启动 Codex：

```bash
git clone https://github.com/basionwang-bot/wechat-agent-cli.git
cd wechat-agent-cli
codex
```

仓库内置两项 Agent Skills，会被支持开放 Agent Skills 格式的工具自动发现：

| Skill | 用途 | 关键边界 |
| --- | --- | --- |
| `$wx-cli` | 初始化、查询、搜索、解密与订阅本机微信数据 | 首次读取前检查环境；不主动扩大查询范围 |
| `$wx-content-reader` | 读取用户明确选中的一篇公众号文章或一个已下载附件 | 读取正文或附件前单独征得同意；不批量导出聊天 |

推荐从这句开始：

> 使用 `$wx-cli` 帮我完成首次检查和初始化。先检查环境和隐私边界；涉及重启微信、修改系统权限或读取聊天内容前先征求我的确认。

要读取群内一篇公众号文章或附件时，先让 Agent 显示最小候选信息，再以标题与 `server_id` 选中一条。例如：

> 使用 `$wx-content-reader` 在“项目群”最近 7 天的消息中，找出我指定的文章或文件；先只显示候选标题和 `server_id`，等我选择后再读取。

## 本地服务与实时订阅

```bash
# 默认仅本机访问
wx-cli server run
wx-cli server status
wx-cli server stop

# 只有明确需要局域网 / 远程访问时才这样启动，并务必设置令牌
wx-cli server run --host 0.0.0.0 --token <secret>
```

可用端点包括：

```text
GET /api/v1/health
GET /api/v1/sessions
GET /api/v1/contacts
GET /api/v1/messages
GET /api/v1/timeline
GET /api/v1/search
GET /api/v1/media
GET /api/v1/events    # SSE
```

`/api/v1/timeline?since=<unix>&until=<unix>` 适合在一个明确时间段内读取跨会话消息，避免让调用方逐会话反复拉取。已启动本地服务时，`sessions`、`contacts`、`query` 与 `search` 会默认复用它；可用 `--no-server` 强制本地直查，或以 `--server-only` 强制只走服务。

## 隐私、范围与存储

### 先缩小，再读取

优先使用 `sessions --limit 10`、`contacts --search <关键词>` 或有上限的 `query` 来确认目标。除非用户明确要求，不要使用 `--all`、`--show-hidden`、批量 `export`，也不要把服务暴露到公网。

### 隐藏联系人与群聊

按账号配置隐藏规则后，查询、导出与监控默认会过滤这些内容：

```toml
[accounts."<account_id>"]
ignore_contacts = ["wxid_private", "12345@chatroom"]
ignore_tags = ["同事", "客户"]
```

配置文件位置由 `wx-cli paths` 给出。`--show-hidden` 会绕过隐藏规则，应该只在明确授权时使用；当前 `search` 不会自动套用该配置。

### 本机文件

使用 `wx-cli paths` 查看当前平台上的 config、cache、state、logs 与临时目录。`WX_CLI_HOME` 可将这些状态目录统一放到指定位置，便于测试、便携部署与隔离多个环境。

> [!CAUTION]
> 密钥、解密数据库、媒体与导出物默认只应留在本机。不要把它们提交进仓库，也不要为图省事绑定到 `0.0.0.0` 后暴露在没有访问控制的网络中。

## 媒体与附件

```bash
wx-cli decode-image input.dat -d <account_data_dir> -o output.png
wx-cli media extract-voice --media-dir <dir> <server_id> -o voice.mp3
wx-cli media decrypt-video encrypted.bin --seed <seed> -o video.mp4
wx-cli attachment "项目群" --server-id <server_id>
```

`attachment` 只接受已解析的会话和精确 `server_id`。它只返回已下载文件的本地路径与元数据，不扫描整个聊天记录，也不复制附件；如果微信尚未下载该文件，会提示你先在微信中下载。

## 开发与验证

```bash
cargo fmt --check
cargo test --workspace
cargo build --release
```

项目采用 Rust workspace：

```text
crates/
├── wx-cli/        # 命令行入口、HTTP 服务与守护进程管理
├── wx-context/    # 账号解析、缓存、可见性与联系人解析
├── wx-db/         # 联系人、会话、消息与全文检索
├── wx-decrypt/    # KDF、逐页解密与数据库验证
├── wx-keychain/   # macOS / Windows 密钥提取与本地密钥存储
├── wx-media/      # 图片、语音与视频媒体处理
├── wx-monitor/    # 实时消息监听
└── wx-paths/      # 跨平台路径与运行时目录
```

## 常见问题

### `key extract` 失败或超时

先执行 `wx-cli doctor` 与 `wx-cli status`。macOS 上按 `doctor` 的建议检查 LLDB、Python、`DevToolsSecurity` 和 `_developer` 组；Windows 上确认 `Weixin.exe` 正在运行、版本受支持、数据目录可找到，并在需要时以管理员身份重试。

### 解密后的数据库无法打开

运行 `wx-cli key list` 确认密钥已保存，再用 `wx-cli info <db>` 检查数据库状态。对于 4.1.12，HMAC 校验失败通常表示微信加密布局已变化；不要继续使用未验证的密钥。

### 如何安全地开放 HTTP API？

默认保持 `127.0.0.1`。只有确实需要其他设备访问时才加 `--host 0.0.0.0`，并且必须设置高强度 `--token`；不要将没有令牌的服务暴露到网络。

## 许可证与致谢

本项目基于 [pandorafuture/wx-cli](https://github.com/pandorafuture/wx-cli) 发展，继续按 MIT 许可证发布。原始版权与许可证声明保留在 [LICENSE](LICENSE)。
