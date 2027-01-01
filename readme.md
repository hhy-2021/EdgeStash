# EdgeStash | 一款支持断点续传、密码分享和在线预览的 Cloudflare R2 云盘

**EdgeStash** 是一款可以部署到自己 Cloudflare 账号里的私有云盘，适合个人和小团队使用。

把文件拖进网页，就能看到上传速度和剩余时间。分享给朋友时，可以设个密码、选好有效期。对方在手机上打开链接，点一下「预览」就能看文档和图片，无需注册账号。

**2.1 版支持多线程上传下载、断点续传和文件直链。** 你还可以给 AI Agent 单独发一把 API 密钥，让它上传资料、下载文件或创建分享链接。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/hhy-2021/EdgeStash)

**第一次部署？** 先[开通 R2](https://developers.cloudflare.com/r2/get-started/)，再点上方按钮。无需手动 Fork，也不用在电脑上安装开发工具。

> [!IMPORTANT]
> 已有 EdgeStash 云盘的朋友，请看 [旧版升级指南](docs/deploy.md#从旧版升级)。上方按钮用于新建云盘。原来的 `R2_BUCKET`、`KV_STORE`、`ADMIN_PASSWORD` 三个名称都保留了。

## 🛸 预览

| 文件管理与传输进度 | 并发上传与下载设置 |
| :---: | :---: |
| [![传输面板显示进度、速度和剩余时间](docs/transfer.png)](docs/transfer.png) | [![分别选择上传与下载的并发路数](docs/settings.png)](docs/settings.png) |
| **带密码的文件分享** | **收件人在线预览 Markdown** |
| [![分享页提供预览和下载按钮](docs/share.png)](docs/share.png) | [![在分享页直接阅读厦门周末散步计划](docs/preview.png)](docs/preview.png) |

[登录页](docs/login.png) · [文件列表](docs/files.png) · [手机网格视图](docs/mobile.png) · [第一版演示视频](https://www.bilibili.com/video/BV1s2FPzqEdA/)（视频里的单文件部署步骤仅适用于旧版）

## ✨ 核心特性

- **⚡ 多线程上传下载**
  - 大文件自动分片，可分别设置上传和下载并发数，支持自动、1 路、4 路、8 路。
  - 实时显示进度、速度和预计剩余时间。遇到网络中断，可从已完成的分片继续。
- **⏳ 文件分享与直链**
  - 分享可设置密码，有效期可选 1 小时、1 天、30 天或永久。后台可查看浏览量、下载量，随时撤销链接。
  - 直链可用于图片引用、音视频播放和程序下载。任何拿到直链的人都能读取文件，需要密码时请选择普通分享。
- **🧸 在线预览**
  - 在云盘和分享页都能查看 TXT、Markdown、Word、PDF、JSON、图片及浏览器支持的音视频。
  - Word 文档在浏览器内解析。旧版 `.doc` 支持正文预览，`.docx` 的排版可能与原文略有差异。
- **👑 多用户与管理后台**
  - 管理员用密码登录，可添加或撤销用户、管理分享和 API 密钥、设置并发数。
  - 授权用户用邮箱和密码登录，可管理整个云盘的文件。只想给别人看一份文件时，发分享链接即可。
- **📁 文件管理**
  - 支持拖放和多文件上传、新建文件夹、移动、重命名和删除，手机上也能切换列表与网格视图。
- **🤖 AI Agent 接入**
  - 在「API 密钥」页面下载并配置 [Agent Skill](docs/guide.md#让-agent-操作云盘)，让 AI 按指令上传、下载和分享文件。读取、写入、分享、直链、删除五项权限可单独授权，密钥可随时撤销。

## 🚀 部署指南

### 方法一　点按钮部署，推荐给新用户

准备一个 GitHub 账号和一个已开通 R2 的 Cloudflare 账号。[R2 有免费用量，超出后按量计费](https://developers.cloudflare.com/r2/pricing/)。

1. 点击页首的 **Deploy to Cloudflare**，登录 Cloudflare，按提示授权 GitHub。Cloudflare 会在你的账号下创建一份项目副本。
2. 确认仓库、Worker 和存储资源的名称。将 `ADMIN_PASSWORD` 的示例值换成自己的管理员密码，建议使用密码管理器生成并保存。
3. 点击 **Deploy**。Cloudflare 会创建并绑定所需资源，一起发布网页和 Worker。[官方部署按钮说明](https://developers.cloudflare.com/workers/platform/deploy-buttons/)
4. 打开生成的 `workers.dev` 地址，选择「管理员」，用刚刚设置的密码登录。试着上传一份 TXT，点「分享」，再用手机打开链接预览。

| 配置 | 变量名 | 用途 |
| :--- | :--- | :--- |
| 管理员密码 | `ADMIN_PASSWORD` | 你自己设置的云盘登录密码，请勿填写 Cloudflare API Token |
| R2 存储桶 | `R2_BUCKET` | 保存文件，保持私有即可 |
| KV 命名空间 | `KV_STORE` | 用于导入旧版用户、分享和统计，新用户使用空的命名空间 |
| Durable Object | `DRIVE` | 自动创建，保存新版用户、分享、密钥摘要和设置，无需手动建表 |

### 方法二　下载源码，在电脑上部署

不想连接 GitHub？先安装 [Node.js 24](https://nodejs.org/)，下载并解压完整源码，确认 Cloudflare 账号已开通 R2。

- **Windows**　双击根目录的 [一键部署.cmd](./一键部署.cmd)。
- **macOS / Linux**　在项目根目录打开终端，依次运行以下命令。

```sh
npm ci
npm run setup
```

按提示登录 Cloudflare 并设置管理员密码。**保留自动生成的 `wrangler.quick.jsonc`**，下次在原目录再次运行就能更新同一套云盘。

想自己 Fork 后自动部署、绑定域名或迁移旧版？请看 [完整部署指南](docs/deploy.md)。

## 📚 API 接口参考

在「管理后台 → API 密钥」中给 Agent 创建密钥。密钥只显示一次，请保存在密钥管理器中。私有接口使用请求头 `Authorization: Bearer <你的密钥>`。

| 方法 | 接口 | 用途 |
| :--- | :--- | :--- |
| GET | `/api/v1/files` | 列出目录中的文件 |
| PUT | `/api/v1/files?path=…` | 上传文件 |
| GET | `/api/v1/download?path=…` | 下载文件，支持分段读取 |
| POST | `/api/v1/shares` | 创建分享链接，可设置密码和期限 |
| POST | `/api/v1/direct` | 获取文件直链 |
| DELETE | `/api/v1/files?path=…&kind=file` | 删除指定文件，无回收站 |

[Agent 接入指南与调用示例](docs/API.md) · [OpenAPI 3.1 定义](public/openapi.json)

## 💡 常见问题

**单个文件只能上传 200 MB 吗？**

网页上传超过 16 MiB 的文件时会自动分片。例如 200 MiB 的文件会分成 25 片，每片 8 MiB。Agent 上传大文件也可以使用[分片接口](docs/API.md#用-python-分片上传并创建带密码的分享)。

**刷新页面以后怎么续传？**

用同一浏览器打开原来的云盘，在「传输列表」里选择原文件继续上传。下载任务直接点「继续」，密码分享需要重新输入密码。小文件和未传完的单个分片会从头传。清除站点数据会丢失本机进度。[查看续传条件与存储限制](docs/guide.md#大文件与断点续传)

**还需要单独部署前端吗？**

网页通过 Workers Static Assets 随 Worker 一起发布，一个域名就能打开云盘、访问 API 和分享文件。[本地开发与测试](docs/guide.md#本地开发与验收)

## 📜 开源协议

本项目采用 [MIT License](LICENSE) 开源。欢迎使用、修改和分发，请保留原始版权和许可声明。

---

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=hhy-2021/EdgeStash&type=date&legend=top-left)](https://www.star-history.com/#hhy-2021/EdgeStash&type=date&legend=top-left)
