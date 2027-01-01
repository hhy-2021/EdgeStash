# EdgeStash 使用与开发指南

[返回首页](../readme.md) · [部署与升级](deploy.md) · [Agent API](API.md)

## 日常使用

| 操作 | 用法 |
| --- | --- |
| 文件管理 | 支持拖放、多选上传、面包屑、列表与网格、重命名、移动和删除。目录分页读取，排序和搜索作用于已加载的项目。重名上传会被拒绝 |
| 传输列表 | 显示进度、当前并发路数、速度和预计剩余时间。暂停可保留已完成分片，取消会清除任务进度。清除已结束记录只清理已完成或已取消的任务 |
| 传输设置 | 管理员可分别设定全站网页的上传和下载并发上限。默认为自动，也可选 1、4 或 8 路。其他已打开的页面刷新后生效 |
| 预览 | 浏览器内打开 TXT、Markdown、DOC、DOCX、PDF、JSON、图片、音频和视频。Word 97–2003 的 DOC 文件仅预览正文，DOCX 排版可能与 Word 有差异。媒体和 PDF 支持取决于浏览器 |
| 分享页 | 分享可设密码和期限，期限可选 1 小时、1 天、30 天或永久。访客无需云盘账号，可点「下载文件」旁的「预览」直接阅读，受保护的文件须先输入分享密码。预览不计入下载量 |
| 直链 | 选择链接图标，或手机上的「更多操作 → 获取直链」。访问 `/d/随机ID` 直接返回文件。任何持有人都能读取，适合程序下载、图片引用和媒体播放 |
| 分享管理 | 管理员可复制或撤销链接。浏览按分享详情请求计数，下载按成功开始的完整响应或从第 0 字节开始的分段请求计数。中途取消仍可能计数。撤销链接不会抹去累计统计 |
| 用户管理 | 管理员用密码登录。授权用户可操作和分享整个云盘中的文件，无法使用管理后台。撤销授权会使该用户已有会话失效 |

链接绑定文件路径和版本。改名、移动、删除或替换后，需要重新分享。文件删除没有回收站。撤销用户或密钥时，如果还想停用其创建的链接，需在分享管理中单独撤销。

### 让 Agent 操作云盘

支持本地技能、能运行 Python 3.10 或更高版本的 Agent 可以使用 [EdgeStash Skill](../skills/edgestash/SKILL.md)。脚本只用 Python 标准库。

1. 在「管理后台 → API 密钥」的 Agent Skill 区域，选择 [GitHub 下载](https://raw.githubusercontent.com/hhy-2021/EdgeStash/main/public/edgestash-skill.zip) 或[镜像站下载](https://gh-proxy.org/https://raw.githubusercontent.com/hhy-2021/EdgeStash/main/public/edgestash-skill.zip)。两个入口都指向主分支的 ZIP 文件，国内镜像由第三方 GH-Proxy 提供。
2. 解压后，把整个 `edgestash` 目录放进 Agent 的技能目录。例如，安装到 Codex 个人技能目录后，应能找到 `~/.codex/skills/edgestash/SKILL.md`。
3. 在同一页面点击「创建密钥」，选择有效期和所需权限。默认勾选读取和写入。完整密钥只显示一次，请存入密钥管理器。
4. 在 Agent 运行环境中设置 `EDGESTASH_BASE_URL` 为页面显示的完整 API 地址（含 `/api/v1`），通过密钥管理器注入 `EDGESTASH_KEY`。不要将密钥写入聊天、技能文件或命令行。
5. 重新加载 Agent，询问“我的 EdgeStash 密钥有哪些权限？”确认能连接后，试试下面的指令。

| 对 Agent 说 | 所需权限 |
| --- | --- |
| 把海报.png 上传到 EdgeStash 的「活动」文件夹，给我分享链接和直链。 | 写入、分享、直链 |
| 列出 EdgeStash 的「活动」文件夹，下载其中的海报.png。 | 读取 |
| 为 EdgeStash 中的「活动/海报.png」创建一小时有效的分享链接。 | 分享 |

权限覆盖整个云盘。即使未勾选读取，Agent 也能凭分享或直链权限公开已知路径的文件。直链无需密码，链接默认一天后过期。技能脚本只允许明确指定单个文件进行删除。直接调用 API 删除文件夹会递归删除其中的内容。

其他工具可导入 `https://你的域名/openapi.json`，或参考 [PowerShell、curl、Python 示例](API.md)。私有请求通过 `Authorization: Bearer es_…` 认证。

## 前端如何部署

[页面入口](../index.html)、[网页组件和样式](../web/) 与 [Worker API](../worker/) 分开维护。Vite 将网页打包到 `dist/`，Wrangler 将静态文件随 Worker 一起发布。图片、字体和预览依赖均由本站提供。

| 请求 | 处理方 |
| --- | --- |
| `/`、`/s/…`、`/assets/…`、`/openapi.json`、`/edgestash-skill.zip` | Cloudflare Workers Static Assets |
| `/api/*` | Worker 验证身份或分享权限并处理业务 |
| `/d/*` | Worker 校验直链、有效期及 R2 版本，流式返回文件 |

无需另外开 Pages 项目或搭建前端服务器，也无需将 HTML 拼进 Worker。[静态资源](https://developers.cloudflare.com/workers/static-assets/) · [Worker 路由优先级](https://developers.cloudflare.com/workers/static-assets/routing/worker-script/)

## 大文件与断点续传

浏览器在同一页面同时处理最多 3 个文件。每个方向的所有文件共用并发上限。自动模式通常从 4 路开始，会考虑节省流量模式、网络、设备内存和失败重试，最高 8 路。并发可能增加请求次数，速度受设备和线路影响。

| 方向 | 并行分片条件 | 重新打开页面后 |
| --- | --- | --- |
| 上传 | 超过 16 MiB，通常每片 8 MiB | 在原账号的传输列表中点「选择原文件」，也可在原目录再次上传同名文件。重新选择后会核对大小和已上传分片的 SHA-256，再补齐缺失分片 |
| 下载 | 超过 8 MiB，每片 8 MiB | 回到同一云盘账号或同一分享页，点击「继续」。密码分享需重新输入密码，大文件可能需要再次选保存位置。每次续传校验 R2 版本，避免拼接新旧内容 |

- **暂停和取消的区别**　暂停只保留已确认的分片，半片需要重传，进度条可能略微回退。小文件一次传完，中断后整文件重传。取消会删除本地续传记录并尝试中止 R2 分片上传。断网时保留页面，浏览器检测到网络恢复后会自动继续。可重试的分片错误最多额外重试 3 次。合并结果不明时先检查目录。
- **本地记录**　同一浏览器、同一站点的 IndexedDB 保存任务信息和下载分片，不保存分享密码、上传原文件或保存路径句柄。再次访问时清理超过 6 天未更新的任务。清除网站数据、无痕窗口关闭、存储空间回收或 R2 上传过期都可能使续传失效。共用设备上请在离开前取消不需要的任务。会话过期后重新登录即可查看尚有效的记录。
- **本地空间**　下载超过 64 MiB 时优先让你选保存位置，也可能使用浏览器私有临时文件。暂存分片和最终文件会分别占用空间。空间受限时未缓存的分片无法续传，界面会提示。无法使用文件保存接口和临时存储时，大文件转交浏览器下载管理器，暂停与进度由浏览器负责。
- **上传上限**　200 MiB 会拆成 25 片。网页按文件大小选择 8–90 MiB，最多 10,000 片，理论上限约 878.9 GiB。单次请求还受账号配置限制。Agent 大文件请调用分片接口。[R2 限制](https://developers.cloudflare.com/r2/platform/limits/) · [Workers 限制](https://developers.cloudflare.com/workers/platform/limits/)

### 分享下载加速

在 Worker 的 HTTPS 自定义域名或路由上，无密码分享和直链累计下载 2 次后，后续符合条件的 GET 会尝试写入当前边缘节点的缓存。缓存对象为不超过 8 MiB 的完整文件或按 8 MiB 对齐的下载分片（含尾片），最长保留 10 分钟，可通过响应头 `X-Edge-Cache` 的 `MISS` 或 `HIT` 检查。每次读取仍然核对链接、期限和 R2 版本。密码分享、私人下载和预览不进入此缓存。

本地和 `*.workers.dev` 直接从 R2 读取，分片和续传照常工作。无需开放 R2 桶，也不要给整个下载接口配置绕过 Worker 的公开缓存。[Cloudflare Cache API 说明](https://developers.cloudflare.com/r2/examples/cache-api/)

## 其他运行限制
- 文本和 JSON 预览限 2 MiB，Markdown 限 1 MiB，DOC 和 DOCX 原文件限 12 MiB，DOCX 解包总量限 32 MiB。受文档自身密码保护的 Word 文件和超限文档请下载后用本地软件打开。预览在浏览器内处理，文件不会发送到第三方文档服务。
- 每个目录页最多读取 200 个 R2 条目。R2 路径移动会复制并验证目标再删除源，移动期间会暂停其他写入。大目录操作可能超出套餐的子请求配额或写入锁时限，请分批处理。批量操作中断后先核对两个目录中实际保留的文件。[Workers 限制](https://developers.cloudflare.com/workers/platform/limits/)
- KV 对同一键的写入有频率限制。新版用 SQLite 事务维护链接和累计计数，避免多人访问时彼此覆盖。一次部署共用一个元数据对象，适用于个人和小团队。实际带宽和负载上限取决于部署环境。[KV 限制](https://developers.cloudflare.com/kv/platform/limits/)

## 本地开发与验收

```sh
npm ci
```

将 `.dev.vars.example` 复制为 `.dev.vars` 并设置本地专用的 `ADMIN_PASSWORD`。运行 `npm run dev`，访问 <http://127.0.0.1:8787>。本地 R2、KV 和 Durable Object 由 Wrangler 模拟，无需线上凭证。修改前端后在另一个终端执行 `npm run build`，刷新网页即可。

```sh
npm run check
npm test
npx playwright install chromium
npm run test:browser
npm run dry-run
```

如果已有 Chrome，在 PowerShell 中设置 `$env:BROWSER_CHANNEL='chrome'` 可直接用 Chrome 运行浏览器测试，跳过安装 Chromium。测试使用独立的模拟资源，验证旧数据导入、权限撤销、并发统计、目录操作、限速进度条、断网重连、刷新续传、分享下载和缓存。额外设置 `$env:EDGE_LARGE_TEST='1'` 可运行 256 MiB 大文件上传下载及 SHA-256 比对。

修改 `skills/edgestash/` 后，运行 `npm run pack:skill` 更新 `public/edgestash-skill.zip`，将源码和 ZIP 一起提交。`npm test` 会检查下载包和源码是否一致。检测到 Python 3.10 或更高版本时，还会使用本地模拟云盘测试技能脚本。
