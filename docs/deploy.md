# EdgeStash 部署与升级

[返回首页](../readme.md) · [本机快速部署](#本机快速部署) · [从旧版升级](#从旧版升级) · [手动连接 GitHub](#手动连接-github) · [常见问题](#常见问题)

第一次建云盘，优先用首页的 **Deploy to Cloudflare** 按钮。准备好 GitHub 账号和[已开通 R2 的 Cloudflare 账号](https://developers.cloudflare.com/r2/get-started/)。R2 有免费用量，超过后按实际使用计费。[R2 价格](https://developers.cloudflare.com/r2/pricing/)

## 本机快速部署

适合不想授权 GitHub 的用户。安装 [Node.js 24](https://nodejs.org/)，把源码 ZIP 解压到可写目录，确认里面有 `package.json`。

- **Windows**　双击 [一键部署.cmd](../一键部署.cmd)。首次运行会安装项目依赖。
- **macOS、Linux 或 Windows 终端**　在项目根目录依次执行以下命令。

```sh
npm ci
npm run setup
```

浏览器弹出授权页时登录 Cloudflare，选择已开通 R2 的账户。第一次使用 Workers 时，按提示开通 `workers.dev` 子域名。脚本会生成一个带随机后缀的 Worker 名称，创建并绑定私有 R2 桶、KV 和 `DRIVE`。当终端提示输入 `ADMIN_PASSWORD` 时，输入自己保存好的长随机密码。密码由 Wrangler 直接写入 Worker Secret。未设置密码期间，API 拒绝访问。

**请保留 `wrangler.quick.jsonc`**。它记录本机部署目标，已排除在 Git 之外。以后在原目录、同一账户中再次双击脚本或运行 `npm run setup` 即可更新。脚本会检查现有密码，已有 Secret 时不会再次要求输入。换电脑时把该配置复制到新版项目根目录，核对 Worker 名和资源后再运行。在新的空目录中重新初始化会创建另一套云盘。

只想检查能否打包时执行 `npm run setup -- --dry-run`。预检不会登录或开通云端资源。[Wrangler 自动创建资源](https://developers.cloudflare.com/changelog/post/2025-10-24-automatic-resource-provisioning/) · [Worker Secrets](https://developers.cloudflare.com/workers/configuration/secrets/)

## 从旧版升级

**已部署 2.x 的用户**请沿用原来的发布方式和配置文件，保持 Worker、存储桶及 `DRIVE` 命名空间不变。通过网页按钮建立的云盘，请更新部署时生成的仓库，保留该仓库里已经写入的资源标识。升级前让旧页面的传输先完成。

**从单文件 `worker.js` 版本升级**请按以下步骤操作。不要用首页的新建按钮或本机快速部署脚本来迁移。

原有三个名称保持不变。线上切换前备份原 Worker 代码与配置、KV 和重要文件，暂停旧版写入并等待 KV 变更传播完成。务必在第一次登录或打开分享页前核对资源。

| 旧版名称 | 在哪里设置 | 升级时要做什么 |
| --- | --- | --- |
| `R2_BUCKET` | `wrangler.jsonc` 的 `r2_buckets[0].bucket_name` | 填原桶名，保持私有，无需搬文件 |
| `KV_STORE` | `kv_namespaces[0].id` | 把 32 个零换成原命名空间 ID |
| `ADMIN_PASSWORD` | Worker 的变量或 Secret | 同一 Worker 可沿用原值。推荐保存为 Secret，勿写进代码 |

1. 使用 Node.js 22.19 以上版本，推荐 Node.js 24。在项目根目录执行 `npm ci` 和 `npx wrangler login`。
2. 在项目根目录复制一份 [wrangler.jsonc](../wrangler.jsonc)，命名为 `wrangler.local.jsonc`。只编辑副本，将顶层 `name` 填成原 Worker 名，再按上表填写原桶名和 KV ID。确认登录的是资源所属账户，保留原域名和路由，避免旧分享网址失效。
3. 运行 `npm run dry-run -- --config wrangler.local.jsonc` 查看打包结果与绑定。预检本身无法验证线上资源是否正确。
4. 确认后运行 `npm run deploy -- --config wrangler.local.jsonc`。前端和后端一起发布。配置已启用 `keep_vars`，以保留 Dashboard 中的变量。[Wrangler 变量规则](https://developers.cloudflare.com/workers/wrangler/configuration/#source-of-truth)
5. 重新登录，在管理后台核对旧用户、分享和统计，并抽查旧分享页与文件下载。旧登录凭据继续有效，旧会话需重新登录。

### 数据怎么迁移

- R2 沿用旧对象键。空文件夹仍以 `.folder` 标记，网页会隐藏该标记。
- 新增的 `DRIVE` 是随代码自动创建的 SQLite Durable Object，无需手工创建数据库或填写数据库 ID。它保存账号、会话、密钥摘要、链接和统计，并协调并发写入。Cloudflare 的免费套餐也支持这种存储，受使用额度限制。[Durable Objects 说明](https://developers.cloudflare.com/durable-objects/platform/pricing/)
- 第一次登录请求或打开分享时，按页读取旧 KV 的 `user:*`、`share:*`、`stats:totalViews` 和 `stats:totalDownloads`。每页至多 100 条，导入进度与记录一起提交。一次请求最多导入 20 页。若提示仍在导入，再次请求会从已保存的位置继续。旧用户和分享密码在成功验证后升级为独立盐值的 PBKDF2 摘要。
- **这是单向、一次性导入**。旧 KV 内容保留不变，后续用户、链接、撤销和计数只写入 `DRIVE`。切换 KV 绑定不会自动重新导入。请保留同一 Worker 及其 Durable Object 命名空间，避免让旧版与新版共用一个桶同时写入。回退旧版会读到旧权限和旧链接，且不会恢复已变动的 R2 文件。
- 旧版分享路径 `/s/原ID` 保留。旧记录没有 R2 版本，访问时会核对原文件大小和上传时间，已变更的文件需重新分享。新版程序接口使用 `/api/v1`，旧版自写脚本需按 [API 指南](API.md) 调整。

## 手动连接 GitHub

希望单独维护一个 Fork 并自行配置资源时，可以使用 [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/)。首页按钮已包含创建仓库和关联构建这两步，使用过按钮的用户无需重复操作。

1. Fork 或复制包含 2.x 源码的仓库。在 Cloudflare 创建私有 R2 桶和 KV 命名空间，准备好桶名与命名空间 ID。
2. 在自己的仓库中修改 `wrangler.jsonc`，填好 Worker 名、R2 桶名和 KV ID。保留 `DRIVE` 绑定和迁移配置，不要提交密码、Token 或本机配置。
3. 打开 **Workers & Pages → 创建应用程序 → GitHub**，选择自己的仓库。已有 Worker 可从 **设置 → 构建 → 连接** 进入。Worker 名称必须与配置中的 `name` 一致。
4. 根目录选仓库根目录，构建命令填 `npm run build`，部署命令填 `npx wrangler deploy`。确认部署分支后保存。
5. 在已发布的 Worker **设置 → 变量和机密** 中以 Secret 类型添加 `ADMIN_PASSWORD`，保存并部署。已有密码可沿用。之后向生产分支提交代码就会触发新构建。

## 常见问题

**部署按钮要求填写哪些值？**

确认新 Worker、仓库和存储资源的名称，替换 `ADMIN_PASSWORD` 的示例值。模板中 KV 的 32 个零只供部署向导识别，向导会在创建的副本里更新资源信息。直接执行原始模板的 `wrangler deploy` 会跳过这一步。[官方按钮说明](https://developers.cloudflare.com/workers/platform/deploy-buttons/)

**找不到 dist 目录，或访问首页时没有出现登录界面？**

确认仓库根目录有 `package.json`、`wrangler.jsonc`、`index.html`、`web/`、`public/`、`shared/` 和 `worker/`。若使用 Workers Builds，先运行 `npm run build`，再运行 `npx wrangler deploy`。只粘贴一个 JS 文件无法部署 2.x。

**提示请先设置 ADMIN_PASSWORD？**

打开 Worker 的设置，在「变量和机密」下添加或更新 `ADMIN_PASSWORD`，类型选 Secret，填入自己的密码并保存部署。仅设置构建环境变量，运行中的 Worker 无法读取这个密码。脚本部署时若中途退出，也可以在原目录重新运行。

**怎么使用自己的域名？**

进入 Worker 的 **设置 → 域和路由 → 添加 → 自定义域**，填写域名。让域名指向 Worker，保持 R2 公共访问关闭。建议绑定后再创建分享，复制出来的链接会使用当前访问的域名。[自定义域名说明](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/)
