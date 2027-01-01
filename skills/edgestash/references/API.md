# EdgeStash 命令和 API 对照

命令由 `scripts/edgestash.py` 执行。私有接口以 `EDGESTASH_BASE_URL` 为基址。脚本使用 Bearer 认证，不跟随重定向。本机测试允许 `http://127.0.0.1:8787/api/v1`。

| 命令 | 权限 | 接口和行为 |
| --- | --- | --- |
| `session` | 有效密钥 | `GET /session`，检查 `role` 和 `scopes` |
| `list [目录]` | read | `GET /files`，省略目录表示根目录，自动获取所有分页 |
| `mkdir 目录` | write | `POST /folders`，可创建空目录 |
| `upload 本地文件 [--folder 目录]` | write | `PUT /files`，保留原文件名。超过 16 MiB 时用 `/uploads` 分片上传再合并 |
| `download 云端路径 本地文件` | read | `GET /download`，本地父目录须存在，目标文件须不存在 |
| `share 云端路径` 或 `upload … --share` | share | `POST /shares`，可加 `--password-env SHARE_PASSWORD` |
| `direct 云端路径` 或 `upload … --direct` | direct | `POST /direct`，持有链接即可访问 |
| `delete 云端路径 --confirm` | delete | `DELETE /files?kind=file`，不递归删除文件夹 |

组合命令需要各步相应的权限。已知路径时生成链接无需读取权限。权限覆盖整个云盘。云端路径中不能包含反斜线、空段、`.`、`..` 或 `.folder`。包含空格的路径应作为单个参数传入。

## 核验

- 上传成功时脚本核对返回的 `path` 和 `size`（字节）。如要验证内容且有读取权限，可下载到新的临时文件，比较两份文件的 SHA-256。
- `expires` 是 Unix 毫秒时间戳，`null` 表示永久。链接绑定文件版本，文件移动、改名、替换或删除后，原链接不能再读取文件。
- 验证访客访问时不带密钥。对直链发 `HEAD`，对无密码分享发 `HEAD /shares/{id}/download`，核对状态码和长度。只打开分享页无法确认文件可读。两个链接各有独立 ID。

## 失败处理

脚本成功时将 JSON 写到标准输出，失败时以非零状态退出并将 JSON 写到标准错误。上传后依次创建请求的分享页和直链，失败即停。错误中若有 `uploaded: true`，文件已保存，先查看已有链接，只补做尚未成功的步骤。

- `401` 或 `403` 时用 `session` 核对身份和权限。向用户说明缺少的权限，无需索要管理员密码。
- `404` 或 `410` 时核对文件路径、链接有效期和版本。`409` 时检查重名或并发写入。
- 传输中断或超时后，先查目录或「分享管理」确认结果，避免重复写入。脚本会尝试取消失败的分片上传，不保留断点。
