# EdgeStash 智能体 API

要让 Agent 直接操作云盘，可在「管理后台 → API 密钥」下载 Agent Skill。按[安装与配置说明](guide.md#让-agent-操作云盘)设置 `EDGESTASH_BASE_URL` 和 `EDGESTASH_KEY` 后，脚本即可上传、下载和生成链接。[命令与权限对照](../skills/edgestash/references/API.md)

支持 OpenAPI 的 Agent 可以导入同域的 [OpenAPI 3.1 定义](../public/openapi.json)。在线地址为 `https://你的云盘域名/openapi.json`。若工具无法解析相对服务地址，把服务器地址设为 `https://你的云盘域名/api/v1`，认证选择 HTTP Bearer。

管理员在后台为每个智能体单独创建密钥，按需要勾选权限。完整密钥只显示一次。把它存入智能体的密钥管理器，通过环境变量 `EDGESTASH_KEY` 注入调用进程。泄露或停用时，在后台撤销对应的密钥。

- 接口基址为 `https://你的云盘域名/api/v1`。下文表格里的路径都相对这个基址。
- 私有请求发送 `Authorization: Bearer es_…`。使用 HTTPS，只向自己的云盘域名发送。避免把密钥放进提示词、网址、仓库或日志。
- `EDGESTASH_KEY` 和下文的 `SHARE_PASSWORD` 只在客户端使用。无需修改 Worker 的 `R2_BUCKET`、`KV_STORE` 或 `ADMIN_PASSWORD`。
- 权限覆盖整个云盘。只上传资料的智能体只需 `write`。即使没有 `read`，拥有 `share` 或 `direct` 的智能体也能为已知路径生成可读取文件的链接。仅向可信智能体开放这两项权限。
- `delete` 需要单独授权。删除文件夹会递归删除里面的内容，操作无法从云盘撤销。

## 用 curl 验证上传、下载和分享

以下示例适用于 Windows 上的 PowerShell 7.3 及以上版本和 [curl 8.3 及以上版本](https://curl.se/docs/manpage.html#--variable)。请先注入密钥，替换域名，准备一个不含敏感信息的 `sample.txt`。示例需要 `read`、`write` 和 `share`，无需删除权限。

```powershell
$base = 'https://drive.example.com/api/v1'
function Invoke-EdgeStash {
    $options = @(
        '-q', '--proto', '=https', '--fail', '--show-error', '--silent',
        '--variable', '%EDGESTASH_KEY',
        '--expand-header', 'Authorization: Bearer {{EDGESTASH_KEY}}'
    )
    curl.exe @options @args
    if ($LASTEXITCODE -ne 0) { throw "请求失败，curl 退出码 $LASTEXITCODE" }
}

# 核对当前身份和已授权权限
$session = Invoke-EdgeStash "$base/session" | ConvertFrom-Json
if ($session.role -ne 'agent') { throw '请检查密钥是否正确或已过期' }
$session.scopes

# 写入新文件，遇到重名将停止
Invoke-EdgeStash --upload-file .\sample.txt --url-query 'path=agent/sample.txt' "$base/files"

# 列目录并将文件下载到本地，保留已有的本地文件
Invoke-EdgeStash --url-query 'path=agent' "$base/files"
Invoke-EdgeStash --url-query 'path=agent/sample.txt' --no-clobber --remove-on-error --output .\received.txt "$base/download"

# 生成一个无需密码、一小时后失效的分享页
$share = Invoke-EdgeStash --json '{"path":"agent/sample.txt","expiresIn":"1h"}' "$base/shares" | ConvertFrom-Json
```

`$share.url` 是分享页地址。需要给程序直接读取文件时，可单独授予 `direct` 权限，再执行下方命令。`$direct.url` 会直接返回文件内容。得到该网址的人都能访问文件，请像保护密码一样保护它。

```powershell
$direct = Invoke-EdgeStash --json '{"path":"agent/sample.txt","expiresIn":"1h"}' "$base/direct" | ConvertFrom-Json
```

确认示例文件和链接都不再需要后，拥有 `delete` 权限的 Agent 可用以下命令清理云端样例文件。指定 `kind=file` 可以避免误删同名目录。

```powershell
Invoke-EdgeStash --request DELETE --url-query 'path=agent/sample.txt' --url-query 'kind=file' "$base/files"
```

## 文件和权限

`path` 是相对于云盘根目录的完整路径，例如 `资料/报告 #1.pdf`。查询参数用 UTF-8 编码一次，JSON 里直接写原文。用 `/` 分隔目录，不加末尾斜线。`.`、`..`、`.folder`、空路径段和反斜线不可用。文件大小单位为字节，时间戳为 Unix 毫秒。

| 方法和路径 | 密钥所需权限 | 请求和返回 |
| --- | --- | --- |
| `GET /session` | 可匿名查询 | 有效密钥返回 `{"role":"agent","scopes":[…]}`。无效密钥返回 `{"role":null}` |
| `GET /files?path=…&cursor=…` | `read` | 省略 `path` 列根目录。返回 `{items,cursor}`，每项含 `path,name,kind,size,modified`。`kind` 为 `file` 或 `folder`，文件夹的 `modified` 为 `null` |
| `GET /download?path=…` | `read` | 下载文件，可加 `Range: bytes=0-1023` 读取部分内容 |
| `GET /preview?path=…` | `read` | 对可预览格式返回内联内容。下载和预览也支持 `HEAD` 取响应头 |
| `PUT /files?path=…` | `write` | 请求体直接发送文件字节，提供 `Content-Length`。成功返回 `{path,size}`，同名不覆盖 |
| `POST /folders` | `write` | JSON `{"path":"资料"}` |
| `PATCH /files` | `read`、`write`、`delete` | JSON `{"path":"资料/a.txt","to":"归档/b.txt","kind":"file"}`。`to` 是完整新路径，同时支持移动和改名 |
| `DELETE /files?path=…&kind=file` | `delete` | 删除指定文件。递归删除目录必须明确传入 `kind=folder` |
| `POST /shares` | `share` | JSON `{path,password?,expiresIn?}`。省略密码或传空字符串时，持有链接即可下载 |
| `POST /direct` | `direct` | JSON `{path,expiresIn?}`。直链不支持密码 |

列目录时，下一页使用相同的 `path` 和上一次返回的 `cursor`，直到 `cursor` 为 `null`。游标原样传给查询参数编码器。

## 链接和访客访问

两种创建链接的接口都返回 `{id,kind,url,protected,expires}`。`expiresIn` 支持 `1h`、`1d`（默认）、`1m`（30 天）和 `permanent`。永久链接的 `expires` 为 `null`。链接绑定创建时的文件版本。移动、改名或替换文件后，请重新创建链接。

访客使用下列接口无需密钥。密码只放在请求体里。

| 方法和路径 | 用途 |
| --- | --- |
| `GET /shares/{id}` | 获得 `{name,size,protected,expires}`，并增加一次浏览量 |
| `POST /shares/{id}/preview` | 受保护的分享先发送 JSON `{"password":"分享密码"}`。成功后获得仅对本分享预览路径有效的 HttpOnly Cookie，最长 15 分钟 |
| `GET /shares/{id}/preview` | 读取预览内容。未设密码时直接访问即可，有密码时需带上上述 Cookie。支持 `HEAD` 和单区间 `Range`。文件版本、撤销和过期检查同样生效，预览不增加下载量 |
| `GET /shares/{id}/download` | 下载分享文件，支持 `HEAD` 和单区间 `Range`。密码分享需要有效的下载 Cookie |
| `POST /shares/{id}/download` | 发送 JSON `{"password":"分享密码"}` 直接下载。带上 `X-Edge-Authorize: 1` 时返回授权结果和仅适用于该下载路径的 HttpOnly Cookie，最长 1 小时，不超过分享有效期。预览与下载授权互相独立 |
| `GET https://你的云盘域名/d/{id}` | 直接请求创建直链时返回的完整 `url`，不加 `/api/v1` 前缀 |

管理员可在后台单独撤销链接。撤销密钥后，已生成的链接仍按各自的有效期生效。

## 并行下载与续传

1. 对 `/download?path=…`、分享下载地址或直链先发 `HEAD`。记录 `Content-Length` 和 `X-Edge-Version`。密码分享先完成上表的下载授权。
2. 使用多个 GET 请求，每次传入同一个 `X-Edge-Version` 和一个 `Range`。例如前两片分别为 `bytes=0-8388607`、`bytes=8388608-16777215`，尾片最后一个字节下标为文件长度减一。空文件使用普通 GET。
3. 只接受版本一致、状态为 206、`Content-Range` 和字节数符合预期的分片。按偏移量写入临时文件，记录已成功写入的区间。不要把响应到达的顺序当作文件顺序。
4. 恢复时再发一次带原版本的 HEAD，版本一致才继续请求缺失的区间。遇到 412 时丢弃旧分片，重新读取文件信息。遇到 410 时向分享者获取新链接。

网页通过 `GET /transfer-settings` 获取上传和下载的并发设置，例如 `{"upload":"auto","download":4}`。每个方向允许 `"auto"`、`1`、`4`、`8`。Agent 可参考该值自行调度。更新设置需要管理员会话，Agent 密钥不能修改。

## 用 Python 分片上传并创建带密码的分享

分片上传的四个操作都需要 `write`。每一片都发送原始字节。除最后一片外，各片大小一致，至少 5 MiB，总数不超过 10,000。每次请求还需符合部署所在账户的请求大小限制。[R2 分片规则](https://developers.cloudflare.com/r2/objects/upload-objects/)

1. `POST /uploads` 发送 `{"path":"…"}`，得到 `uploadId`。
2. `PUT /uploads?path=…&uploadId=…&partNumber=1` 上传第一片。不同编号可以并发发送。若需断点续传，在本地保存路径、上传 ID、分片大小和已确认分片的 `{partNumber,etag}` 及本地内容摘要。恢复时校验原文件，只重传缺失的分片。合并前按编号升序排列。
3. `POST /uploads/complete` 发送 `{path,uploadId,parts}`，`parts` 是上一步的结果数组。成功返回 `{path,size}`。
4. 放弃未完成的上传时，调用 `DELETE /uploads?path=…&uploadId=…`。取消分片无需文件删除权限。

以下 Python 3 标准库示例演示一次性上传，出错后取消远端任务。需续传的客户端应保留上述分片记录，只在用户明确取消时调用 DELETE。替换域名及本地、远端文件名，并从密钥管理器设置 `EDGESTASH_KEY` 和独立的 `SHARE_PASSWORD`。示例需要 `write` 和 `share`。运行后从 `share["url"]` 读取分享页地址。

```python
import json
import os
from contextlib import suppress
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlencode

host = "drive.example.com"
key = os.environ["EDGESTASH_KEY"]
password = os.environ["SHARE_PASSWORD"]
if not password or password == key:
    raise ValueError("请配置独立的非空分享密码")

def api(method, route, data=None, **params):
    headers = {"Authorization": "Bearer " + key}
    if isinstance(data, dict):
        data = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    url = "/api/v1" + route + ("?" + urlencode(params) if params else "")
    conn = HTTPSConnection(host, timeout=180)
    try:
        conn.request(method, url, data, headers)
        res = conn.getresponse()
        if not 200 <= res.status < 300:
            raise RuntimeError(f"{method} {route} 请求失败，HTTP {res.status}")
        return json.loads(res.read())
    finally:
        conn.close()

def upload(local, path):
    size = local.stat().st_size
    chunk = 8 * 1024 * 1024
    if size > chunk * 10_000:
        raise ValueError("请在请求大小限制内调大分片")
    with local.open("rb") as file:
        if size <= 2 * chunk:
            return api("PUT", "/files", file.read(), path=path)
        upload_id = api("POST", "/uploads", {"path": path})["uploadId"]
        params = {"path": path, "uploadId": upload_id}
        parts = []
        try:
            while True:
                block = file.read(chunk)
                if not block:
                    break
                part = api("PUT", "/uploads", block, **params, partNumber=len(parts) + 1)
                parts.append(part)
            return api("POST", "/uploads/complete", dict(params, parts=parts))
        except BaseException:
            with suppress(Exception):
                api("DELETE", "/uploads", **params)
            raise

saved = upload(Path("sample.zip"), "agent/sample.zip")
share = api("POST", "/shares", {
    "path": saved["path"], "password": password, "expiresIn": "1d"
})
```

## 出错时怎么处理

普通接口错误返回 JSON `{"error":"原因"}`。先检查 HTTP 状态，避免把错误信息当文件保存。

| 状态码 | 处理方式 |
| --- | --- |
| `400`、`411`、`415` | 核对路径、请求长度、JSON 和 `Content-Type` |
| `401`、`403` | 核对密钥是否有效、权限是否足够，或检查分享密码 |
| `404`、`410` | 检查文件是否仍在、链接是否已撤销、过期或文件版本已改变 |
| `409` | 检查同名冲突或并发写入。批量移动、删除中断后，先重新列目录，确认剩余内容 |
| `412` | 文件版本发生变化，丢弃旧分片并重新下载 |
| `413`、`416` | 减小请求或分片大小，或修正下载的字节区间 |
| `429`、`5xx` | 延迟后有限次重试读取请求。上传单片时使用同一编号和相同内容重试 |

遇到超时，不要盲目重复提交合并、创建链接或删除操作。先通过目录列表或管理后台确认上次请求是否已生效。
