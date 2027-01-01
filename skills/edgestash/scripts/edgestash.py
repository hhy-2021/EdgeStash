#!/usr/bin/env python3
"""EdgeStash 智能体命令行工具。仅依赖 Python 3.10+ 标准库。"""

import argparse
import http.client
import json
import os
import sys
from contextlib import suppress
from pathlib import Path
from urllib.parse import urlencode, urlsplit


CHUNK = 8 * 1024 * 1024
HTTP_ERRORS = {
    400: "请检查云盘路径和请求参数",
    401: "请检查 EDGESTASH_KEY 是否有效",
    403: "请用 session 核对密钥权限",
    404: "文件或接口不存在",
    409: "同名冲突或正在写入，请先核对目录",
    413: "请求超过服务端大小限制",
    429: "请求过于频繁，请稍后再试",
}


class Error(Exception):
    """可直接显示的错误信息，不能包含凭据、请求体或未过滤的服务器回复。"""


class Client:
    def __init__(self):
        raw = os.environ.get("EDGESTASH_BASE_URL", "")
        try:
            url = urlsplit(raw)
            self.host, self.port = url.hostname, url.port
        except ValueError:
            raise Error("EDGESTASH_BASE_URL 格式无效") from None
        if (
            not self.host or url.username is not None or self.port == 0
            or url.path not in ("/api/v1", "/api/v1/")
            or any(c in raw for c in "?#\\") or any(c.isspace() for c in raw)
        ):
            raise Error("请设置 EDGESTASH_BASE_URL 为 https://云盘域名/api/v1，不含凭据或其他参数")
        if url.scheme == "https":
            self.connection = http.client.HTTPSConnection
        elif url.scheme == "http" and self.host in ("localhost", "127.0.0.1", "::1"):
            self.connection = http.client.HTTPConnection
        else:
            raise Error("EDGESTASH_BASE_URL 必须使用 HTTPS，仅本机调试允许 HTTP")
        # 显式传入默认端口，避免 IPv6 主机末段被 http.client 当成端口。
        self.port = self.port or self.connection.default_port
        self.key = os.environ.get("EDGESTASH_KEY", "")
        if not self.key or not all("!" <= c <= "~" for c in self.key):
            raise Error("请通过环境变量设置有效的 EDGESTASH_KEY")

    def request(self, method, route, data=None, *, output=None, **params):
        headers = {"Authorization": "Bearer " + self.key}
        if isinstance(data, dict):
            data = json.dumps(data, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        target = "/api/v1/" + route + ("?" + urlencode(params) if params else "")
        # http.client 仅连接配置的主机，不跟随重定向。
        conn = self.connection(self.host, self.port, timeout=180)
        try:
            conn.request(method, target, data, headers)
            with conn.getresponse() as response:
                status = response.status
                if 300 <= status < 400:
                    raise Error(f"HTTP {status}，拒绝重定向，请核对 EDGESTASH_BASE_URL")
                if not 200 <= status < 300:
                    hint = HTTP_ERRORS.get(status, "请求失败，请核对云盘状态")
                    raise Error(f"{method} /{route} HTTP {status}，{hint}")
                if output is not None:
                    return save_download(response, output, params["path"])
                result = json.loads(response.read())
                if not isinstance(result, dict):
                    raise Error("服务响应格式无效")
                return result
        finally:
            conn.close()

    def list_files(self, path):
        params = {"path": path} if path else {}
        items, seen = [], set()
        while True:
            page = self.request("GET", "files", **params)
            items.extend(page["items"])
            cursor = page["cursor"]
            if cursor is None:
                return {"items": items, "cursor": None}
            if not cursor or cursor in seen:
                raise Error("分页游标无效，无法获取完整目录")
            seen.add(cursor)
            params["cursor"] = cursor

    def upload(self, local, path):
        if not local.is_file():
            raise Error("请指定存在且可读取的本地文件")
        with local.open("rb") as source:
            size = os.fstat(source.fileno()).st_size
            if size <= 2 * CHUNK:
                block = source.read(size + 1)
                if len(block) != size:
                    raise Error("读取时文件大小发生变化，已停止上传")
                result = self.request("PUT", "files", block, path=path)
            else:
                result = self.multipart(source, size, path)
        if result["path"] != path or result["size"] != size:
            raise Error("上传返回的路径或大小不一致，请核对云盘目录")
        return {"path": path, "size": size}

    def multipart(self, source, size, path):
        # 最多 10,000 片，每片默认 8 MiB，必要时增大到 64 MiB。
        chunk = max(CHUNK, (size + 9999) // 10000)
        if chunk > 64 * 1024 * 1024:
            raise Error("文件超过此脚本支持的 625 GiB")
        upload_id = self.request("POST", "uploads", {"path": path})["uploadId"]
        params = {"path": path, "uploadId": upload_id}
        parts = []
        try:
            for offset in range(0, size, chunk):
                length = min(chunk, size - offset)
                block = source.read(length)
                if len(block) != length or (offset + length == size and source.read(1)):
                    raise Error("读取时文件大小发生变化，已停止上传")
                number = len(parts) + 1
                part = self.request("PUT", "uploads", block, **params, partNumber=number)
                if part["partNumber"] != number or not part["etag"]:
                    raise Error("分片响应无效，已停止上传")
                parts.append({"partNumber": number, "etag": part["etag"]})
            return self.request("POST", "uploads/complete", {**params, "parts": parts})
        except BaseException:
            with suppress(Exception):
                self.request("DELETE", "uploads", **params)
            raise

    def link(self, kind, path, expires, password=None):
        data = {"path": path, "expiresIn": expires}
        if password is not None:
            data["password"] = password
        result = self.request("POST", "shares" if kind == "share" else "direct", data)
        if not result.get("url") or (password and not result.get("protected")):
            raise Error("链接响应异常，请在后台核对链接和密码保护状态")
        return {k: result[k] for k in ("id", "kind", "url", "protected", "expires") if k in result}


def save_download(response, output, path):
    if response.status != 200:
        raise Error("未收到完整文件，已停止下载")
    expected = response.getheader("Content-Length")
    target = output.open("xb")
    try:
        with target:
            while block := response.read(1024 * 1024):
                target.write(block)
            size = target.tell()
            if expected is not None and int(expected) != size:
                raise Error("文件长度不符，请重新下载")
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return {"path": path, "output": str(output), "size": size}


def remote_path(path, root=False):
    path = path.removeprefix("/")
    if root and not path:
        return ""
    if (
        "\\" in path or len(path.encode("utf-8")) > 1024
        or any(ord(c) < 32 or ord(c) == 127 for c in path)
        or any(not p.strip() or p in (".", "..", ".folder") for p in path.split("/"))
    ):
        raise Error("无效的云盘路径，请使用 / 分隔目录，避免空路径段和保留名称")
    return path


class Parser(argparse.ArgumentParser):
    def __init__(self, **kwargs):
        super().__init__(allow_abbrev=False, **kwargs)

    def error(self, message):
        # 不回显意外传入命令行的敏感值。
        raise Error(f"参数有误，请查看 {self.prog} --help")


def arguments():
    parser = Parser(description="通过 EDGESTASH_BASE_URL 和 EDGESTASH_KEY 访问云盘")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("session", help="核对身份和权限")
    commands.add_parser("list", help="列出全部页").add_argument("path", nargs="?", default="")
    commands.add_parser("mkdir", help="新建目录").add_argument("path")
    upload = commands.add_parser("upload", help="上传文件，保留文件名，不覆盖同名文件")
    upload.add_argument("file", type=Path)
    upload.add_argument("--folder", default="", help="云盘目标目录，默认根目录")
    upload.add_argument("--share", action="store_true", help="上传后创建分享页")
    upload.add_argument("--direct", action="store_true", help="上传后创建无需密码的直链")
    download = commands.add_parser("download", help="下载到新的本地文件")
    download.add_argument("path")
    download.add_argument("output", type=Path)
    share = commands.add_parser("share", help="创建分享页")
    direct = commands.add_parser("direct", help="创建无需密码的直链")
    for cmd in (share, direct):
        cmd.add_argument("path")
    for cmd in (upload, share, direct):
        cmd.add_argument(
            "--expires", choices=("1h", "1d", "1m", "permanent"),
            default="1d", help="链接有效期，默认 1d，1m 为 30 天",
        )
    for cmd in (upload, share):
        cmd.add_argument("--password-env", metavar="VAR", help="保存分享页密码的环境变量名")
    delete = commands.add_parser("delete", help="仅删除单个文件")
    delete.add_argument("path")
    delete.add_argument("--confirm", action="store_true", help="必填，确认删除，无法撤销")
    return parser.parse_args()


def share_password(args, key):
    if getattr(args, "password_env", None) is None:
        return None
    if args.command == "upload" and not args.share:
        raise Error("--password-env 仅可用于分享页，请明确指定 --share")
    password = os.environ.get(args.password_env, "")
    if not password.strip() or password.strip() == key or len(password.encode("utf-16-le")) > 512:
        raise Error("请通过独立的环境变量提供非空分享密码，最长 256 个字符，不能使用 API 密钥")
    return password


def run(args, saved):
    cmd = args.command
    if cmd == "delete" and not args.confirm:
        raise Error("删除单个文件需要明确指定 --confirm")
    api = Client()
    if cmd == "session":
        session = api.request("GET", "session")
        if session.get("role") != "agent":
            raise Error("密钥无效或已过期，请检查 EDGESTASH_KEY")
        return {"role": "agent", "scopes": session["scopes"]}
    if cmd == "list":
        return api.list_files(remote_path(args.path, root=True))
    password = share_password(args, api.key)
    if cmd == "upload":
        folder = remote_path(args.folder, root=True)
        path = remote_path(f"{folder}/{args.file.name}" if folder else args.file.name)
        saved.update(api.upload(args.file, path))
        if args.share:
            saved["share"] = api.link("share", path, args.expires, password)
        if args.direct:
            saved["direct"] = api.link("direct", path, args.expires)
        return saved
    path = remote_path(args.path)
    if cmd == "mkdir":
        return api.request("POST", "folders", {"path": path})
    if cmd == "download":
        if args.output.exists():
            raise Error("本地目标已存在，不会覆盖")
        return api.request("GET", "download", path=path, output=args.output)
    if cmd == "delete":
        return api.request("DELETE", "files", path=path, kind="file")
    return api.link(cmd, path, args.expires, password)


def main():
    saved = {}
    try:
        result = run(arguments(), saved)
    except Error as exc:
        message = str(exc)
    except KeyboardInterrupt:
        message = "操作中断，请核对云盘状态"
    except FileExistsError:
        message = "本地目标已存在，不会覆盖"
    except (FileNotFoundError, PermissionError, IsADirectoryError, NotADirectoryError):
        message = "请检查本地文件路径和访问权限"
    except (OSError, http.client.HTTPException):
        message = "网络或文件读写失败，请先核对云盘状态再重试"
    except (ValueError, TypeError, KeyError):
        message = "配置或服务响应无效，请核对 EDGESTASH_BASE_URL"
    else:
        print(json.dumps(result, ensure_ascii=False))
        return 0
    if saved:
        saved["uploaded"] = True
        message = "文件已上传，创建链接失败，请勿重复上传。" + message
    print(json.dumps({"error": message, **saved}, ensure_ascii=False), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    sys.exit(main())
