#!/usr/bin/env python3
"""走 GitHub Git Data API 推送当前分支。

存在的理由：某些网络（本项目开发机就是）能连 api.github.com，但 github.com:443
的 git 协议被中间代理挡掉（`git push` 报 schannel/OpenSSL 的 unexpected eof，
`curl https://github.com` 直接 000）。Git Data API 走的是 api.github.com，
在同一网络下可用，推上去的内容和普通 push 完全一致。

不需要本地装 git 之外的依赖，只用标准库。

用法：
    GH_TOKEN=<细粒度或经典 token，需 Contents: read/write> \\
        python3 tools/gh_push_api.py            # 推当前分支
    GH_TOKEN=... python3 tools/gh_push_api.py --dry-run

注意：
    * token 只从环境变量读，不落盘、不写进 .git/config
    * 空仓库会先用 Contents 接口落一个 .gitkeep 激活（GitHub 对空仓库的
      blob 接口会返回 409 Git Repository is empty）
    * 提交对象的 sha 与本地 `git commit` 的 sha 不同（作者时间等元数据由 API
      侧生成），但 tree 完全一致。之后在有 git 协议的网络里推之前，先
      `git fetch origin && git reset --hard origin/<branch>` 对齐历史即可。
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

API = "https://api.github.com"


class Gh:
    def __init__(self, token):
        self.h = {"Authorization": "Bearer " + token,
                  "User-Agent": "maoha-gh-push",
                  "Accept": "application/vnd.github+json"}

    def call(self, method, path, body=None, allow=()):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(API + path, data=data, headers=self.h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            txt = e.read().decode("utf-8", "replace")
            if e.code in allow:
                return {"_status": e.code, "_body": txt}
            raise SystemExit("HTTP %d %s %s\n%s" % (e.code, method, path, txt[:400]))


def git(*args, **kw):
    return subprocess.run(("git",) + args, capture_output=True, text=True,
                          encoding="utf-8", check=True, **kw).stdout


def repo_info():
    url = git("remote", "get-url", "origin").strip()
    slug = url.rstrip("/").split("github.com", 1)[-1].lstrip(":/").removesuffix(".git")
    owner, name = slug.split("/", 1)
    branch = git("rev-parse", "--abbrev-ref", "HEAD").strip()
    return owner, name, branch


def tracked_files():
    out = git("-c", "core.quotePath=false", "ls-files", "-s")
    files = []
    for line in out.splitlines():
        meta, path = line.split("\t", 1)
        files.append((path, "100755" if meta.split()[0] == "100755" else "100644"))
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-parent", action="store_true",
                    help="不接远端已有历史，推一条全新的根提交（用于清洗历史）")
    ap.add_argument("--message", help="默认取本地 HEAD 的提交说明")
    args = ap.parse_args()

    token = os.environ.get("GH_TOKEN")
    if not token:
        raise SystemExit("缺少 GH_TOKEN 环境变量")
    owner, name, branch = repo_info()
    print("仓库 %s/%s  分支 %s" % (owner, name, branch))

    files = tracked_files()
    print("文件 %d 个" % len(files))
    if args.dry_run:
        for p, _ in files[:10]:
            print("  ", p)
        return

    gh = Gh(token)
    base = "/repos/%s/%s" % (owner, name)
    info = gh.call("GET", base)
    head_ref = gh.call("GET", base + "/git/ref/heads/" + branch, allow=(404,))
    # 空仓库不能建 blob（409 Git Repository is empty），先用 Contents 接口落一个文件。
    # 判断依据是分支 ref 是否存在——别用 repo.size，它是按 KB 取的整数值，小仓库会一直是 0。
    if "_status" in head_ref:
        gh.call("PUT", base + "/contents/.gitkeep",
                {"message": "init", "content": base64.b64encode(b"\n").decode(),
                 "branch": branch}, allow=(422,))
        print("空仓库已激活")
        head_ref = gh.call("GET", base + "/git/ref/heads/" + branch, allow=(404,))

    def blob(item):
        path, mode = item
        with open(path, "rb") as f:
            content = base64.b64encode(f.read()).decode()
        sha = gh.call("POST", base + "/git/blobs",
                      {"content": content, "encoding": "base64"})["sha"]
        return path, mode, sha

    with ThreadPoolExecutor(max_workers=8) as pool:
        blobs = list(pool.map(blob, files))

    tree = gh.call("POST", base + "/git/trees", {
        "tree": [{"path": p, "mode": m, "type": "blob", "sha": s} for p, m, s in blobs]})

    parents = []
    if "_status" not in head_ref:
        if args.no_parent:
            print("按要求不接远端历史（远端原 HEAD %s 将变成不可达）" % head_ref["object"]["sha"][:7])
        else:
            parents = [head_ref["object"]["sha"]]
            print("基于远端 %s" % parents[0][:7])

    msg = args.message or git("log", "-1", "--pretty=%B").strip()
    who = git("log", "-1", "--pretty=%an|%ae").strip().split("|")
    ident = {"name": who[0], "email": who[1]}
    commit = gh.call("POST", base + "/git/commits",
                     {"message": msg, "tree": tree["sha"], "parents": parents,
                      "author": ident, "committer": ident})
    print("提交 %s" % commit["sha"][:7])

    if parents:
        gh.call("PATCH", base + "/git/refs/heads/" + branch,
                {"sha": commit["sha"], "force": True})
    else:
        # 空仓库激活时已经用 Contents 接口把 main 建出来了，这里 POST 会 422，
        # 必须回退成 PATCH，否则 ref 还停在那个 .gitkeep 占位提交上。
        r = gh.call("POST", base + "/git/refs",
                    {"ref": "refs/heads/" + branch, "sha": commit["sha"]}, allow=(422,))
        if "_status" in r:
            gh.call("PATCH", base + "/git/refs/heads/" + branch,
                    {"sha": commit["sha"], "force": True})
    print("已更新 %s" % branch)
    print("完成：%s" % info["html_url"])


if __name__ == "__main__":
    sys.exit(main())
