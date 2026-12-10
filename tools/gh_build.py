#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gh_build.py —— 拿到 token 之后，一条命令做完 GitHub 全流程。

    python tools/gh_build.py --token ghp_xxx
    python tools/gh_build.py --token ghp_xxx --repo ygx-ios --private

它做五件事:
  1. GET  /user                      确认 token 有效、拿到用户名
  2. POST /user/repos                建仓库（已存在则跳过）
  3. git push                        推 37 个文件（绕开代理直连）
  4. 轮询 Actions                    盯构建，失败就把日志里的 error 打出来
  5. 下载 artifact                   解出 libygx.dylib 放到 dist/

全部走 api.github.com —— 实测你这里 api.github.com 直连可用（返回 401 而非超时），
而 github.com 走代理会 100% 失败，所以脚本强制绕过代理。
"""
import argparse
import base64
import io
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com"
UA = "ygx-ios-build/1.0"


# ---------------------------------------------------------------------------
#  HTTP
# ---------------------------------------------------------------------------
def _opener():
    """显式不带代理 —— 环境里的 http_proxy 会把 github 流量搞坏"""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


OPENER = _opener()


def api(method, path, token, body=None, raw=False, timeout=30):
    url = path if path.startswith("http") else API + path
    data = None
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": UA,
    }
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=timeout) as r:
            payload = r.read()
            if raw:
                return r.status, payload
            return r.status, (json.loads(payload) if payload else {})
    except urllib.error.HTTPError as e:
        payload = e.read()
        try:
            obj = json.loads(payload)
        except Exception:
            obj = {"raw": payload[:500].decode("utf-8", "replace")}
        return e.code, obj
    except urllib.error.URLError as e:
        return 0, {"error": str(e.reason)}
    except Exception as e:
        return 0, {"error": str(e)}


# ---------------------------------------------------------------------------
#  git（绕开代理）
# ---------------------------------------------------------------------------
def git(args, cwd=ROOT, timeout=300):
    env = dict(os.environ)
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
              "ALL_PROXY", "all_proxy"):
        env.pop(k, None)
    env["NO_PROXY"] = "*"
    env["GIT_TERMINAL_PROMPT"] = "0"
    # Windows 的 Git 默认用 schannel 做 TLS，会强制查证书吊销，
    # 在部分网络下报 CRYPT_E_NO_REVOCATION_CHECK (0x80092012) 直接失败。
    # 关掉吊销检查即可（等价于 curl 的 --ssl-no-revoke）。
    base = ["git",
            "-c", "http.schannelCheckRevoke=false",
            "-c", "http.proxy=",
            "-c", "https.proxy="]
    return subprocess.run(base + args, cwd=cwd, env=env, timeout=timeout,
                          capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def mask(s):
    import re
    return re.sub(r"//[^@/\s]+@", "//***@", s)


# ---------------------------------------------------------------------------
#  推送方式 A：git 协议（正常机器上最快）
# ---------------------------------------------------------------------------
def push_with_git(owner, repo, token, branch):
    push_url = "https://x-access-token:%s@github.com/%s/%s.git" % (
        urllib.parse.quote(token, safe=""), owner, repo)
    print("  推送到 %s" % mask(push_url))
    r = git(["push", push_url, "HEAD:refs/heads/%s" % branch, "--force"],
            timeout=600)
    out = mask((r.stdout or "") + (r.stderr or ""))
    if r.returncode == 0:
        for ln in out.strip().splitlines()[-6:]:
            print("  " + ln)
        return True, ""
    for ln in out.strip().splitlines()[-8:]:
        print("  " + ln)
    return False, out


# ---------------------------------------------------------------------------
#  推送方式 B：GitHub Git Data API
#
#  Windows 上 git 的 TLS 会踩两个坑：
#    schannel  → CRYPT_E_NO_REVOCATION_CHECK（查不了证书吊销）
#    openssl   → unable to get local issuer certificate（找不到 CA bundle）
#  但 api.github.com 用 Python 的 urllib 是通的，所以直接走 API 建
#  blob → tree → commit → ref，一条 push 都不用。
# ---------------------------------------------------------------------------
def push_with_api(owner, repo, token, branch, message):
    print("  改用 Git Data API 推送 ...")

    # 0) 空仓库（零提交）上 POST /git/blobs 会 409 "Git Repository is empty"，
    #    必须先用 contents API 造出一个初始提交，之后 blob 接口才可用。
    #    判断依据用「分支是否存在」，不用 repo.size（GitHub 对 size 是延迟统计的，
    #    刚推完还是 0，会导致每次都多造一个 init commit）。
    st_ref, _ = api("GET", "/repos/%s/%s/git/ref/heads/%s" % (owner, repo, branch),
                    token)
    if st_ref != 200:
        print("  空仓库，先造初始提交 ...")
        st2, r2 = api("PUT", "/repos/%s/%s/contents/.ygx-init" % (owner, repo),
                      token, {"message": "init",
                              "content": base64.b64encode(b"ygx init\n").decode()})
        if st2 not in (200, 201):
            return False, "初始化提交失败 %s: %s" % (st2, r2)
        print("    初始提交 %s" % (r2.get("commit", {}).get("sha", "?")[:10]))
        # 等一秒让默认分支就位
        time.sleep(1.5)

    # 从本地 git 索引拿「模式 + 路径」，保留可执行位
    r = git(["-c", "core.quotepath=false", "ls-files", "-s"])
    if r.returncode != 0:
        return False, "git ls-files 失败: " + (r.stderr or "")
    entries = []
    for line in r.stdout.splitlines():
        if not line.strip():
            continue
        meta, path = line.split("\t", 1)
        mode = meta.split()[0]
        entries.append((mode, path))
    print("  索引里 %d 个文件" % len(entries))

    # 1) 逐个上传 blob
    tree_items = []
    total = 0
    for i, (mode, path) in enumerate(entries, 1):
        full = os.path.join(ROOT, path.replace("/", os.sep))
        if not os.path.isfile(full):
            print("    ! 工作区缺文件，跳过: %s" % path)
            continue
        data = open(full, "rb").read()
        total += len(data)
        b64 = base64.b64encode(data).decode("ascii")
        st, res = api("POST", "/repos/%s/%s/git/blobs" % (owner, repo), token,
                      {"content": b64, "encoding": "base64"}, timeout=120)
        if st not in (200, 201):
            return False, "上传 blob 失败 %s: %s %s" % (path, st, res)
        tree_items.append({
            "path": path,
            "mode": "100755" if mode == "100755" else "100644",
            "type": "blob",
            "sha": res["sha"],
        })
        if i % 10 == 0 or i == len(entries):
            print("    blob %d/%d  (%.1f MB)" % (i, len(entries), total / 1048576.0))

    # 2) tree
    st, tree = api("POST", "/repos/%s/%s/git/trees" % (owner, repo), token,
                   {"tree": tree_items}, timeout=120)
    if st not in (200, 201):
        return False, "建 tree 失败 %s: %s" % (st, tree)
    print("    tree %s (%d 项)" % (tree["sha"][:10], len(tree_items)))

    # 3) commit（父提交：远端若已有 main 就接上，否则是初始提交）
    parents = []
    st, ref = api("GET", "/repos/%s/%s/git/ref/heads/%s" % (owner, repo, branch), token)
    if st == 200:
        parents = [ref["object"]["sha"]]
        print("    父提交 %s" % parents[0][:10])
    body = {"message": message, "tree": tree["sha"]}
    if parents:
        body["parents"] = parents
    st, commit = api("POST", "/repos/%s/%s/git/commits" % (owner, repo), token, body)
    if st not in (200, 201):
        return False, "建 commit 失败 %s: %s" % (st, commit)
    print("    commit %s" % commit["sha"][:10])

    # 4) ref
    if parents:
        st, out = api("PATCH", "/repos/%s/%s/git/refs/heads/%s" % (owner, repo, branch),
                      token, {"sha": commit["sha"], "force": True})
        verb = "更新"
    else:
        st, out = api("POST", "/repos/%s/%s/git/refs" % (owner, repo), token,
                      {"ref": "refs/heads/%s" % branch, "sha": commit["sha"]})
        verb = "创建"
    if st not in (200, 201):
        return False, "%s ref 失败 %s: %s" % (verb, st, out)
    print("    %s refs/heads/%s -> %s" % (verb, branch, commit["sha"][:10]))
    return True, commit["sha"]


# ---------------------------------------------------------------------------
#  主流程
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", required=True)
    ap.add_argument("--repo", default="ygx-ios")
    ap.add_argument("--private", action="store_true", default=True)
    ap.add_argument("--public", dest="private", action="store_false")
    ap.add_argument("--timeout", type=int, default=900, help="等构建的秒数")
    ap.add_argument("--branch", default="main")
    args = ap.parse_args()

    token = args.token.strip()
    if not token:
        print("[!] token 为空")
        return 1

    # ---- 1. 验证 token ----
    print("== 1/5 验证 token ==")
    st, me = api("GET", "/user", token)
    if st == 401:
        print("  ✗ token 无效（401）。可能复制不全，或已过期。")
        return 1
    if st == 0:
        print("  ✗ 连不上 api.github.com: %s" % me.get("error"))
        return 1
    if st != 200:
        print("  ✗ 意外状态 %d: %s" % (st, me))
        return 1
    owner = me["login"]
    print("  ✓ 用户: %s" % owner)

    scopes = ""
    st2, _ = api("GET", "/", token)
    print("  ✓ API 可达")

    # ---- 2. 建仓库 ----
    print("\n== 2/5 仓库 %s/%s ==" % (owner, args.repo))
    st, repo = api("GET", "/repos/%s/%s" % (owner, args.repo), token)
    if st == 200:
        print("  · 已存在，直接用")
        if repo.get("size", 0) > 0 and repo.get("default_branch"):
            print("  ! 仓库非空（size=%s KB）" % repo.get("size"))
            print("    如果是网页建仓时勾了 README，push 会被拒。")
            print("    脚本会用 --force 覆盖，仅影响这个新建的空仓库。")
    else:
        body = {
            "name": args.repo,
            "private": bool(args.private),
            "auto_init": False,
            "description": "iOS dylib build for payload porting",
        }
        st, repo = api("POST", "/user/repos", token, body)
        if st not in (200, 201):
            print("  ✗ 建仓失败 %d: %s" % (st, repo))
            if st == 403:
                print("    token 缺少 repo 权限，重新生成时勾上 repo。")
            return 1
        print("  ✓ 已创建（%s）" % ("私有" if args.private else "公开"))
    html = repo.get("html_url", "https://github.com/%s/%s" % (owner, args.repo))
    print("  %s" % html)

    # ---- 3. 推送 ----
    print("\n== 3/5 推送 ==")
    if not os.path.isdir(os.path.join(ROOT, ".git")):
        print("  ✗ %s 不是 git 仓库" % ROOT)
        return 1

    git(["branch", "-M", args.branch])
    head = git(["rev-parse", "HEAD"])
    if head.returncode != 0:
        print("  ✗ 取不到 HEAD: %s" % head.stderr)
        return 1
    local_sha = head.stdout.strip()
    nfiles = len([x for x in git(["ls-files"]).stdout.splitlines() if x.strip()])
    msg = (git(["log", "-1", "--pretty=%s"]).stdout or "ygx ios").strip()
    print("  提交 %s / %d 个文件 / 分支 %s" % (local_sha[:8], nfiles, args.branch))

    ok, info = push_with_git(owner, args.repo, token, args.branch)
    if ok:
        sha = local_sha
        print("  ✓ 推送完成（git 协议）")
    else:
        print("  ! git 协议不通，换 API 推送")
        ok, info = push_with_api(owner, args.repo, token, args.branch, msg)
        if not ok:
            print("  ✗ 推送失败: %s" % info)
            if "workflow" in str(info) and "scope" in str(info):
                print("\n  >>> token 缺 workflow 权限。")
                print("      重新生成时除了 repo，还要勾 workflow。")
            return 1
        sha = info
        print("  ✓ 推送完成（API）")

    # ---- 4. 等 Actions ----
    print("\n== 4/5 等 Actions ==")
    print("  %s/actions" % html)
    run = None
    deadline = time.time() + args.timeout
    started = time.time()
    seen = None
    no_match_until = started + 45
    while time.time() < deadline:
        st, data = api("GET",
                       "/repos/%s/%s/actions/runs?per_page=20" % (owner, args.repo),
                       token)
        if st != 200:
            print("  ! 查 runs 失败 %d: %s" % (st, data))
            time.sleep(5)
            continue
        runs = data.get("workflow_runs") or []
        # 严格按 head_sha 匹配：初始提交那条 push 也会建 run，
        # 但它的 tree 里没有 workflow，或者会被新 run 顶掉，不能算数。
        cand = [x for x in runs if x.get("head_sha") == sha]
        if cand:
            run = cand[0]
            key = (run["id"], run["status"], run.get("conclusion"))
            if key != seen:
                seen = key
                print("  run #%s id=%s  %s / %s" % (run["run_number"], run["id"],
                                                    run["status"],
                                                    run.get("conclusion") or "-"))
            if run["status"] == "completed":
                break
        elif time.time() > no_match_until:
            print("  ! 45 秒内没看到 commit %s 对应的 run，当前仓库里有:" % sha[:8])
            for x in runs[:5]:
                print("      #%s sha=%s %s/%s" % (x["run_number"], x["head_sha"][:8],
                                                  x["status"], x.get("conclusion")))
            no_match_until = time.time() + 45
        time.sleep(6)
    else:
        print("  ✗ 等超时（%d 秒）" % args.timeout)
        return 1

    if not run:
        print("  ✗ 没找到对应的 run。去 Actions 页面看看是不是没触发。")
        return 1

    concl = run.get("conclusion")
    print("\n  结论: %s" % concl)

    # ---- 5. 结果 ----
    if concl != "success":
        print("\n== 5/5 构建失败，抓日志 ==")
        st, jobs = api("GET", "/repos/%s/%s/actions/runs/%s/jobs"
                       % (owner, args.repo, run["id"]), token)
        printed = 0
        if st == 200:
            for job in jobs.get("jobs") or []:
                print("\n--- job: %s (%s) ---" % (job["name"], job.get("conclusion")))
                for step in job.get("steps") or []:
                    mark = {"success": "✓", "failure": "✗", "skipped": "-"}.get(
                        step.get("conclusion") or "", "·")
                    print("  %s %s" % (mark, step["name"]))
                    if step.get("conclusion") == "failure" and printed < 2:
                        st2, raw = api("GET", "/repos/%s/%s/actions/jobs/%s/logs"
                                       % (owner, args.repo, job["id"]),
                                       token, raw=True)
                        if st2 == 200:
                            txt = raw.decode("utf-8", "replace")
                            errs = [l for l in txt.splitlines()
                                    if "error:" in l or "::error" in l]
                            print("\n  第一个 error:")
                            for l in errs[:6]:
                                print("    " + l.strip()[:200])
                            printed += 1
        print("\n把上面 error 那几行发我，我直接改代码重推。")
        return 2

    print("\n== 5/5 下载 artifact ==")
    st, arts = api("GET", "/repos/%s/%s/actions/runs/%s/artifacts"
                   % (owner, args.repo, run["id"]), token)
    if st != 200:
        print("  ✗ 列 artifact 失败 %d: %s" % (st, arts))
        return 1
    items = arts.get("artifacts") or []
    if not items:
        print("  ✗ 没有 artifact。")
        return 1

    dist = os.path.join(ROOT, "dist")
    os.makedirs(dist, exist_ok=True)
    got = 0
    for a in items:
        st, blob = api("GET", "/repos/%s/%s/actions/artifacts/%s/zip"
                       % (owner, args.repo, a["id"]), token, raw=True, timeout=180)
        if st != 200:
            print("  ✗ 下载 %s 失败 %d" % (a["name"], st))
            continue
        zpath = os.path.join(dist, a["name"] + ".zip")
        with open(zpath, "wb") as f:
            f.write(blob)
        print("  ✓ %s  %.1f KB" % (a["name"], len(blob) / 1024.0))
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for name in z.namelist():
                if name.endswith("/"):
                    continue
                base = os.path.basename(name)
                target = os.path.join(dist, base)
                with open(target, "wb") as f:
                    f.write(z.read(name))
                print("     -> dist/%s  %.1f KB" % (base, os.path.getsize(target) / 1024.0))
                got += 1

    dylib = os.path.join(dist, "libygx.dylib")
    print()
    if os.path.isfile(dylib):
        print("=" * 66)
        print("  ✅ 成功")
        print("  %s" % dylib)
        print("  %.2f MB" % (os.path.getsize(dylib) / 1048576.0))
        print()
        print("  下一步：传到 iPad -> TrollFools -> 选第五人格 -> 注入这个 dylib")
        print("=" * 66)
        return 0
    print("  ! 解出来 %d 个文件，但没看到 libygx.dylib，看看 dist/ 里是什么" % got)
    return 1


if __name__ == "__main__":
    sys.exit(main())
