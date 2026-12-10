#!/usr/bin/env bash
#
#  一键推送到 GitHub，然后在 Actions 上编出 libygx.dylib
#
#  用法:
#      # 方式 1：用 token（推荐，本机没有任何 git 凭据时用这个）
#      export GITHUB_TOKEN=ghp_xxxxxxxx
#      bash tools/push.sh 你的用户名/ygx-ios
#
#      # 方式 2：先自己建好空仓库，给完整地址
#      bash tools/push.sh git@github.com:你的用户名/ygx-ios.git
#      bash tools/push.sh https://github.com/你的用户名/ygx-ios.git
#
#  重要：本机环境有 http_proxy / https_proxy，代理会把 github.com 的 git
#  流量搞坏（ls-remote 报 "expected flush after ref listing"）。脚本里已经
#  强制绕过代理直连 —— 实测直连可用，走代理必失败。
#
set -euo pipefail
cd "$(dirname "$0")/.."

# ---- 绕开代理（只影响本脚本内的 git 调用）----
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy 2>/dev/null || true
export NO_PROXY='*'
export GIT_TERMINAL_PROMPT=0

REPO_ARG="${1:-}"
if [ -z "$REPO_ARG" ]; then
    sed -n '3,15p' "$0" | sed 's/^#//'
    exit 1
fi

# ---- 归一化成 URL ----
case "$REPO_ARG" in
    *://*|git@*) REPO="$REPO_ARG" ;;
    */*)
        if [ -n "${GITHUB_TOKEN:-}" ]; then
            REPO="https://${GITHUB_TOKEN}@github.com/${REPO_ARG}.git"
        else
            REPO="https://github.com/${REPO_ARG}.git"
        fi
        ;;
    *)  echo "[!] 参数看不懂: $REPO_ARG"; exit 1 ;;
esac

# 打日志时把 token 抹掉
SAFE_REPO=$(printf '%s' "$REPO" | sed -E 's#//[^@/]+@#//***@#')

if [ ! -d .git ]; then
    echo "[!] $(pwd) 不是 git 仓库"
    exit 1
fi

echo "== 仓库 =="
echo "  $SAFE_REPO"
echo

echo "== 本地状态 =="
git branch -M main >/dev/null 2>&1 || true
echo "  分支: $(git branch --show-current)"
echo "  提交: $(git rev-parse --short HEAD) $(git log -1 --pretty=%s)"
echo "  文件: $(git ls-files | wc -l) 个"
echo

echo "== 连通性 =="
if timeout 40 git -c http.proxy= -c https.proxy= ls-remote "$REPO" >/dev/null 2>&1; then
    echo "  OK 能访问远端"
else
    echo "  [!] 访问不了远端。可能原因："
    echo "      · 仓库还不存在（先在网页上建一个空仓库，不要勾 README）"
    echo "      · token 没有 repo 权限"
    echo "      · 用户名拼错"
    echo
    echo "  继续尝试推送，失败会打印真实错误。"
fi
echo

echo "== 推送 =="
git remote remove origin 2>/dev/null || true
git remote add origin "$REPO"
set +e
git -c http.proxy= -c https.proxy= push -u origin main 2>&1 | sed -E 's#//[^@/]+@#//***@#'
PUSH_RC=${PIPESTATUS[0]}
set -e

if [ "$PUSH_RC" -ne 0 ]; then
    echo
    echo "[!] 推送失败。最常见的是没有凭据："
    echo "      export GITHUB_TOKEN=ghp_xxx   # GitHub Settings > Developer settings > Tokens"
    echo "      bash tools/push.sh 你的用户名/ygx-ios"
    exit 1
fi

echo
echo "== 完成 =="
SLUG=$(printf '%s' "$REPO" | sed -E 's#.*github\.com[:/]##; s#\.git$##')
echo "  打开: https://github.com/${SLUG}/actions"
echo "  等 3~5 分钟，下载 artifact: libygx-dylib"
echo
echo "  下载到的是 libygx-ios.zip，里面有:"
echo "    · libygx.dylib        给 TrollFools 注入"
echo "    · INSTALL-zh.txt      安装说明"
echo
echo "  如果 workflow 红了，把 Actions 日志里第一个 error 发我。"
