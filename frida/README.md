# Frida 方案 —— 零编译，先把功能跑通

> 这条路不需要 macOS、不需要 GitHub Actions、不需要编 dylib。
> 能力与 dylib 完全等价（同样是 `PyGILState_Ensure` + `PyRun_SimpleString`），
> 代价是需要设备越狱。

---

## 为什么先走这条

| | Frida | dylib + TrollStore |
|---|---|---|
| 需要编译 | ❌ 不需要 | ✅ 需要 macOS/theos 或 GitHub Actions |
| 需要越狱 | ✅ 需要 | ❌ 不需要 |
| 能验证符号/版本 | ✅ 立刻 | 要先能编出来 |
| 能拿偏移 | ✅ 直接 | 得先跑 Frida |
| 长期使用 | 每次要 attach | 开机即生效 |

**结论：用 Frida 做「验证 + 取偏移」，验证通过后再决定要不要上 dylib。**
如果验证结果不理想（符号缺失、版本不对），编 dylib 也是白编——所以顺序不能反。

---

## 0. 先确认设备状态

打开 iPad，看有没有这些之一：

- `Sileo` / `Zebra` / `Cydia` 图标
- `Dopamine` app 且显示 "Jailbroken"

有 → 已越狱，继续。
没有 → 需要先越狱（iOS 15.1 + A12Z 用 **Dopamine**，支持 15.0–16.6.1 arm64e）。
TrollStore 本身不等于越狱，两者独立。

---

## 1. 装 frida-server（设备侧）

```bash
# 电脑上装客户端
pip install frida frida-tools

# 查设备架构（应该是 arm64e）
frida-ps -U

# 下载对应版本的 frida-server（版本号必须和 pip 装的一致）
#   https://github.com/frida/frida/releases
#   frida-server-16.x.x-ios-arm64.xz   (arm64e 设备用 arm64 包即可)
```

把解压出来的 `frida-server` 传到 iPad：

```bash
# 方式 A：scp（越狱后默认 root 密码 alpine）
scp frida-server root@<iPad IP>:/usr/local/bin/
ssh root@<iPad IP>
chmod +x /usr/local/bin/frida-server
/usr/local/bin/frida-server &

# 方式 B：Filza 直接拷到 /usr/local/bin/ 再 chmod
```

USB 连接时如果 `frida-ps -U` 连不上，加端口转发：

```bash
iproxy 27042 27042 &
```

---

## 2. 跑起来（三步）

```bash
cd ygx_ios

# ① 只探测，不动游戏 —— 这一步就能回答"能不能做"
python frida/run.py probe
```

输出长这样：

```
 架构        : arm64
 模块数      : 137
 Python 版本 : 3.9.6 (default, ...)
 已初始化    : 是
------------------------------------------------------------------
  ✓ PyRun_SimpleString        0x104a2b3c4  (IdentityV)
  ✓ PyGILState_Ensure         0x104a2b5d0  (IdentityV)
  ✓ PyGILState_Release        0x104a2b6e0  (IdentityV)
  ✓ Py_IsInitialized          0x104a2b1a0  (IdentityV)
  ✗ Py_GetVersion             -
------------------------------------------------------------------
 ✅ 符号齐全，可以直接 inject
```

**看到 ✅ 就说明整条路通了。** 看到 ✗ 就把输出发我，我按偏移兜底改。

```bash
# ② 注入（游戏先开着）
python frida/run.py inject

# 或者冷启动注入（更可靠，在 Python 初始化前就进去）
python frida/run.py inject --spawn
```

注入成功后会看到：

```
  [ygx] agent loaded, pid=1234 arch=arm64
  [ygx] python ready: 3.9.6 (...)
  [ygx] bootstrap rc = 0
  [ygx] menu installed
```

同时 iPad 屏幕右侧出现 `YGX` 圆钮，点开是 9 个开关。

```bash
# ③ 看状态
python frida/run.py config
```

---

## 3. 输出怎么读

文件落在**游戏自己的沙盒里**，不是 `/var/mobile/ygx`：

```
/var/mobile/Containers/Data/Application/<UUID>/Documents/ygx/
├─ status.json          ← 注入状态机（最关键）
├─ config.json          ← 9 个开关
├─ ygx.log              ← 日志（dylib 路线也写这里）
├─ payload/             ← 通过 RPC 推进去的 Python 载荷
│  ├─ _entry.py
│  ├─ libload_smoke_*.py
│  ├─ libcombat_bridge_v14_*.py
│  └─ libdraw_entities_*.py
└─ payload_status.json  ← 每个载荷 exec 的结果
```

> **为什么不是 `/var/mobile/ygx`**
> 最初就是写在那儿的，文件也确实 push 上去了（frida-server 是 root）。
> 但游戏进程是**沙盒进程**，它 `open("/var/mobile/ygx/payload/_entry.py")`
> 会直接 `EPERM` —— 沙盒按进程生效，跟文件属主无关。
> 现在 agent 在进程内调 `NSHomeDirectory()` 拿容器根，载荷通过 RPC 以 base64
> 传进来、由进程自己写自己的 Documents，路径天然合法。
> 真实路径跑 `python frida/run.py probe` 会打印出来（`沙盒根` / `载荷目录`）。

`status.json` 的 `phase`：

| phase | 含义 |
|---|---|
| `loaded` | agent 已加载 |
| `python_ready` | 找到 Python 且已初始化 |
| `running` | 载荷执行返回 0，**成功** |
| `bootstrap_failed` | `PyRun_SimpleString` 返回非 0（Python 里抛异常了） |
| `bootstrap_error` | JS 侧异常 |

`payload_status.json` 里 `ok` / `fail` 会列出每个载荷模块的执行结果。
如果 `fail` 里有 `libload_smoke`，去看 Frida 控制台里的 traceback——那才是真正的原因
（通常是某个游戏模块名对不上，或 UI 节点名变了）。

---

## 4. 拿偏移，转 TrollStore 方案

验证通过后，如果要脱离越狱长期用：

```bash
# 1. 从 probe 输出里记下四个地址，减去主模块基址
#    frida -U -n IdentityV
#    > Process.findModuleByName("IdentityV").base
#    偏移 = 地址 - base

# 2. 填进 dylib/YGXOffsets.h
# 3. 编 dylib（GitHub Actions）
# 4. TrollFools 注入
# 5. 重启回非越狱状态
```

详细步骤见 `docs/部署手册.md`。

---

## 5. 常见问题

**`frida-ps -U` 看不到设备**
- frida-server 没跑起来 → `ps aux | grep frida`
- 版本不匹配 → `frida --version` 和 server 版本必须一致
- USB 没转发 → `iproxy 27042 27042 &`

**`attach 失败: unable to find process`**
- 游戏没开，或者进程名不叫 `Identity V` → `frida-ps -Uai | grep -i identity`

**`HOME ... 不可写` / `沙盒根 : (未解析)`**
- 说明 `NSHomeDirectory()` 没解析出来。看 `probe` 输出里的 `沙盒根` 那行，
  如果是 `(未解析，注入会失败)`，把整段 probe 输出发我。
- 不用手动 `mkdir /var/mobile/ygx` —— 现在已经不往那儿写了。

**注入成功但游戏闪退**
- 大概率是反调试/反注入在起作用。先试 `inject --spawn`（在检测逻辑装好之前进去）
- 仍然闪退 → 这条路走不通，只能走 TrollStore 重打包（签名层面绕过）

**菜单不出来**
- `python frida/run.py menu` 手动请求一次
- 游戏用了自定义 window，`windowLevel 2000` 可能被压住，把 agent 里的 `setWindowLevel_(2000)` 改大（如 100000）
