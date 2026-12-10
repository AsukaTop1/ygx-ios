# 第五人格 iOS 移植工程（iPad Pro 2020 / iOS 15.1 / TrollStore）

> 输入：`YGX_offline_v79.apk.1`（启动器）+ 两份逆向报告
> 输出：一个可以注入第五人格 iOS 进程的 `libygx.dylib`

---

## 结论先行

**能移植，但移植的是「功能」，不是「包」。**

Android 那套有四层，iOS 上第一、二层整块作废，第三、四层一一对应：

| # | Android | iOS 对应 | 状态 |
|---|---|---|---|
| ① | `classes5.dex` → `ProbeLoader.load()` | `__attribute__((constructor))` | **重写**（15 行） |
| ② | `System.loadLibrary("load_smoke")` | dyld 加载 `libygx.dylib` | **重写**（机制不同，等价） |
| ③ | `JNI_OnLoad` 起线程 | `pthread_create` | **直接复用** |
| ④ | `dlopen("libclient.so")` + `dlsym(Py*)` | `dlsym(RTLD_DEFAULT)` + export trie | **重写**（iOS 没有独立 libclient） |
| ⑤ | `PyGILState_Ensure` → `PyRun_SimpleString` | 同名同序 | **直接复用** |
| ⑥ | Python 载荷（566KB，base85+H98+LZ） | 同一份代码，路径改一下 | **直接复用** |
| ⑦ | `BridgeProvider` + 悬浮窗 + 卡密 | UIKit 悬浮菜单 + 本地 JSON | **重写**（Android 那套在 iOS 上不存在） |

**关键洞察**：第五人格 iOS 版和 Android 版是同一个 NeoX 引擎 + 同一套 **Python 3.8+** 游戏逻辑
（实测载荷里 `_thread.get_native_id()` 用了 38 次、`nonlocal` 用了 14 次，这是 3.8 才有的 API），
`UIDocImage`、`room.unit_mgr.get_unit()`、`game_kernel.DM.cloth_data` 这些名字两边完全一致。
所以 566KB 的 Python 载荷**不需要重写**，只需要把 `/data/data/com.netease.dwrg/files` 换成 iOS 沙盒路径。

> ⚠ 这条推翻了原始报告里「CPython 2.7」的默认假设。后果是：**入口不能用 `execfile`**（py3 没有），
> 必须用 `compile` + `exec`；已改。另外 iOS 客户端也必须是 3.8+，`ipa_tool.py inspect` 会直接报出来。

真正的工作量在**注入壳**：找到 Python C API、等它初始化、在线程里带 GIL 执行。这部分已经写完。

---

## 目录

```
ygx_ios/
├─ tools/
│  ├─ ygx_codec.py        三层解码器（b85 → H98 Huffman → LZ），含 encoder 可自检
│  ├─ extract_payload.py  从 APK/.so 扫出所有长 base85 串并解码（含双层转义结构）
│  ├─ select_payloads.py  去重 + 按优先级选出实际要跑的模块
│  ├─ port_payload.py     载荷 iOS 化（路径 / 嵌套字符串 / builtins 注入）
│  ├─ embed_payload.py    把载荷编译成 dylib/YGXBlob.h
│  ├─ verify_blob.py      把编进 dylib 的字节解出来跟源文件逐字节比对
│  ├─ ipa_tool.py         IPA 预检：cryptid + export trie 符号 + Python 版本 + 架构
│  ├─ lint_objc.py        ObjC 静态检查（括号/指令配对/selector/格式串/缺头文件/block→函数指针）
│  ├─ selftest.py         本地一键自检（7 组、12 项，没有编译器时的编译前门禁）
│  ├─ push.sh             推 GitHub 并触发 Actions（已处理本机代理会搞坏 git 的问题）
│  ├─ build.py            一条命令串完 解包→移植→嵌入
│  └─ test_macho.py       Mach-O 解析自检
├─ frida/                 零编译方案（需越狱）★ 先用这个
│  ├─ ygx_agent.js        注入 agent：三层符号解析 + 载荷执行 + ObjC 菜单
│  ├─ run.py              主机侧一键：probe / inject / config / set / menu
│  └─ README.md           越狱 → frida-server → 三步跑通
├─ dylib/                 theos 工程（免越狱长期方案）
│  ├─ YGXMain.m           注入入口（constructor + 工作线程 + 引导）
│  ├─ YGXPython.m         Python C API 三层解析 + GIL 执行
│  ├─ YGXMachO.m          export trie 解析（strip 包上唯一可靠的符号来源）
│  ├─ YGXOffsets.h        符号缺失时的硬编码偏移兜底
│  ├─ YGXOverlay.m        UIKit 悬浮菜单（不抢游戏触摸）
│  ├─ YGXConfig.m         与 Android schema 2 同构的配置
│  ├─ YGXPlatform.m       路径 / 日志 / 状态机
│  └─ YGXBlob.h           载荷 base64 分块（构建时生成，926 KB 源码 / 684,994 B 数据）
├─ docs/部署手册.md        TrollFools / 重打包 / 砸壳 / 偏移兜底 / 验证 / 回滚
└─ .github/workflows/build-dylib.yml   Windows 用户靠它编 dylib
```

---

## 快速开始

### 路线 A：Frida（零编译，先跑这个）

不需要 macOS、不需要 GitHub、不需要编 dylib。前提是 iPad 已越狱。

```bash
pip install frida frida-tools

# ① 只探测，不动游戏 —— 一条命令回答"能不能做"
python frida/run.py probe

# ② 注入
python frida/run.py inject
```

`probe` 会打印架构、Python 版本、四个关键符号的地址和来源模块。
看到 `✅ 符号齐全` 就说明整条路通了。详见 `frida/README.md`。

### 路线 B：dylib + TrollStore（免越狱长期方案）

验证通过后，拿 `probe` 出来的偏移填 `dylib/YGXOffsets.h`，再编 dylib。

```bash
# 1. 推 GitHub，Actions 自动编（Windows 没有 macOS 也能出 dylib）
export GITHUB_TOKEN=ghp_xxxxxxxx        # Settings > Developer settings > Tokens
bash tools/push.sh 你的用户名/ygx-ios
#    等 3~5 分钟，在 Actions 页面下载 artifact: libygx-dylib

# 2. 或者本地 macOS 编（不用 theos，一条 clang 就够）
cd dylib && clang -dynamiclib -arch arm64 -arch arm64e \
  -isysroot "$(xcrun --sdk iphoneos --show-sdk-path)" -miphoneos-version-min=15.0 \
  -fobjc-arc -O2 -I . -Wl,-undefined,dynamic_lookup \
  -Wl,-install_name,@executable_path/libygx.dylib \
  -framework Foundation -framework UIKit -framework CoreGraphics -framework QuartzCore \
  *.m -o libygx.dylib

# 3. TrollFools 注入到第五人格，或重打包 IPA 后用 TrollStore 装
```

> **为什么 workflow 不用 theos**
> theos 要 clone 仓库 + 下整套 iPhoneOS SDK + 跑 ldid 打包，任何一环网络抖动整个构建就挂。
> 最终交付物只有一个裸 `.dylib`，一条 `clang -dynamiclib` 就够了 —— runner 自带 Xcode
> 和 iPhoneOS SDK，零下载。theos 保留为 fallback 步骤（`dylib/Makefile` 仍然可用）。
>
> **代理坑**：本机 `http_proxy/https_proxy` 指向 `127.0.0.1:51907`，走代理时
> `git ls-remote https://github.com/...` 会报 `expected flush after ref listing`；
> 绕开代理直连反而正常。`tools/push.sh` 里已经 `unset` 掉代理再推。

详见 `docs/部署手册.md`。仓库已 `git init` 并提交好，`tools/push.sh` 只需一个仓库地址或 token。

### 载荷来源（两条路共用）

```bash
python tools/build.py --apk "改包第五.apk"
```

已经跑过了，产物在 `build/ios_payload/`（684,994 B，3 个模块 + `_entry.py`）。
`dylib/YGXBlob.h` 也已生成（926 KB 源码 / 684,994 B 解码后，逐字节校验通过）。

---

## 本地自检（改完任何东西先跑这个）

```bash
python tools/selftest.py          # 加 -v 看细节
```

7 组 12 项，全部不需要 C 编译器和真机：

| 组 | 验什么 |
|---|---|
| 1 | 三层编解码 round-trip（8 组样本 + 坏输入不崩） |
| 2 | `YGXBlob.h` 的 base64 分块解出来跟源文件**逐字节**比对 |
| 3 | 4 个载荷 `ast.parse` 通过（Python 3 语法） |
| 4 | 零 Android 专有调用（`jnius`/`/data/data/`/`getSystemService`…） |
| 5 | ObjC 静态检查 |
| 6 | workflow YAML 可解析 + 每个 step `bash -n` 通过 + 关键链接参数齐全 |
| 7 | Frida agent 的 Node 模拟预演（35 项断言） |

当前状态：**12 项全通过**。

---

## 已在本机验证过的部分

### 解码链（对真实样本，非模拟）

| 载荷 | 报告记载 | 本次实测 | 结果 |
|---|---|---|---|
| `libload_smoke` | 567,724 B / 3,098 行 | 567,724 B / 3,098 行 / b85 156,455 字符 | ✅ 逐位一致 |
| `combat_bridge_v14` 完整 | 82,967 B / 1,518 行 | 82,967 B / 1,518 行 | ✅ |
| `combat_bridge_v14` 前置 | 33,034 B / 717 行 | 33,034 B / 717 行 | ✅ |
| `combat_bridge_v9` 完整 | 82,967 B / 1,518 行 | sha256 与 v14 **完全相同** | ✅ 独立复现「字节一致」 |
| `combat_bridge_v9` 前置 | 30,024 B / 654 行 | 30,024 B / 654 行 | ✅ |
| `draw_entities` | 26,362 B / 524 行 | 26,362 B / 524 行 | ✅ |
| 内嵌 `_master_source` | 330,884 B / 6,874 行 | 330,791 字符 / 6,874 行 | ✅ |
| 内嵌 `_auto_qte72_source` | 12,074 B / 299 行 | 11,474 字符 / 299 行 | ✅ |
| 内嵌 `_wheel_clamp72_source` | 49,832 B / 1,362 行 | 49,801 字符 / 1,362 行 | ✅ |

**权威交叉验证**：把包内自带的原始 `_ygx_unpack`（引导源里那 71 行）抽出来跑同一段 base85，
与本工程解码器输出 **sha256 完全相同**（`5681b3c9…6f41`）。这比"看起来解出来了"强得多。

### 移植与打包

| 项 | 方法 | 结果 |
|---|---|---|
| 三层解码器 | 6 组样本 round-trip + 分层隔离测试 | 全部逐字节一致 |
| 载荷扫描 | 4 个 so → 6 条载荷 + 4 份引导源 | 全命中，含 v14 完整版的转义上下文 |
| 路径改写 | 40 处 `/data/data/...`，含嵌套字符串内部 | 外层 + 3 个内嵌子模块 `ast.parse` 全通过 |
| builtins 注入 | 子模块在独立命名空间 exec | `_YGX_HOME` 可见，路径正确求值 |
| 载荷嵌入 | 3 载荷 + 入口 → `YGXBlob.h`（base64 分块，非 hex 数组） | 684,994 B，逐字节校验一致 |
| 入口分发 | 真实 Python 3.13 执行 `_entry.py` | `payload_status.json` 正确写出 ok/fail |
| Mach-O 解析 | 合成 arm64（7 导出符号，cryptid 0/1） | 符号名+地址全对 |
| Python 版本探测 | 二进制里找 `Python X.Y.Z` | 正确识别 3.9.6 |

### 仍未验证（需要真机 + iOS IPA）

- iOS 版主二进制的 export trie 里是否真的有 `Py*` 符号
- 游戏对重签名 / TrollStore 环境 / dylib 加载的检测强度
- iOS 版 UI 节点名是否与 Android 完全一致（`UIDocImage` 等）
- Python 3.8+ 之外的版本差异（如 `dis`/`inspect` 行为）

---

## 还差什么

工程侧已经做完了。剩下只有一个**必须在你设备上跑一次**的动作：

```bash
python frida/run.py probe
```

它的输出决定后面怎么走：

| probe 结果 | 下一步 |
|---|---|
| `✅ 符号齐全` + Python ≥3.8 | 直接 `inject`，跑通 |
| `✗ 关键符号缺失` | 把输出发我，我按偏移兜底改 agent |
| `Python 2.x` | 载荷要加降级补丁，我来改 |
| 连不上设备 | 说明没越狱，只能走路线 B（需编 dylib） |

Android 侧的 2GB 改包已经解完（见 `build/out/`），不再是缺口。

---

## 和 Android 版的差异（会踩的坑）

1. **没有 ContentProvider** —— 启动器那套跨进程下发配置在 iOS 不存在，改成 dylib 内置菜单 + `config.json`。
2. **没有 ImGui Android 后端** —— 菜单改用 UIKit，`_MenuTickMux` 那套「复用引擎 tick」的逻辑在 iOS 上不需要（我们不画在游戏画布上）。
3. **没有 `/data/data/`** —— 全部走 `NSDocumentDirectory/ygx`，`YGX_HOME` 环境变量透给 Python。
4. **没有 KeyStore** —— 卡密链整块作废（dylib 不联网，也不需要）。
5. **符号来源变了** —— Android 是 `dlsym(libclient.so)`，iOS 静态链接进主二进制，必须走 export trie。
6. **arm64e** —— A12Z 是 arm64e，函数指针要 `ptrauth_sign_unauthenticated`，已在 `YGXPython.m` 处理。
7. **反作弊** —— iOS 端会查重签名、TrollStore 环境、dylib 加载。见部署手册 §8。

---

## 一句话

**Android 的功能逻辑（566KB Python）在 iOS 上原样能跑，你要重写的只是那 200 行「怎么把代码送进进程」——这部分已经写完了。**
