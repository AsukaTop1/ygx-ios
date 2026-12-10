/*
 *  ygx_agent.js —— 第五人格 iOS 注入 agent（Frida，零编译）
 *
 *  为什么走这条路：
 *    编 dylib 需要 macOS + theos + iOS SDK，本机没有；推 GitHub Actions 需要
 *    账号和网络。而 Frida 的 JS agent 直接跑在游戏进程里，能力等价于 dylib：
 *    同样 dlsym/export trie 找 Py*，同样 PyGILState_Ensure + PyRun_SimpleString。
 *
 *  用法（主机侧见 frida/run.py）：
 *    frida -U -f com.netease.dwrg -l ygx_agent.js
 *
 *  与 Android 侧链路对照：
 *    JNI_OnLoad 起线程            -> setImmediate + 轮询
 *    dlopen("libclient.so")       -> Module.getGlobalExportByName
 *    dlsym(Py*)                   -> 同上（Frida 解析 export trie）
 *    PyGILState_Ensure/Release    -> NativeFunction
 *    PyRun_SimpleString           -> NativeFunction
 *    .request 文件轮询             -> HOME/config.json
 */
'use strict';

/* ------------------------------------------------------------------ *
 *  0. 路径：必须落在 App 自己的沙盒里
 *
 *  踩过的坑：最初写死 /var/mobile/ygx。文件确实 push 得上去（frida-server 是
 *  root），但游戏进程是沙盒进程，它 open("/var/mobile/ygx/payload/_entry.py")
 *  会直接 EPERM —— 沙盒按进程生效，跟文件属主无关。
 *
 *  正确做法：从进程内部问 NSHomeDirectory()，拿到的就是本 App 的容器根，
 *  Documents 子目录一定可读写。载荷通过 RPC 以 base64 传进来，由 agent 在
 *  进程内写盘，全程不越出沙盒。
 * ------------------------------------------------------------------ */
const TAG = '[ygx]';

function log(msg) { console.log(TAG + ' ' + msg); }
function warn(msg) { console.log(TAG + ' !! ' + msg); }

function sandboxRoot() {
    // ① NSHomeDirectory() —— Foundation 导出的 C 符号
    try {
        const p = Module.findExportByName ? Module.findExportByName(null, 'NSHomeDirectory') : null;
        if (p) {
            const f = new NativeFunction(p, 'pointer', []);
            const s = f();
            if (s && !s.isNull()) {
                let str = null;
                try { str = new ObjC.Object(s).toString(); } catch (e) { str = null; }
                if (str && str.charAt(0) === '/') return str;
            }
        }
    } catch (e) { /* 继续 */ }

    // ② NSProcessInfo.environment["HOME"]
    try {
        if (ObjC.available) {
            const env = ObjC.classes.NSProcessInfo.processInfo().environment();
            const h = env.objectForKey_('HOME');
            if (h && !h.isNull()) {
                const hs = h.toString();
                if (hs && hs.charAt(0) === '/') return hs;
            }
        }
    } catch (e) { /* 继续 */ }

    return null;
}

const SANDBOX = sandboxRoot();
const HOME = SANDBOX ? (SANDBOX + '/Documents/ygx') : '/var/mobile/ygx';
const PAYLOAD = HOME + '/payload';

if (!SANDBOX) {
    // 拿不到沙盒路径说明环境不对（比如被别的东西加载了），用兜底路径继续跑，
    // 后面写盘失败会在日志里明说。
    warn('未能解析沙盒根目录，退回 ' + HOME);
}

/* ------------------------------------------------------------------ *
 *  0.1 文件工具
 * ------------------------------------------------------------------ */
function ensureDir(path) {
    const parts = path.split('/').filter(Boolean);
    let cur = '';
    for (let i = 0; i < parts.length; i++) {
        cur += '/' + parts[i];
        try {
            const st = new File(cur, 'r');
            st.close();
        } catch (e) {
            // 不存在就建
            try {
                const d = new File(cur, 'w');
                d.close();
            } catch (e2) { /* 目录已存在或无权限 */ }
        }
    }
}

function writeFile(path, text) {
    try {
        const f = new File(path, 'w');
        f.write(text);
        f.flush();
        f.close();
        return true;
    } catch (e) {
        warn('write ' + path + ' failed: ' + e);
        return false;
    }
}

/* base64 解码：Frida 没有内置实现，自己写一个表驱动的。
   570KB 载荷解出来大约 10~30ms，可以接受。 */
const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_REV = (function () {
    const t = new Int16Array(256);
    for (let i = 0; i < 256; i++) t[i] = -1;
    for (let i = 0; i < B64_CHARS.length; i++) t[B64_CHARS.charCodeAt(i)] = i;
    t[61] = -2;                       // '='
    return t;
})();

function b64decode(s) {
    const out = new Uint8Array((s.length * 3) >> 2);
    let n = 0, buf = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
        const v = B64_REV[s.charCodeAt(i) & 0xff];
        if (v < 0) continue;          // '=' / 换行 / 非法字符
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (buf >> bits) & 0xff;
        }
    }
    return out.subarray(0, n);
}

function writeBinary(path, bytes) {
    try {
        const ab = new ArrayBuffer(bytes.length);
        const u8 = new Uint8Array(ab);
        for (let i = 0; i < bytes.length; i++) u8[i] = bytes[i];
        const f = new File(path, 'wb');
        f.write(ab);
        f.flush();
        f.close();
        return true;
    } catch (e) {
        warn('writeBinary ' + path + ' failed: ' + e);
        return false;
    }
}

/* 手写 UTF-8 解码：不用 escape()/unescape()（Annex B 全局，不同 JS 引擎
   行为不完全一致），也不用 TextDecoder（Frida 的运行时不一定有）。 */
function utf8decode(u8) {
    let s = '';
    let i = 0;
    while (i < u8.length) {
        const b = u8[i++];
        let cp;
        if (b < 0x80) {
            cp = b;
        } else if (b >= 0xC2 && b < 0xE0) {
            cp = ((b & 0x1F) << 6) | (u8[i++] & 0x3F);
        } else if (b >= 0xE0 && b < 0xF0) {
            cp = ((b & 0x0F) << 12) | ((u8[i++] & 0x3F) << 6) | (u8[i++] & 0x3F);
        } else if (b >= 0xF0) {
            cp = ((b & 0x07) << 18) | ((u8[i++] & 0x3F) << 12)
                | ((u8[i++] & 0x3F) << 6) | (u8[i++] & 0x3F);
        } else {
            cp = 0xFFFD;
        }
        if (cp > 0xFFFF) {
            cp -= 0x10000;
            s += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
        } else {
            s += String.fromCharCode(cp);
        }
    }
    return s;
}

function readFileText(path) {
    try {
        const f = new File(path, 'r');
        const buf = f.readAllBytes ? f.readAllBytes() : null;
        f.close();
        if (!buf) return null;
        return utf8decode(new Uint8Array(buf));
    } catch (e) {
        return null;
    }
}

/* ------------------------------------------------------------------ *
 *  1. 符号解析（三层：全局导出 -> 逐模块导出 -> 硬编码偏移）
 * ------------------------------------------------------------------ */
const symCache = {};

function globalExport(name) {
    try {
        if (Module.getGlobalExportByName) return Module.getGlobalExportByName(name);
    } catch (e) { /* 老版本 */ }
    return Module.findExportByName(null, name);
}

function findSym(name) {
    if (Object.prototype.hasOwnProperty.call(symCache, name)) return symCache[name];

    let addr = globalExport(name);
    let from = addr ? 'global' : null;

    if (!addr) {
        const mods = Process.enumerateModules();
        for (let i = 0; i < mods.length; i++) {
            let exps;
            try { exps = mods[i].enumerateExports(); } catch (e) { continue; }
            for (let j = 0; j < exps.length; j++) {
                if (exps[j].name === name) {
                    addr = exps[j].address;
                    from = mods[i].name;
                    break;
                }
            }
            if (addr) break;
        }
    }

    const r = addr ? { addr: addr, from: from } : null;
    symCache[name] = r;
    return r;
}

const WANTED = [
    'Py_IsInitialized', 'PyGILState_Ensure', 'PyGILState_Release',
    'PyRun_SimpleString', 'PyRun_SimpleStringFlags',
    'PyEval_GetBuiltins', 'Py_GetVersion', 'PyImport_ImportModule'
];

function probeSymbols() {
    const out = {};
    WANTED.forEach(n => {
        const s = findSym(n);
        out[n] = s ? { addr: s.addr.toString(), from: s.from } : null;
    });
    return out;
}

/* ------------------------------------------------------------------ *
 *  2. Python 版本
 * ------------------------------------------------------------------ */
function pyVersion() {
    const s = findSym('Py_GetVersion');
    if (s) {
        try {
            const f = new NativeFunction(s.addr, 'pointer', []);
            const p = f();
            if (p && !p.isNull()) return p.readUtf8String();
        } catch (e) { /* 继续用扫描 */ }
    }
    // 退路：在 r-- 段里找 "3.x.x ("
    try {
        const pat = '33 2e ?? 2e ??';
        const ranges = Process.enumerateRanges('r--');
        for (let i = 0; i < ranges.length && i < 400; i++) {
            let hits;
            try { hits = Memory.scanSync(ranges[i].base, Math.min(ranges[i].size, 0x400000), pat); }
            catch (e) { continue; }
            if (hits.length) {
                try { return hits[0].address.readUtf8String(32); } catch (e) { }
            }
        }
    } catch (e) { }
    return null;
}

/* ------------------------------------------------------------------ *
 *  3. 等待 Python 初始化
 * ------------------------------------------------------------------ */
let pyState = { ready: false, checked: 0 };

function pyIsReady() {
    const s = findSym('Py_IsInitialized');
    if (s) {
        try {
            const f = new NativeFunction(s.addr, 'int', []);
            return f() !== 0;
        } catch (e) { return false; }
    }
    // 没有 Py_IsInitialized：靠符号齐 + 时间兜底
    const run = findSym('PyRun_SimpleString') || findSym('PyRun_SimpleStringFlags');
    const ens = findSym('PyGILState_Ensure');
    if (!run || !ens) return false;
    pyState.checked++;
    return pyState.checked > 15;   // ~15 * 200ms = 3s
}

/* ------------------------------------------------------------------ *
 *  4. 执行 Python
 * ------------------------------------------------------------------ */
function runPy(source) {
    const run = findSym('PyRun_SimpleString') || findSym('PyRun_SimpleStringFlags');
    if (!run) throw new Error('PyRun_SimpleString 未解析到');

    const ens = findSym('PyGILState_Ensure');
    const rel = findSym('PyGILState_Release');

    const fRun = new NativeFunction(run.addr, 'int', ['pointer']);
    const buf = Memory.allocUtf8String(source);

    if (ens && rel) {
        const fEns = new NativeFunction(ens.addr, 'int', []);
        const fRel = new NativeFunction(rel.addr, 'void', ['int']);
        const gil = fEns();
        let rc;
        try {
            rc = fRun(buf);
        } finally {
            fRel(gil);
        }
        return rc;
    }
    return fRun(buf);
}

/* ------------------------------------------------------------------ *
 *  5. 载荷引导
 * ------------------------------------------------------------------ */
function buildBootstrap() {
    const entry = PAYLOAD + '/_entry.py';
    return [
        'import os, sys, traceback',
        'os.environ["YGX_HOME"] = r"' + HOME + '"',
        'for _p in (r"' + HOME + '", r"' + PAYLOAD + '"):',
        '    if _p not in sys.path:',
        '        sys.path.insert(0, _p)',
        '_e = r"' + entry + '"',
        'try:',
        '    _c = compile(open(_e, "rb").read(), _e, "exec")',
        '    exec(_c, {"__name__": "__ygx_entry__", "__file__": _e})',
        'except Exception:',
        '    traceback.print_exc()'
    ].join('\n');
}

/* ------------------------------------------------------------------ *
 *  6. 状态回写
 * ------------------------------------------------------------------ */
function writeStatus(obj) {
    obj.frida = Frida.version;
    obj.arch = Process.arch;
    obj.ts = Date.now();
    writeFile(HOME + '/status.json', JSON.stringify(obj, null, 2));
}

/* ------------------------------------------------------------------ *
 *  7. 菜单（ObjC 桥接，可拖动按钮 + 开关列表）
 * ------------------------------------------------------------------ */
const CONFIG_KEYS = [
    ['name_enabled', '昵称改写'],
    ['id_enabled', 'ID 显示'],
    ['rank_enabled', '段位徽章'],
    ['model_enabled', '皮肤模型'],
    ['tags_enabled', '称号标签'],
    ['currency_enabled', '商店价格'],
    ['curtain_enabled', '档案幕布'],
    ['auto_qte_enabled', '密码机自动校准'],
    ['wheel_clamp_enabled', '破轮落点夹']
];

function readConfig() {
    const txt = readFileText(HOME + '/config.json');
    if (!txt) return {};
    try { return JSON.parse(txt); } catch (e) { return {}; }
}

function writeConfig(cfg) {
    cfg.schema = 2;
    cfg.platform = 'ios';
    writeFile(HOME + '/config.json', JSON.stringify(cfg, null, 2));
}

function toggleConfig(key) {
    const cfg = readConfig();
    cfg[key] = !cfg[key];
    writeConfig(cfg);
    log('config ' + key + ' = ' + cfg[key]);
    return cfg[key];
}

let ui = null;

function buildMenu() {
    if (ui || !ObjC.available) return;
    try {
        const UIWindow = ObjC.classes.UIWindow;
        const UIButton = ObjC.classes.UIButton;
        const UIColor = ObjC.classes.UIColor;
        const UIScreen = ObjC.classes.UIScreen;
        const UIView = ObjC.classes.UIView;

        const bounds = UIScreen.mainScreen().bounds();
        const W = bounds[1][0].valueOf();
        const H = bounds[1][1].valueOf();

        const win = UIWindow.alloc().initWithFrame(bounds);
        win.setWindowLevel_(2000);
        win.setBackgroundColor_(UIColor.clearColor());

        const btn = UIButton.buttonWithType_(1);   // custom
        const size = 48;
        btn.setFrame_([[W - size - 16, H * 0.42], [size, size]]);
        btn.setTitle_forState_('YGX', 0);
        btn.setTitleColor_forState_(UIColor.whiteColor(), 0);
        btn.titleLabel().setFont_(ObjC.classes.UIFont.boldSystemFontOfSize_(11));
        btn.layer().setCornerRadius_(size / 2);
        btn.layer().setMasksToBounds_(true);
        btn.setBackgroundColor_(UIColor.colorWithRed_green_blue_alpha_(0.13, 0.16, 0.22, 0.92));

        // 拖动
        const pan = ObjC.classes.UIPanGestureRecognizer.alloc()
            .initWithTarget_action_(new ObjC.Block({
                retType: 'void',
                argTypes: ['object'],
                implementation: function (g) {
                    const v = win.rootViewController().view();
                    const t = g.translationInView_(v);
                    const f = btn.frame();
                    btn.setFrame_([[f[0][0].valueOf() + t[0].valueOf(),
                                    f[0][1].valueOf() + t[1].valueOf()],
                                   [f[1][0].valueOf(), f[1][1].valueOf()]]);
                    g.setTranslation_inView_([0, 0], v);
                }
            }), ObjC.selector('handlePan:'));
        btn.addGestureRecognizer_(pan);

        // 点击 -> 开关列表
        btn.addTarget_action_forControlEvents_(new ObjC.Block({
            retType: 'void',
            argTypes: ['object'],
            implementation: function () { showMenu(); }
        }), ObjC.selector('onTap'), 1 << 6);   // TouchUpInside

        const vc = ObjC.classes.UIViewController.alloc().init();
        vc.view().setBackgroundColor_(UIColor.clearColor());
        vc.view().addSubview_(btn);
        win.setRootViewController_(vc);
        win.setHidden_(false);

        ui = { win: win, btn: btn };
        log('menu installed');
    } catch (e) {
        warn('menu failed: ' + e);
    }
}

function showMenu() {
    try {
        const cfg = readConfig();
        const Alert = ObjC.classes.UIAlertController;
        const AlertStyle = 0;   // actionSheet

        const alert = Alert.alertControllerWithTitle_message_preferredStyle_(
            'YGX  iOS', '当前 Python: ' + (pyVersion() || '未知'), AlertStyle);

        CONFIG_KEYS.forEach(function (kv) {
            const key = kv[0], title = kv[1];
            const on = !!cfg[key];
            const action = ObjC.classes.UIAlertAction
                .actionWithTitle_style_handler_((on ? '✓ ' : '　') + title, 0,
                    new ObjC.Block({
                        retType: 'void', argTypes: ['object'],
                        implementation: function () {
                            toggleConfig(key);
                            runPy('try:\n import ygx_ios_reload\nexcept Exception:\n pass');
                        }
                    }));
            alert.addAction_(action);
        });

        alert.addAction_(ObjC.classes.UIAlertAction
            .actionWithTitle_style_handler_('关闭', 1, null));

        // iPad 必须给 popover 锚点，否则崩
        const pop = alert.popoverPresentationController();
        if (pop) {
            pop.setSourceView_(ui.btn);
            pop.setSourceRect_(ui.btn.bounds());
            pop.setPermittedArrowDirections_(0);
        }

        ui.win.rootViewController().presentViewController_animated_completion_(alert, true, null);
    } catch (e) {
        warn('showMenu failed: ' + e);
    }
}

/* ------------------------------------------------------------------ *
 *  8. 主流程
 * ------------------------------------------------------------------ */
let injected = false;

function tick() {
    if (injected) return;
    if (!pyIsReady()) {
        setTimeout(tick, 200);
        return;
    }
    injected = true;

    const ver = pyVersion();
    log('python ready: ' + (ver || 'version unknown'));

    const syms = probeSymbols();
    writeStatus({
        phase: 'python_ready',
        python: ver,
        symbols: syms,
        home: HOME
    });

    try {
        const rc = runPy(buildBootstrap());
        log('bootstrap rc = ' + rc);
        writeStatus({
            phase: rc === 0 ? 'running' : 'bootstrap_failed',
            python: ver,
            bootstrap_rc: rc,
            symbols: syms
        });
    } catch (e) {
        warn('bootstrap threw: ' + e);
        writeStatus({ phase: 'bootstrap_error', error: String(e), python: ver });
    }
}

/* ------------------------------------------------------------------ *
 *  9. RPC（给 run.py 用）
 * ------------------------------------------------------------------ */
rpc.exports = {
    probe: function () {
        return {
            python: pyVersion(),
            ready: pyIsReady(),
            symbols: probeSymbols(),
            arch: Process.arch,
            modules: Process.enumerateModules().length
        };
    },
    /** 报告实际生效的路径，主机侧据此判断沙盒是否解析成功 */
    paths: function () {
        return { sandbox: SANDBOX, home: HOME, payload: PAYLOAD };
    },
    /** 把载荷写进 App 沙盒（base64 传输，进程内落盘，不越沙盒） */
    pushfile: function (name, b64) {
        if (!name || typeof b64 !== 'string') return { ok: false, err: 'bad args' };
        ensureDir(PAYLOAD);
        const bytes = b64decode(b64);
        const path = PAYLOAD + '/' + name;
        const ok = writeBinary(path, bytes);
        return { ok: ok, path: path, size: bytes.length };
    },
    inject: function () {
        injected = false;
        tick();
        return true;
    },
    run: function (src) { return runPy(src); },
    menu: function () {
        ObjC.schedule(ObjC.mainQueue, buildMenu);
        return true;
    },
    config: function () { return readConfig(); },
    setconfig: function (key, val) {
        const c = readConfig(); c[key] = val; writeConfig(c); return c;
    }
};

/* ------------------------------------------------------------------ *
 *  10. 启动
 * ------------------------------------------------------------------ */
setImmediate(function () {
    log('agent loaded, pid=' + Process.id + ' arch=' + Process.arch);
    log('sandbox = ' + (SANDBOX || '(未解析)'));

    ensureDir(HOME);
    ensureDir(PAYLOAD);
    ensureDir(HOME + '/capture');

    try {
        const d = new File(HOME + '/.probe', 'w');
        d.write('ok'); d.flush(); d.close();
    } catch (e) {
        warn('HOME ' + HOME + ' 不可写: ' + e);
    }

    writeStatus({ phase: 'loaded' });
    tick();
    ObjC.schedule(ObjC.mainQueue, function () {
        setTimeout(buildMenu, 4000);
    });
});
