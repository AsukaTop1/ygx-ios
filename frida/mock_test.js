/*
 *  mock_test.js —— 在没有设备的情况下预演 ygx_agent.js 的逻辑
 *
 *  用 Node 模拟 Frida 运行时（Module / Process / Memory / NativeFunction /
 *  File / ObjC / rpc），加载真实 agent 源码，验证：
 *    · 沙盒路径是否从 NSHomeDirectory() 正确推导
 *    · 符号三层解析是否命中
 *    · tick() 能否走到 running
 *    · bootstrap 源码是否拼对
 *    · config 读写是否闭环
 *    · pushfile 的 base64 解码 + 二进制落盘是否字节正确
 *
 *  node frida/mock_test.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const AGENT = path.join(__dirname, 'ygx_agent.js');
const src = fs.readFileSync(AGENT, 'utf8');

/* ---------------- 模拟文件系统 ---------------- */
const fakeFS = new Map();

function bytesToString(data) {
    if (typeof data === 'string') return data;
    let u8 = null;
    if (data && data.byteLength !== undefined) {
        u8 = new Uint8Array(data.buffer || data, data.byteOffset || 0, data.byteLength);
    } else if (Array.isArray(data)) {
        u8 = Uint8Array.from(data);
    }
    if (!u8) return '';
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return s;
}

class FakeFile {
    constructor(p, mode) {
        this.path = p;
        if (mode === 'r' || mode === 'rb') {
            if (!fakeFS.has(p)) throw new Error('no such file: ' + p);
            this.buf = fakeFS.get(p);
        } else {
            this.buf = '';
            fakeFS.set(p, '');
        }
        this.mode = mode;
    }
    write(data) { this.buf += bytesToString(data); fakeFS.set(this.path, this.buf); }
    flush() { }
    close() { }
    readAllBytes() {
        const s = fakeFS.get(this.path) || '';
        const ab = new ArrayBuffer(s.length);
        const u8 = new Uint8Array(ab);
        for (let i = 0; i < s.length; i++) u8[i] = s.charCodeAt(i) & 0xff;
        return ab;
    }
}

/* ---------------- 模拟 Frida ---------------- */
const calls = { runPy: [], native: 0 };

// 模拟 App 沙盒容器根
const SANDBOX = '/var/mobile/Containers/Data/Application/8F2A1C3E-DATA';
const EXPECT_HOME = SANDBOX + '/Documents/ygx';
const EXPECT_PAYLOAD = EXPECT_HOME + '/payload';

function makePtr(addr, name, str) {
    return {
        _addr: addr, _name: name, _str: str,
        toString() { return '0x' + addr.toString(16); },
        isNull() { return addr === 0; },
        readUtf8String(n) { return '3.9.6 (default, Nov 2023)'; }
    };
}

const EXPORTS = {
    'NSHomeDirectory': 0x2000,
    'Py_IsInitialized': 0x1000,
    'PyGILState_Ensure': 0x1010,
    'PyGILState_Release': 0x1020,
    'PyRun_SimpleString': 0x1030,
    'PyEval_GetBuiltins': 0x1040,
    'Py_GetVersion': 0x1050,
    'PyImport_ImportModule': 0x1060
};

const sandbox = {
    console: {
        log: (...a) => { sandbox.__logs.push(a.join(' ')); }
    },
    __logs: [],
    setTimeout: (fn, ms) => { return 0; },   // 不真的定时
    setImmediate: (fn) => { fn(); },
    Date,
    JSON,
    Uint8Array,
    Int16Array,
    ArrayBuffer,
    Object,
    String,
    Error,

    Frida: { version: '16.2.1' },

    Process: {
        id: 4321,
        arch: 'arm64',
        enumerateModules() {
            return [{
                name: 'IdentityV',
                enumerateExports() {
                    return Object.keys(EXPORTS)
                        .filter(n => n !== 'NSHomeDirectory')
                        .map(n => ({ name: n, address: makePtr(EXPORTS[n], n) }));
                }
            }];
        },
        enumerateRanges() { return []; }
    },

    Module: {
        getGlobalExportByName(n) {
            return EXPORTS[n] && n !== 'NSHomeDirectory'
                ? makePtr(EXPORTS[n], n) : null;
        },
        findExportByName(mod, n) {
            if (n === 'NSHomeDirectory') return makePtr(EXPORTS[n], n, SANDBOX);
            return EXPORTS[n] ? makePtr(EXPORTS[n], n) : null;
        }
    },

    Memory: {
        allocUtf8String(s) {
            calls.runPy.push(s);
            return { readUtf8String: () => s, isNull: () => false };
        },
        scanSync() { return []; }
    },

    NativeFunction: function (addr, ret, args) {
        calls.native++;
        const name = addr && addr._name;
        return function () {
            if (name === 'NSHomeDirectory') return makePtr(0x2000, 'NSHomeDirectory', SANDBOX);
            if (name === 'Py_IsInitialized') return 1;
            if (name === 'PyGILState_Ensure') return 7;
            if (name === 'PyRun_SimpleString') return 0;
            if (name === 'Py_GetVersion') return makePtr(0x9999, 'Py_GetVersion');
            return 0;
        };
    },

    File: FakeFile,

    ObjC: {
        available: false,
        // sandboxRoot() 的 ① 分支会 new ObjC.Object(ptr)
        Object: function (ptr) {
            this.toString = function () { return (ptr && ptr._str) || ''; };
            this.isNull = function () { return !ptr || ptr.isNull(); };
        },
        classes: {},
        schedule() { },
        mainQueue: {}
    },

    rpc: { exports: {} }
};

sandbox.globalThis = sandbox;

/* ---------------- 跑 ---------------- */
const ctx = vm.createContext(sandbox);
try {
    vm.runInContext(src, ctx, { filename: 'ygx_agent.js' });
} catch (e) {
    console.error('agent 加载失败:', e.message);
    console.error(e.stack);
    process.exit(1);
}

const logs = sandbox.__logs;
const exports_ = sandbox.rpc.exports;

let pass = 0, fail = 0;
function check(name, cond, extra) {
    if (cond) { pass++; console.log('  ✓ ' + name); }
    else { fail++; console.log('  ✗ ' + name + (extra ? '  -> ' + extra : '')); }
}

console.log('== mock 预演 ==\n');

/* ---- 1. RPC 面 ---- */
check('rpc.exports 已导出', !!exports_ && typeof exports_ === 'object');
const RPC_KEYS = ['probe', 'inject', 'run', 'menu', 'config', 'setconfig', 'paths', 'pushfile'];
check('rpc 方法齐全: ' + RPC_KEYS.join('/'),
    RPC_KEYS.every(k => typeof exports_[k] === 'function'),
    Object.keys(exports_ || {}).join(','));

/* ---- 2. 沙盒路径 ---- */
const P = exports_.paths();
check('paths.sandbox 来自 NSHomeDirectory', P.sandbox === SANDBOX, P.sandbox);
check('paths.home 落在 Documents/ygx', P.home === EXPECT_HOME, P.home);
check('paths.payload 是 home/payload', P.payload === EXPECT_PAYLOAD, P.payload);
check('路径不是写死的 /var/mobile/ygx', P.home.indexOf('/var/mobile/ygx') !== 0, P.home);

/* ---- 3. probe ---- */
const p = exports_.probe();
check('probe.python 拿到版本', /3\.9\.6/.test(p.python || ''), p.python);
check('probe.ready = true', p.ready === true, String(p.ready));
check('probe.arch = arm64', p.arch === 'arm64');
const syms = p.symbols || {};
const REQUIRED = ['Py_IsInitialized', 'PyGILState_Ensure', 'PyGILState_Release', 'PyRun_SimpleString'];
const missing = REQUIRED.filter(k => !syms[k]);
check('必需符号全部命中', missing.length === 0, missing.join(','));
check('PyRun_SimpleString 来源是 global 或模块名',
    syms.PyRun_SimpleString && (syms.PyRun_SimpleString.from === 'global'
        || syms.PyRun_SimpleString.from === 'IdentityV'),
    syms.PyRun_SimpleString && syms.PyRun_SimpleString.from);

/* ---- 4. 引导流程 ---- */
check('tick 走到了 runPy（bootstrap 已执行）', calls.runPy.length > 0, 'calls=' + calls.runPy.length);
const boot = calls.runPy[calls.runPy.length - 1] || '';
check('bootstrap 含 YGX_HOME', boot.indexOf('YGX_HOME') >= 0);
check('bootstrap 里的 HOME 是沙盒路径', boot.indexOf(EXPECT_HOME) >= 0,
    boot.split('\n').slice(0, 3).join(' | '));
check('bootstrap 用 compile+exec（py3 无 execfile）',
    boot.indexOf('compile(') >= 0 && boot.indexOf('execfile') < 0);
check('bootstrap 指向 _entry.py', boot.indexOf('_entry.py') >= 0);

/* ---- 5. status.json ---- */
const st = fakeFS.get(EXPECT_HOME + '/status.json');
check('status.json 已写入沙盒', !!st, st ? '' : '未生成');
if (st) {
    let obj = null;
    try { obj = JSON.parse(st); } catch (e) { }
    check('status.json 是合法 JSON', !!obj);
    check('status.phase = running', obj && obj.phase === 'running', obj && obj.phase);
}

/* ---- 6. pushfile（base64 -> 二进制落盘） ---- */
const sample = 'hello ygx \u4e2d\u6587 payload';
const sampleB64 = Buffer.from(sample, 'utf8').toString('base64');
const pr = exports_.pushfile('demo.bin', sampleB64);
check('pushfile 返回 ok', pr && pr.ok === true, JSON.stringify(pr));
check('pushfile 目标路径在沙盒内', pr && pr.path === EXPECT_PAYLOAD + '/demo.bin', pr && pr.path);
check('pushfile 字节数正确', pr && pr.size === Buffer.byteLength(sample, 'utf8'),
    pr && pr.size + ' vs ' + Buffer.byteLength(sample, 'utf8'));
const written = fakeFS.get(EXPECT_PAYLOAD + '/demo.bin');
check('pushfile 落盘内容字节一致',
    written === Buffer.from(sample, 'utf8').toString('latin1'),
    written ? 'len=' + written.length : 'missing');

// 边界：带 padding 的 base64、空串
const e1 = exports_.pushfile('pad1.bin', 'YQ==');          // "a"
const e2 = exports_.pushfile('pad2.bin', 'YWI=');          // "ab"
const e3 = exports_.pushfile('pad3.bin', 'YWJj');          // "abc"
check('base64 单字节 padding 正确', fakeFS.get(EXPECT_PAYLOAD + '/pad1.bin') === 'a',
    JSON.stringify(fakeFS.get(EXPECT_PAYLOAD + '/pad1.bin')));
check('base64 双字节 padding 正确', fakeFS.get(EXPECT_PAYLOAD + '/pad2.bin') === 'ab',
    JSON.stringify(fakeFS.get(EXPECT_PAYLOAD + '/pad2.bin')));
check('base64 无 padding 正确', fakeFS.get(EXPECT_PAYLOAD + '/pad3.bin') === 'abc',
    JSON.stringify(fakeFS.get(EXPECT_PAYLOAD + '/pad3.bin')));
check('pushfile 拒绝非法参数', exports_.pushfile('', '').ok === false);

/* ---- 7. config 闭环 ---- */
const c0 = exports_.config();
check('config 初始为空对象', c0 && typeof c0 === 'object' && !Array.isArray(c0));
const c1 = exports_.setconfig('wheel_clamp_enabled', true);
check('setconfig 写入生效', c1.wheel_clamp_enabled === true);
const cfgPath = EXPECT_HOME + '/config.json';
check('config.json 落盘', !!fakeFS.get(cfgPath));
check('config 带 schema=2', JSON.parse(fakeFS.get(cfgPath)).schema === 2);
check('config 带 platform=ios', JSON.parse(fakeFS.get(cfgPath)).platform === 'ios');

/* ---- 8. 日志 ---- */
check('有 [ygx] 日志输出', logs.some(l => l.indexOf('[ygx]') >= 0));
check('日志包含 python ready', logs.some(l => l.indexOf('python ready') >= 0),
    logs.filter(l => l.indexOf('ready') >= 0).join(' | '));
check('日志报告了沙盒路径', logs.some(l => l.indexOf('sandbox = ' + SANDBOX) >= 0),
    logs.filter(l => l.indexOf('sandbox') >= 0).join(' | '));

console.log(`\n== ${pass} 通过 / ${fail} 失败 ==`);
if (fail) process.exit(2);
