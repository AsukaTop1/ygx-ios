//
//  YGXOffsets.h
//  最后一道兜底：当 dlsym 与 export trie 都拿不到符号时，用硬编码偏移。
//
//  怎么填：
//    1. 设备越狱 + Frida attach 到 IdentityV
//    2. frida -U -n IdentityV
//       > var m = Process.findModuleByName("IdentityV");
//       > m.enumerateExports().filter(e => /PyRun_SimpleString|PyGILState|Py_IsInitialized/.test(e.name))
//    3. 把 address - m.base 的结果填进下表
//    4. 同 App 版本可复用；换版本必须重取
//
//  偏移填 0 表示不使用该兜底。
//
#ifndef YGX_OFFSETS_H
#define YGX_OFFSETS_H

#include <stdint.h>
#include <string.h>

typedef struct {
    const char *name;
    intptr_t    offset;   // 相对主二进制 mach header 的 vmaddr 偏移
} YGXOffsetEntry;

static const YGXOffsetEntry kYGXOffsets[] = {
    // 示例（未填写）：
    // { "PyRun_SimpleString", 0x0 },
    // { "PyGILState_Ensure",  0x0 },
    // { "PyGILState_Release", 0x0 },
    // { "Py_IsInitialized",   0x0 },
    { NULL, 0 }
};

static inline intptr_t YGXHardcodedOffset(const char *name)
{
    if (!name) return 0;
    for (int i = 0; kYGXOffsets[i].name; i++) {
        if (kYGXOffsets[i].offset &&
            strcmp(kYGXOffsets[i].name, name) == 0) {
            return kYGXOffsets[i].offset;
        }
    }
    return 0;
}

#endif /* YGX_OFFSETS_H */
