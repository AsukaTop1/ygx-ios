//
//  YGXMachO.h
//  在已加载的 Mach-O 镜像里按名字查符号地址。
//
//  为什么不用 dlsym 就够：
//    网易把 CPython 静态链进主二进制后通常会 strip 掉 symtab，但仍必须保留
//    export trie（否则动态链接器无法绑定）。所以 export trie 是唯一在
//    release 包上仍然可用的符号来源，dlsym 只是它的上层封装。
//
#ifndef YGX_MACHO_H
#define YGX_MACHO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// 在所有已加载镜像的 export trie 里查找 name，返回未签名的函数地址（可为 NULL）
void *YGXLookupExport(const char *name);

/// 返回主可执行文件的 mach header（image index 0）
const void *YGXMainHeader(void);

/// 返回主可执行文件的 slide
intptr_t YGXMainSlide(void);

/// 调试用：把名字里含 needle 的导出符号全部回调出来（最多 max 个）
void YGXDumpExports(const char *needle, int max,
                    void (*cb)(const char *name, void *addr, void *ctx),
                    void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* YGX_MACHO_H */
