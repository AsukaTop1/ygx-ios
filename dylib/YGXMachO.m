//
//  YGXMachO.m
//
#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <stdlib.h>
#import "YGXMachO.h"

#ifndef LC_DYLD_EXPORTS_TRIE
#define LC_DYLD_EXPORTS_TRIE 0x80000033
#endif

#define EXPORT_SYMBOL_FLAGS_REEXPORT          0x08
#define EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER 0x10

// ---------------------------------------------------------------------------
// ULEB128
// ---------------------------------------------------------------------------
static uint64_t uleb(const uint8_t **pp, const uint8_t *end)
{
    uint64_t r = 0;
    int shift = 0;
    while (*pp < end) {
        uint8_t b = *(*pp)++;
        r |= (uint64_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
        if (shift > 63) break;
    }
    return r;
}

// ---------------------------------------------------------------------------
// export trie 递归
//   node := terminalSize(uleb)
//           [flags(uleb) [addr(uleb)]]        // terminalSize 非 0 时存在
//           childCount(u8)
//           { edge(cstr) childOffset(uleb) }*
// ---------------------------------------------------------------------------
static uintptr_t trie_walk(const uint8_t *trie,
                           const uint8_t *node,
                           const uint8_t *end,
                           char *path, size_t pathcap,
                           const char *want,
                           int depth)
{
    if (depth > 64 || node >= end) return 0;

    const uint8_t *p = node;
    uint64_t termSize = uleb(&p, end);

    if (termSize) {
        const uint8_t *termEnd = p + termSize;
        if (termEnd > end) return 0;
        uint64_t flags = uleb(&p, end);
        if (!(flags & EXPORT_SYMBOL_FLAGS_REEXPORT)) {
            uint64_t addr = uleb(&p, end);
            if (path[0] && strcmp(path, want) == 0) return (uintptr_t)addr;
        }
        p = termEnd;
    }

    if (p >= end) return 0;
    uint8_t childCount = *p++;
    for (int i = 0; i < childCount; i++) {
        if (p >= end) return 0;
        const char *edge = (const char *)p;
        size_t maxlen = (size_t)(end - p);
        size_t elen = strnlen(edge, maxlen);
        if (elen >= maxlen) return 0;
        p += elen + 1;

        uint64_t off = uleb(&p, end);
        if (trie + off >= end) continue;

        size_t plen = strlen(path);
        if (plen + elen >= pathcap) continue;
        memcpy(path + plen, edge, elen);
        path[plen + elen] = 0;

        uintptr_t r = trie_walk(trie, trie + off, end, path, pathcap, want, depth + 1);
        path[plen] = 0;
        if (r) return r;
    }
    return 0;
}

static uintptr_t image_export_lookup(const struct mach_header_64 *mh, const char *name)
{
    const uint8_t *base = (const uint8_t *)mh;
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    uint32_t ncmds = mh->ncmds;

    const uint8_t *trie = NULL;
    uint32_t tsize = 0;

    for (uint32_t i = 0; i < ncmds; i++) {
        if (lc->cmdsize < 8) break;
        if (lc->cmd == LC_DYLD_INFO || lc->cmd == LC_DYLD_INFO_ONLY) {
            const struct dyld_info_command *d = (const struct dyld_info_command *)lc;
            if (d->export_size) {
                trie = base + d->export_off;
                tsize = d->export_size;
            }
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
            const struct linkedit_data_command *d =
                (const struct linkedit_data_command *)lc;
            if (d->datasize) {
                trie = base + d->dataoff;
                tsize = d->datasize;
            }
        }
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }

    if (!trie || tsize < 8) return 0;

    char path[512];
    path[0] = 0;
    return trie_walk(trie, trie, trie + tsize, path, sizeof(path), name, 0);
}

// ---------------------------------------------------------------------------
// 公开接口
// ---------------------------------------------------------------------------
void *YGXLookupExport(const char *name)
{
    if (!name) return NULL;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (!mh) continue;
        if (mh->magic != MH_MAGIC_64) continue;
        uintptr_t off = image_export_lookup((const struct mach_header_64 *)mh, name);
        if (off) {
            uintptr_t addr = (uintptr_t)mh + off;
            return (void *)addr;
        }
    }
    return NULL;
}

const void *YGXMainHeader(void)
{
    if (_dyld_image_count() == 0) return NULL;
    return (const void *)_dyld_get_image_header(0);
}

intptr_t YGXMainSlide(void)
{
    if (_dyld_image_count() == 0) return 0;
    return _dyld_get_image_vmaddr_slide(0);
}

// ---------------------------------------------------------------------------
// 调试用导出枚举
// ---------------------------------------------------------------------------
static void trie_dump(const uint8_t *trie, const uint8_t *node, const uint8_t *end,
                      char *path, size_t pathcap, const char *needle, int max,
                      int *count,
                      void (*cb)(const char *, void *, void *), void *ctx)
{
    if (*count >= max || node >= end) return;
    const uint8_t *p = node;
    uint64_t termSize = uleb(&p, end);

    if (termSize) {
        const uint8_t *termEnd = p + termSize;
        if (termEnd > end) return;
        uint64_t flags = uleb(&p, end);
        if (!(flags & EXPORT_SYMBOL_FLAGS_REEXPORT)) {
            uint64_t addr = uleb(&p, end);
            if (path[0] && (!needle || strstr(path, needle))) {
                (*count)++;
                cb(path, (void *)addr, ctx);
            }
        }
        p = termEnd;
    }
    if (p >= end) return;
    uint8_t childCount = *p++;
    for (int i = 0; i < childCount && *count < max; i++) {
        if (p >= end) return;
        const char *edge = (const char *)p;
        size_t maxlen = (size_t)(end - p);
        size_t elen = strnlen(edge, maxlen);
        if (elen >= maxlen) return;
        p += elen + 1;
        uint64_t off = uleb(&p, end);
        if (trie + off >= end) continue;
        size_t plen = strlen(path);
        if (plen + elen >= pathcap) continue;
        memcpy(path + plen, edge, elen);
        path[plen + elen] = 0;
        trie_dump(trie, trie + off, end, path, pathcap, needle, max, count, cb, ctx);
        path[plen] = 0;
    }
}

void YGXDumpExports(const char *needle, int max,
                    void (*cb)(const char *name, void *addr, void *ctx),
                    void *ctx)
{
    if (!cb) return;
    uint32_t n = _dyld_image_count();
    int count = 0;
    for (uint32_t i = 0; i < n && count < max; i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;

        const struct mach_header_64 *m64 = (const struct mach_header_64 *)mh;
        const uint8_t *base = (const uint8_t *)mh;
        const struct load_command *lc = (const struct load_command *)(m64 + 1);

        const uint8_t *trie = NULL;
        uint32_t tsize = 0;
        for (uint32_t k = 0; k < m64->ncmds; k++) {
            if (!lc->cmdsize) break;
            if (lc->cmd == LC_DYLD_INFO_ONLY || lc->cmd == LC_DYLD_INFO) {
                const struct dyld_info_command *d = (const struct dyld_info_command *)lc;
                if (d->export_size) { trie = base + d->export_off; tsize = d->export_size; }
            } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
                const struct linkedit_data_command *d =
                    (const struct linkedit_data_command *)lc;
                if (d->datasize) { trie = base + d->dataoff; tsize = d->datasize; }
            }
            lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
        }
        if (!trie || tsize < 8) continue;

        char path[512];
        path[0] = 0;
        // cb 收到的是 vmaddr 偏移，调用方自行加 base
        trie_dump(trie, trie, trie + tsize, path, sizeof(path), needle, max,
                  &count, cb, ctx);
    }
}
