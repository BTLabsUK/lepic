/* memcpy, memmove, memset and memcmp come from Rust's compiler-builtins on wasm32. */
#ifndef LEPIC_WASM_STRING_H
#define LEPIC_WASM_STRING_H
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
#endif
