/* The libc surface libsecp256k1-zkp needs on wasm32-unknown-unknown, which has no libc.
   malloc, calloc, realloc and free are defined in Rust (src/wasm_alloc.rs). Only build.rs
   adds this directory, and only for that target. */
#ifndef LEPIC_WASM_STDLIB_H
#define LEPIC_WASM_STDLIB_H
#include <stddef.h>
void *malloc(size_t size);
void *calloc(size_t count, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);
#define abort() __builtin_trap()
#endif
