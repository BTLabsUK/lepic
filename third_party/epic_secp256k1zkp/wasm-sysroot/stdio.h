/* The library's error callbacks print to stderr and abort; on wasm32 they only trap. */
#ifndef LEPIC_WASM_STDIO_H
#define LEPIC_WASM_STDIO_H
#define stderr ((void *)0)
#define fprintf(...) ((void)0)
#endif
