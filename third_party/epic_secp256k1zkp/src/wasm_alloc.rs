// SPDX-License-Identifier: CC0-1.0
//! The C allocator libsecp256k1-zkp calls, on wasm32-unknown-unknown only, where there is no libc.
//! It is backed by Rust's global allocator. `memcpy`, `memset`, `memmove` and `memcmp` come from
//! compiler-builtins; the headers in `wasm-sysroot/` declare all of them for the C code.

use std::alloc::{Layout, alloc, alloc_zeroed, dealloc};

/// Each block starts with its total size, padded to the strictest alignment C expects.
const HEADER: usize = 16;

unsafe fn allocate(size: usize, zeroed: bool) -> *mut u8 {
    let Some(total) = size.checked_add(HEADER) else {
        return std::ptr::null_mut();
    };
    let Ok(layout) = Layout::from_size_align(total, HEADER) else {
        return std::ptr::null_mut();
    };
    // SAFETY: the layout has a non-zero size.
    let base = unsafe {
        if zeroed {
            alloc_zeroed(layout)
        } else {
            alloc(layout)
        }
    };
    if base.is_null() {
        return base;
    }
    // SAFETY: the block holds at least HEADER bytes, aligned for usize.
    unsafe {
        base.cast::<usize>().write(total);
        base.add(HEADER)
    }
}

/// C `malloc`.
#[no_mangle]
pub unsafe extern "C" fn malloc(size: usize) -> *mut u8 {
    unsafe { allocate(size, false) }
}

/// C `calloc`.
#[no_mangle]
pub unsafe extern "C" fn calloc(count: usize, size: usize) -> *mut u8 {
    match count.checked_mul(size) {
        Some(bytes) => unsafe { allocate(bytes, true) },
        None => std::ptr::null_mut(),
    }
}

/// C `free`.
#[no_mangle]
pub unsafe extern "C" fn free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: ptr came from allocate, so the header precedes it and holds the block's size.
    unsafe {
        let base = ptr.sub(HEADER);
        let total = base.cast::<usize>().read();
        dealloc(base, Layout::from_size_align_unchecked(total, HEADER));
    }
}

/// C `realloc`.
#[no_mangle]
pub unsafe extern "C" fn realloc(ptr: *mut u8, size: usize) -> *mut u8 {
    if ptr.is_null() {
        return unsafe { allocate(size, false) };
    }
    let fresh = unsafe { allocate(size, false) };
    if fresh.is_null() {
        return fresh;
    }
    // SAFETY: both blocks are live and at least min(old, new) bytes long.
    unsafe {
        let old = ptr.sub(HEADER).cast::<usize>().read() - HEADER;
        std::ptr::copy_nonoverlapping(ptr, fresh, old.min(size));
        free(ptr);
    }
    fresh
}
