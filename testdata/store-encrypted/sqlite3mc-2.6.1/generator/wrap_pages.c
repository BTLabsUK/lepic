/* SPDX-License-Identifier: Apache-2.0
 * Seals every page of a SQLite3MC ChaCha20 database again, on a block counter that wraps, with
 * the cipher code of the SQLite3MC build it is compiled against (testdata README).
 * Build: see ../README.md.
 * Run:   ./wrap_pages <database> <64 hex key>
 * Only for a raw 32-byte key, 4096-byte pages, 32 reserved bytes, no plaintext header. */
#include AMALG
#include <stdio.h>

#define PAGE 4096
#define RESERVED 32

static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int main(int argc, char** argv) {
  if (argc != 3 || strlen(argv[2]) != 64) { fprintf(stderr, "usage: wrap_pages <db> <hex key>\n"); return 2; }
  uint8_t key[32];
  for (int i = 0; i < 32; i++) {
    int hi = hexval(argv[2][2 * i]), lo = hexval(argv[2][2 * i + 1]);
    if (hi < 0 || lo < 0) { fprintf(stderr, "bad key\n"); return 2; }
    key[i] = (uint8_t)(hi * 16 + lo);
  }
  sqlite3_initialize();
  printf("hardware chacha20: %d\n", sqlite3mcChaCha20HwAccelerated());
  FILE* f = fopen(argv[1], "r+b");
  if (!f) { perror("open"); return 1; }
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  if (size <= 0 || size % PAGE) { fprintf(stderr, "size %ld is not whole pages\n", size); return 1; }
  int pages = (int)(size / PAGE), differs = 0;
  static uint8_t data[PAGE], plain[PAGE], check[PAGE];
  for (int page = 1; page <= pages; page++) {
    const int n = PAGE - RESERVED, offset = page == 1 ? CIPHER_PAGE1_OFFSET : 0;
    fseek(f, (long)(page - 1) * PAGE, SEEK_SET);
    if (fread(data, 1, PAGE, f) != PAGE) { fprintf(stderr, "read page %d\n", page); return 1; }
    uint8_t otk[64], tag[16];
    /* Open the page as the build wrote it. */
    uint32_t counter = LOAD32_LE(data + n + 12) ^ (uint32_t)page;
    memset(otk, 0, 64);
    chacha20_xor(otk, 64, key, data + n, counter);
    poly1305(data, n + 16, otk, tag);
    if (memcmp(tag, data + n + 16, 16) != 0) { fprintf(stderr, "page %d: tag mismatch (key?)\n", page); return 1; }
    memcpy(plain, data, PAGE);
    chacha20_xor(plain + offset, n - offset, otk + 32, data + n, counter + 1);
    /* Seal it again on a counter whose body blocks run past 2^32. */
    uint32_t wrap = 0xFFFFFFC0u + (uint32_t)(page % 48);
    for (int i = 0; i < 12; i++) data[n + i] = (uint8_t)(page * 31 + i * 17 + 7);
    uint32_t stored = wrap ^ (uint32_t)page;
    STORE32_LE(data + n + 12, stored);
    memcpy(data + offset, plain + offset, n - offset);
    memset(otk, 0, 64);
    chacha20_xor(otk, 64, key, data + n, wrap);
    chacha20_xor(data + offset, n - offset, otk + 32, data + n, wrap + 1);
    poly1305(data, n + 16, otk, data + n + 16);
    /* Does the portable code read it back the same? Where hardware was used, it does not. */
    memcpy(check, data, PAGE);
    sqleet_chacha20_xor(check + offset, n - offset, otk + 32, data + n, wrap + 1);
    if (memcmp(check + offset, plain + offset, n - offset) != 0) differs++;
    fseek(f, (long)(page - 1) * PAGE, SEEK_SET);
    if (fwrite(data, 1, PAGE, f) != PAGE) { fprintf(stderr, "write page %d\n", page); return 1; }
  }
  fclose(f);
  printf("pages sealed on a wrapping counter: %d; portable code reads differently: %d\n", pages, differs);
  return 0;
}
