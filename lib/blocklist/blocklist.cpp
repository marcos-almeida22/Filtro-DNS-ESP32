#include "blocklist.h"
#include <string.h>

static const size_t HEADER_SIZE = 16;
static const size_t ENTRY_SIZE = 5;

uint64_t blocklist_hash(const char* domain) {
  uint64_t h = 0xCBF29CE484222325ULL;
  for (const unsigned char* p = (const unsigned char*)domain; *p; p++) {
    h ^= *p;
    h *= 0x100000001B3ULL;
  }
  return h & 0xFFFFFFFFFFULL;
}

bool blocklist_init(Blocklist& bl, const uint8_t* data, size_t size) {
  if (size < HEADER_SIZE || memcmp(data, "BLK1", 4) != 0) return false;
  const uint32_t count = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                         ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  if ((size - HEADER_SIZE) / ENTRY_SIZE < count) return false;  // fichero truncado
  bl.entries = data + HEADER_SIZE;
  bl.count = count;
  return true;
}

static uint64_t read_entry(const uint8_t* p) {
  return ((uint64_t)p[0] << 32) | ((uint64_t)p[1] << 24) | ((uint64_t)p[2] << 16) |
         ((uint64_t)p[3] << 8) | (uint64_t)p[4];
}

bool blocklist_contains_hash(const Blocklist& bl, uint64_t hash40) {
  uint32_t lo = 0, hi = bl.count;  // buscamos en [lo, hi)
  while (lo < hi) {
    const uint32_t mid = lo + (hi - lo) / 2;
    const uint64_t v = read_entry(bl.entries + (size_t)mid * ENTRY_SIZE);
    if (v == hash40) return true;
    if (v < hash40) lo = mid + 1;
    else hi = mid;
  }
  return false;
}

bool blocklist_is_blocked(const Blocklist& bl, const char* domain) {
  const char* p = domain;
  for (;;) {
    if (blocklist_contains_hash(bl, blocklist_hash(p))) return true;
    const char* dot = strchr(p, '.');
    if (!dot) return false;
    p = dot + 1;
    if (!strchr(p, '.')) return false;  // no comprobar el TLD solo ("com")
  }
}