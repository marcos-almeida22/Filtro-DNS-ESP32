#include "dns_cache.h"
#include <string.h>

static uint16_t rd16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void wr16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static uint64_t make_key(const char* name, uint16_t qtype, uint16_t qclass) {
  const uint64_t prime = 0x100000001B3ULL;
  uint64_t h = 0xCBF29CE484222325ULL;
  for (const unsigned char* p = (const unsigned char*)name; *p; p++) {
    h ^= *p;
    h *= prime;
  }
  h ^= qtype;  h *= prime;
  h ^= qclass; h *= prime;
  return h == 0 ? 1 : h;  // 0 esta reservado para "vacia"
}

// Salta un nombre DNS (con posible compresion). Devuelve la posicion siguiente, o 0 si es invalido.
static size_t skip_name(const uint8_t* pkt, size_t len, size_t pos) {
  for (;;) {
    if (pos >= len) return 0;
    const uint8_t l = pkt[pos];
    if (l == 0) return pos + 1;
    if ((l & 0xC0) == 0xC0) return (pos + 2 <= len) ? pos + 2 : 0;
    if (l & 0xC0) return 0;
    pos += 1 + (size_t)l;
  }
}

typedef void (*RrVisitor)(size_t ttl_off, uint16_t rtype, void* ctx);

// Recorre los registros (respuesta + autoridad + adicional) y llama al visitante con la
// posicion del campo TTL de cada uno. Devuelve false si el paquete esta mal formado.
static bool walk_records(const uint8_t* pkt, size_t len, RrVisitor visit, void* ctx) {
  if (len < 12) return false;
  const uint16_t qd = rd16(pkt + 4);
  const uint32_t total = (uint32_t)rd16(pkt + 6) + rd16(pkt + 8) + rd16(pkt + 10);
  size_t pos = 12;
  for (uint16_t i = 0; i < qd; i++) {
    pos = skip_name(pkt, len, pos);
    if (pos == 0 || pos + 4 > len) return false;
    pos += 4;
  }
  for (uint32_t i = 0; i < total; i++) {
    pos = skip_name(pkt, len, pos);
    if (pos == 0 || pos + 10 > len) return false;
    const uint16_t type = rd16(pkt + pos);
    const size_t ttl_off = pos + 4;
    const uint16_t rdlen = rd16(pkt + pos + 8);
    pos += 10;
    if (pos + rdlen > len) return false;
    pos += rdlen;
    visit(ttl_off, type, ctx);
  }
  return true;
}

struct MinTtlCtx {
  const uint8_t* pkt;
  uint32_t min_ttl;
  bool any;
};

static void visit_min(size_t off, uint16_t type, void* c) {
  MinTtlCtx* m = (MinTtlCtx*)c;
  if (type == 41) return;  // OPT (EDNS): su "TTL" son banderas
  uint32_t ttl = rd32(m->pkt + off);
  if (ttl & 0x80000000u) ttl = 0;  // RFC 2181: con el bit alto se trata como 0
  if (!m->any || ttl < m->min_ttl) {
    m->min_ttl = ttl;
    m->any = true;
  }
}

struct RewriteCtx {
  uint8_t* pkt;
  uint32_t elapsed_s;
};

static void visit_rewrite(size_t off, uint16_t type, void* c) {
  RewriteCtx* r = (RewriteCtx*)c;
  if (type == 41) return;
  uint32_t ttl = rd32(r->pkt + off);
  if (ttl & 0x80000000u) ttl = 0;
  wr32(r->pkt + off, ttl > r->elapsed_s ? ttl - r->elapsed_s : 1);
}

void dns_cache_clear(DnsCache& c) {
  for (uint32_t i = 0; i < c.capacity; i++) c.entries[i].key = 0;
  c.tick = 0;
}

void dns_cache_init(DnsCache& c, DnsCacheEntry* storage, uint32_t capacity) {
  c.entries = storage;
  c.capacity = capacity;
  dns_cache_clear(c);
}

bool dns_cache_put(DnsCache& c, const char* name, uint16_t qtype, uint16_t qclass,
                   const uint8_t* resp, size_t len, uint64_t now_ms) {
  if (c.capacity == 0 || len < 12 || len > DNS_CACHE_MAX_PACKET) return false;

  const uint16_t flags = rd16(resp + 2);
  const uint16_t rcode = flags & 0x000F;
  if (!(flags & 0x8000)) return false;              // no es una respuesta
  if (flags & 0x0200) return false;                 // truncada (TC)
  if (rcode != 0 && rcode != 3) return false;       // solo NOERROR y NXDOMAIN
  if (rd16(resp + 4) != 1) return false;            // una sola pregunta

  MinTtlCtx m = {resp, 0, false};
  if (!walk_records(resp, len, visit_min, &m)) return false;
  if (!m.any || m.min_ttl == 0) return false;
  const uint32_t ttl = m.min_ttl > DNS_CACHE_MAX_TTL_S ? DNS_CACHE_MAX_TTL_S : m.min_ttl;

  const uint64_t key = make_key(name, qtype, qclass);
  DnsCacheEntry* slot = nullptr;
  DnsCacheEntry* libre = nullptr;
  DnsCacheEntry* lru = nullptr;
  for (uint32_t i = 0; i < c.capacity; i++) {
    DnsCacheEntry* e = &c.entries[i];
    if (e->key == key) { slot = e; break; }
    if (e->key == 0 || now_ms >= e->expires_ms) {   // vacia o caducada
      if (!libre) libre = e;
      continue;
    }
    if (!lru || (int32_t)(e->tick - lru->tick) < 0) lru = e;
  }
  if (!slot) slot = libre ? libre : lru;
  if (!slot) return false;

  memcpy(slot->data, resp, len);
  slot->len = (uint16_t)len;
  slot->key = key;
  slot->stored_ms = now_ms;
  slot->expires_ms = now_ms + (uint64_t)ttl * 1000;
  slot->tick = ++c.tick;
  return true;
}

size_t dns_cache_get(DnsCache& c, const char* name, uint16_t qtype, uint16_t qclass,
                     uint16_t query_id, uint64_t now_ms, uint8_t* out, size_t out_cap) {
  const uint64_t key = make_key(name, qtype, qclass);
  for (uint32_t i = 0; i < c.capacity; i++) {
    DnsCacheEntry* e = &c.entries[i];
    if (e->key != key) continue;
    if (now_ms >= e->expires_ms) {  // caducada: se libera
      e->key = 0;
      return 0;
    }
    if (out_cap < e->len) return 0;
    memcpy(out, e->data, e->len);
    wr16(out, query_id);
    RewriteCtx r = {out, (uint32_t)((now_ms - e->stored_ms) / 1000)};
    walk_records(e->data, e->len, visit_rewrite, &r);
    e->tick = ++c.tick;
    return e->len;
  }
  return 0;
}