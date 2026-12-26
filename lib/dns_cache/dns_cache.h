#pragma once
#include <stddef.h>
#include <stdint.h>

// Cache de respuestas DNS del upstream. Logica pura: sin Arduino ni red.
// La memoria la aporta quien la use (en el ESP32, reservada en PSRAM).

#define DNS_CACHE_MAX_PACKET 512
#define DNS_CACHE_MAX_TTL_S 3600

struct DnsCacheEntry {
  uint64_t key;         // 0 = entrada vacia
  uint64_t expires_ms;
  uint64_t stored_ms;
  uint32_t tick;        // para sustituir la menos usada
  uint16_t len;
  uint8_t data[DNS_CACHE_MAX_PACKET];
};

struct DnsCache {
  DnsCacheEntry* entries;
  uint32_t capacity;
  uint32_t tick;
};

// Prepara la cache sobre `storage` (capacity entradas) y la deja vacia.
void dns_cache_init(DnsCache& c, DnsCacheEntry* storage, uint32_t capacity);

// Vacia todas las entradas.
void dns_cache_clear(DnsCache& c);

// Guarda una respuesta del upstream. `name` en minusculas (como lo deja el parser).
// Devuelve false si la respuesta no se puede o no conviene cachear.
bool dns_cache_put(DnsCache& c, const char* name, uint16_t qtype, uint16_t qclass,
                   const uint8_t* resp, size_t len, uint64_t now_ms);

// Busca una respuesta vigente. Si hay, la copia en `out` con el ID de la consulta nueva
// y los TTL descontados, y devuelve su longitud. Devuelve 0 si no hay o no cabe.
size_t dns_cache_get(DnsCache& c, const char* name, uint16_t qtype, uint16_t qclass,
                     uint16_t query_id, uint64_t now_ms, uint8_t* out, size_t out_cap);