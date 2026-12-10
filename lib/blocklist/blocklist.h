#pragma once
#include <stddef.h>
#include <stdint.h>

// Lista de bloqueo en memoria (o mapeada desde flash): hashes de 40 bits ordenados.
//
// Formato (lo genera tools/build_blocklist.py):
//   0..3   "BLK1"
//   4..7   numero de entradas (uint32, little-endian)
//   8..15  reservado
//   16..   entradas de 5 bytes (hash de 40 bits, big-endian), ordenadas y sin duplicados
//
// Este modulo no usa nada de Arduino/ESP: se prueba en el PC con `pio test -e native`.

struct Blocklist {
  const uint8_t* entries;  // inicio de las entradas (tras la cabecera)
  uint32_t count;
};

// FNV-1a de 64 bits recortado a 40 bits. `domain` debe estar en minusculas.
uint64_t blocklist_hash(const char* domain);

// Valida la cabecera y prepara `bl`. `data` debe seguir vivo mientras se use `bl`.
bool blocklist_init(Blocklist& bl, const uint8_t* data, size_t size);

// Busqueda binaria de un hash de 40 bits.
bool blocklist_contains_hash(const Blocklist& bl, uint64_t hash40);

// Comprueba el dominio y sus dominios padre (a.b.com -> b.com), sin llegar al TLD solo.
bool blocklist_is_blocked(const Blocklist& bl, const char* domain);