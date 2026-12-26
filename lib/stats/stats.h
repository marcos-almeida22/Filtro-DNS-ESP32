#pragma once
#include <stddef.h>
#include <stdint.h>

// Estadisticas del filtro DNS. Logica pura: sin Arduino ni red.
// La estructura Stats es grande (~17 KB): declarala global o estatica.

#define STATS_MAX_NAME 254    // 253 caracteres de un dominio + el cero final
#define STATS_TOP_SLOTS 32    // huecos de cada ranking

// Como termino una consulta.
enum StatsOutcome {
  STATS_BLOCKED = 0,        // respondida con el bloqueo
  STATS_CACHE_HIT = 1,      // respondida desde la cache
  STATS_FORWARDED = 2,      // reenviada al upstream, con respuesta
  STATS_UPSTREAM_FAIL = 3,  // reenviada, pero el upstream no contesto
  STATS_INVALID = 4         // paquete invalido, ignorado
};

struct StatsTopEntry {
  char name[STATS_MAX_NAME];
  uint32_t count;           // 0 = hueco vacio
};

struct StatsTop {
  StatsTopEntry slots[STATS_TOP_SLOTS];
};

struct Stats {
  uint32_t blocked;
  uint32_t cache_hits;
  uint32_t forwarded;
  uint32_t upstream_fail;
  uint32_t invalid;
  uint32_t qtype_a;
  uint32_t qtype_aaaa;
  uint32_t qtype_other;
  StatsTop top_queried;     // dominios mas consultados (todas las consultas validas)
  StatsTop top_blocked;     // dominios mas bloqueados
};

// Pone todo a cero. Sirve tanto para inicializar como para reiniciar.
void stats_reset(Stats& s);

// Registra una consulta terminada. `name` en minusculas (como lo deja el parser);
// puede ser NULL con STATS_INVALID. `qtype`: 1 = A, 28 = AAAA.
void stats_record(Stats& s, StatsOutcome outcome, const char* name, uint16_t qtype);

// Consultas validas atendidas (bloqueadas + cache + reenviadas + fallos del upstream).
// No incluye los paquetes invalidos.
uint32_t stats_total_queries(const Stats& s);

// Copia en `out` los dominios de un ranking, de mayor a menor cuenta (maximo `max`).
// Devuelve cuantos ha copiado.
size_t stats_top_list(const StatsTop& t, StatsTopEntry* out, size_t max);