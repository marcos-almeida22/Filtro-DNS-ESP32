#include "stats.h"
#include <string.h>

// Space-Saving: si el dominio esta, suma 1; si no, lo mete en un hueco libre; y si la
// tabla esta llena, sustituye al de menor cuenta y hereda su cuenta + 1.
static void top_add(StatsTop& t, const char* name) {
  int libre = -1;
  int minimo = -1;
  for (int i = 0; i < STATS_TOP_SLOTS; i++) {
    StatsTopEntry& e = t.slots[i];
    if (e.count == 0) {
      if (libre < 0) libre = i;
      continue;
    }
    if (strcmp(e.name, name) == 0) {
      e.count++;
      return;
    }
    if (minimo < 0 || e.count < t.slots[minimo].count) minimo = i;
  }

  int destino = libre >= 0 ? libre : minimo;
  if (destino < 0) return;
  StatsTopEntry& d = t.slots[destino];
  d.count = (libre >= 0) ? 1 : d.count + 1;
  strncpy(d.name, name, STATS_MAX_NAME - 1);
  d.name[STATS_MAX_NAME - 1] = '\0';
}

void stats_reset(Stats& s) {
  memset(&s, 0, sizeof(s));
}

void stats_record(Stats& s, StatsOutcome outcome, const char* name, uint16_t qtype) {
  switch (outcome) {
    case STATS_INVALID:       s.invalid++; return;
    case STATS_BLOCKED:       s.blocked++; break;
    case STATS_CACHE_HIT:     s.cache_hits++; break;
    case STATS_FORWARDED:     s.forwarded++; break;
    case STATS_UPSTREAM_FAIL: s.upstream_fail++; break;
    default: return;
  }

  if (qtype == 1) s.qtype_a++;
  else if (qtype == 28) s.qtype_aaaa++;
  else s.qtype_other++;

  if (name && name[0]) {
    top_add(s.top_queried, name);
    if (outcome == STATS_BLOCKED) top_add(s.top_blocked, name);
  }
}

uint32_t stats_total_queries(const Stats& s) {
  return s.blocked + s.cache_hits + s.forwarded + s.upstream_fail;
}

size_t stats_top_list(const StatsTop& t, StatsTopEntry* out, size_t max) {
  uint8_t idx[STATS_TOP_SLOTS];
  size_t n = 0;
  for (size_t i = 0; i < STATS_TOP_SLOTS; i++)
    if (t.slots[i].count > 0) idx[n++] = (uint8_t)i;

  // Ordenacion por insercion, de mayor a menor (estable: los empates conservan el orden).
  for (size_t i = 1; i < n; i++) {
    const uint8_t cur = idx[i];
    size_t j = i;
    while (j > 0 && t.slots[idx[j - 1]].count < t.slots[cur].count) {
      idx[j] = idx[j - 1];
      j--;
    }
    idx[j] = cur;
  }

  if (n > max) n = max;
  for (size_t i = 0; i < n; i++) out[i] = t.slots[idx[i]];
  return n;
}