#include "dns_handler.h"
#include <string.h>

static uint8_t minuscula(uint8_t c) {
  return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c;
}

DnsDecision dns_handle_query(const Blocklist& bl, DnsCache& cache, DnsBlockMode mode,
                             const uint8_t* pkt, size_t len, uint64_t now_ms,
                             uint8_t* out, size_t out_cap) {
  DnsDecision d;
  d.action = DNS_ACTION_IGNORE;
  d.blocked = false;
  d.from_cache = false;
  d.response_len = 0;
  d.question.name[0] = '\0';
  d.question.qtype = 0;
  d.question.qclass = 0;
  d.question.end_offset = 0;

  if (!dns_parse_question(pkt, len, d.question)) {
    d.question.name[0] = '\0';
    return d;
  }

  // A partir de aqui el paquete es una consulta valida: por defecto se reenvia.
  d.action = DNS_ACTION_FORWARD;

  if (d.question.qclass != 1) return d;                          // solo filtramos clase IN

  // 1) Bloqueo: va antes que la cache, asi un dominio bloqueado nunca se sirve de ella.
  if (blocklist_is_blocked(bl, d.question.name)) {
    const size_t n = dns_build_block_response(pkt, len, d.question, mode, out, out_cap);
    if (n == 0) return d;                                        // no cabe: se deja pasar
    d.action = DNS_ACTION_RESPOND;
    d.blocked = true;
    d.response_len = n;
    return d;
  }

  // 2) Cache.
  const uint16_t id = (uint16_t)((pkt[0] << 8) | pkt[1]);
  const size_t n = dns_cache_get(cache, d.question.name, d.question.qtype, d.question.qclass,
                                 id, now_ms, out, out_cap);
  if (n >= d.question.end_offset) {
    // Repetimos la pregunta del cliente tal cual (algunos aleatorizan las mayusculas).
    memcpy(out + 12, pkt + 12, d.question.end_offset - 12);
    d.action = DNS_ACTION_RESPOND;
    d.from_cache = true;
    d.response_len = n;
  }
  return d;
}

bool dns_response_matches_query(const uint8_t* query, size_t query_len, const DnsQuestion& q,
                                const uint8_t* resp, size_t resp_len) {
  if (q.end_offset < 17 || q.end_offset > query_len || resp_len < q.end_offset) return false;
  if (resp[0] != query[0] || resp[1] != query[1]) return false;   // mismo ID
  if (!(resp[2] & 0x80)) return false;                            // tiene que ser una respuesta
  if (resp[4] != 0 || resp[5] != 1) return false;                 // una sola pregunta

  const size_t fin_nombre = q.end_offset - 4;                     // despues van tipo y clase
  for (size_t i = 12; i < fin_nombre; i++) {
    if (minuscula(query[i]) != minuscula(resp[i])) return false;
  }
  return memcmp(query + fin_nombre, resp + fin_nombre, 4) == 0;
}

bool dns_store_upstream_response(DnsCache& cache, const uint8_t* query, size_t query_len,
                                 const DnsQuestion& q, const uint8_t* resp, size_t resp_len,
                                 uint64_t now_ms) {
  if (!dns_response_matches_query(query, query_len, q, resp, resp_len)) return false;
  return dns_cache_put(cache, q.name, q.qtype, q.qclass, resp, resp_len, now_ms);
}