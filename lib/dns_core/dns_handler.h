#pragma once
#include <stddef.h>
#include <stdint.h>
#include "blocklist.h"
#include "dns_cache.h"
#include "dns_packet.h"
#include "dns_response.h"

enum DnsAction {
  DNS_ACTION_IGNORE = 0,   // paquete invalido: no se contesta
  DNS_ACTION_RESPOND = 1,  // contestar con `out` (longitud en response_len)
  DNS_ACTION_FORWARD = 2   // reenviar la consulta original al upstream
};

struct DnsDecision {
  DnsAction action;
  bool blocked;            // RESPOND con la respuesta de bloqueo
  bool from_cache;         // RESPOND con una respuesta guardada en la cache
  size_t response_len;     // bytes escritos en `out` (solo con RESPOND)
  DnsQuestion question;    // pregunta ya parseada (valida salvo en IGNORE)
};

// Decide que hacer con un paquete DNS recibido. Logica pura: sin red ni hardware.
// `out` es el buffer donde se escribe la respuesta de bloqueo (recomendado: 512 bytes).
DnsDecision dns_handle_query(const Blocklist& bl, DnsCache& cache, DnsBlockMode mode,
                             const uint8_t* pkt, size_t len, uint64_t now_ms,
                             uint8_t* out, size_t out_cap);

// Comprueba que `resp` (del upstream) contesta a `query`: mismo ID, es una respuesta,
// una sola pregunta y la misma pregunta (el nombre sin distinguir mayusculas).
bool dns_response_matches_query(const uint8_t* query, size_t query_len, const DnsQuestion& q,
                                const uint8_t* resp, size_t resp_len);

// Valida la respuesta del upstream y, si es correcta y cacheable, la guarda en la cache.
// `q` es la pregunta que devolvio dns_handle_query para esta consulta.
bool dns_store_upstream_response(DnsCache& cache, const uint8_t* query, size_t query_len,
                                 const DnsQuestion& q, const uint8_t* resp, size_t resp_len,
                                 uint64_t now_ms);
                      