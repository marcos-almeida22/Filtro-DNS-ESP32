#include "dns_handler.h"

DnsDecision dns_handle_query(const Blocklist& bl, DnsBlockMode mode,
                             const uint8_t* pkt, size_t len,
                             uint8_t* out, size_t out_cap) {
  DnsDecision d;
  d.action = DNS_ACTION_IGNORE;
  d.blocked = false;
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
  if (!blocklist_is_blocked(bl, d.question.name)) return d;      // permitido

  const size_t n = dns_build_block_response(pkt, len, d.question, mode, out, out_cap);
  if (n == 0) return d;                                          // no cabe: se deja pasar

  d.action = DNS_ACTION_RESPOND;
  d.blocked = true;
  d.response_len = n;
  return d;
}