#pragma once
#include <stddef.h>
#include <stdint.h>
#include "blocklist.h"
#include "dns_packet.h"
#include "dns_response.h"

enum DnsAction {
  DNS_ACTION_IGNORE = 0,   // paquete invalido: no se contesta
  DNS_ACTION_RESPOND = 1,  // contestar con `out` (longitud en response_len)
  DNS_ACTION_FORWARD = 2   // reenviar la consulta original al upstream
};

struct DnsDecision {
  DnsAction action;
  bool blocked;            // true si la respuesta es de bloqueo
  size_t response_len;     // bytes escritos en `out` (solo con RESPOND)
  DnsQuestion question;    // pregunta ya parseada (valida salvo en IGNORE)
};

// Decide que hacer con un paquete DNS recibido. Logica pura: sin red ni hardware.
// `out` es el buffer donde se escribe la respuesta de bloqueo (recomendado: 512 bytes).
DnsDecision dns_handle_query(const Blocklist& bl, DnsBlockMode mode,
                             const uint8_t* pkt, size_t len,
                             uint8_t* out, size_t out_cap);