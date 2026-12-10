#pragma once
#include <stddef.h>
#include <stdint.h>

// Primera pregunta de una consulta DNS.
struct DnsQuestion {
  char name[254];       // dominio en minusculas, sin punto final
  uint16_t qtype;       // 1 = A, 28 = AAAA, ...
  uint16_t qclass;      // 1 = IN
  size_t end_offset;    // posicion justo despues de la pregunta
};

// Devuelve false si el paquete esta mal formado o no es una consulta.
bool dns_parse_question(const uint8_t* pkt, size_t len, DnsQuestion& q);