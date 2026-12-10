#pragma once
#include <stddef.h>
#include <stdint.h>
#include "dns_packet.h"

enum DnsBlockMode {
  BLOCK_NULL_IP = 0,   // A -> 0.0.0.0; el resto de tipos -> respuesta vacia
  BLOCK_NXDOMAIN = 1   // el dominio "no existe"
};

// Construye la respuesta de bloqueo a partir de la consulta original.
// Devuelve la longitud escrita en `out`, o 0 si el buffer es pequeno o los datos no son validos.
size_t dns_build_block_response(const uint8_t* query, size_t qlen, const DnsQuestion& q,
                                DnsBlockMode mode, uint8_t* out, size_t out_cap);