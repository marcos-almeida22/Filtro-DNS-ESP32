#include "dns_response.h"
#include <string.h>

static void put16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

size_t dns_build_block_response(const uint8_t* query, size_t qlen, const DnsQuestion& q,
                                DnsBlockMode mode, uint8_t* out, size_t out_cap) {
  // 12 de cabecera + al menos 1 byte de nombre + 4 de tipo/clase
  if (q.end_offset < 17 || q.end_offset > qlen) return 0;

  const bool con_respuesta = (mode == BLOCK_NULL_IP && q.qtype == 1);
  const size_t total = q.end_offset + (con_respuesta ? 16 : 0);
  if (out_cap < total) return 0;

  // Copiamos cabecera + pregunta (se descartan secciones extra como EDNS).
  memcpy(out, query, q.end_offset);

  const uint16_t qflags = (uint16_t)((query[2] << 8) | query[3]);
  const uint16_t rcode = (mode == BLOCK_NXDOMAIN) ? 3 : 0;
  // QR=1, copia opcode y RD de la consulta, RA=1
  put16(out + 2, (uint16_t)(0x8000 | (qflags & 0x7900) | 0x0080 | rcode));
  put16(out + 4, 1);                          // QDCOUNT
  put16(out + 6, con_respuesta ? 1 : 0);      // ANCOUNT
  put16(out + 8, 0);                          // NSCOUNT
  put16(out + 10, 0);                         // ARCOUNT

  if (con_respuesta) {
    uint8_t* a = out + q.end_offset;
    put16(a, 0xC00C);      // puntero al nombre de la pregunta
    put16(a + 2, 1);       // tipo A
    put16(a + 4, 1);       // clase IN
    a[6] = 0; a[7] = 0; a[8] = 0; a[9] = 60;   // TTL = 60 s
    put16(a + 10, 4);      // longitud de los datos
    a[12] = a[13] = a[14] = a[15] = 0;         // 0.0.0.0
  }
  return total;
}