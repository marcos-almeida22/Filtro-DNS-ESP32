#include "dns_packet.h"

bool dns_parse_question(const uint8_t* pkt, size_t len, DnsQuestion& q) {
  if (len < 12) return false;
  const uint16_t flags = (uint16_t)((pkt[2] << 8) | pkt[3]);
  const uint16_t qdcount = (uint16_t)((pkt[4] << 8) | pkt[5]);
  if (flags & 0x8000) return false;  // es una respuesta, no una consulta
  if (qdcount < 1) return false;

  size_t pos = 12, n = 0;
  for (;;) {
    if (pos >= len) return false;
    const uint8_t l = pkt[pos++];
    if (l == 0) break;
    if (l > 63) return false;        // punteros de compresion: no validos en la pregunta
    if (pos + l > len) return false;
    if (n + l + (n ? 1 : 0) > 253) return false;
    if (n) q.name[n++] = '.';
    for (uint8_t i = 0; i < l; i++) {
      char c = (char)pkt[pos + i];
      if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
      q.name[n++] = c;
    }
    pos += l;
  }
  q.name[n] = '\0';

  if (pos + 4 > len) return false;
  q.qtype = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
  q.qclass = (uint16_t)((pkt[pos + 2] << 8) | pkt[pos + 3]);
  q.end_offset = pos + 4;
  return true;
}