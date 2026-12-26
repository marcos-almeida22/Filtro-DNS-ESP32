#include <unity.h>
#include <string.h>
#include <algorithm>
#include <vector>
#include "dns_handler.h"

// Lista en memoria con el mismo formato que genera tools/build_blocklist.py
static std::vector<uint8_t> construir(const std::vector<const char*>& dominios) {
  std::vector<uint64_t> hashes;
  for (const char* d : dominios) hashes.push_back(blocklist_hash(d));
  std::sort(hashes.begin(), hashes.end());
  hashes.erase(std::unique(hashes.begin(), hashes.end()), hashes.end());

  std::vector<uint8_t> out = {'B', 'L', 'K', '1'};
  const uint32_t n = (uint32_t)hashes.size();
  out.push_back(n & 0xFF); out.push_back((n >> 8) & 0xFF);
  out.push_back((n >> 16) & 0xFF); out.push_back((n >> 24) & 0xFF);
  out.resize(16, 0);
  for (uint64_t h : hashes)
    for (int i = 4; i >= 0; i--) out.push_back((uint8_t)(h >> (8 * i)));
  return out;
}

// Construye una consulta DNS (ID 0xABCD, RD=1) para `dominio` y `qtype`. Devuelve su longitud.
static size_t consulta(const char* dominio, uint16_t qtype, uint8_t* out) {
  memset(out, 0, 12);
  out[0] = 0xAB; out[1] = 0xCD;
  out[2] = 0x01;           // RD
  out[5] = 1;              // QDCOUNT
  size_t pos = 12;
  const char* p = dominio;
  while (*p) {
    const char* dot = strchr(p, '.');
    size_t l = dot ? (size_t)(dot - p) : strlen(p);
    out[pos++] = (uint8_t)l;
    memcpy(out + pos, p, l);
    pos += l;
    p += l;
    if (*p == '.') p++;
  }
  out[pos++] = 0;
  out[pos++] = (uint8_t)(qtype >> 8);
  out[pos++] = (uint8_t)(qtype & 0xFF);
  out[pos++] = 0;
  out[pos++] = 1;          // clase IN
  return pos;
}

static std::vector<uint8_t> g_datos;
static Blocklist g_bl;

void setUp() {
  g_datos = construir({"ads.example.com", "tracker.net"});
  TEST_ASSERT_TRUE(blocklist_init(g_bl, g_datos.data(), g_datos.size()));
}
void tearDown() {}

void test_bloquea_dominio_de_la_lista() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.blocked);
  TEST_ASSERT_EQUAL_UINT32(n + 16, d.response_len);
  TEST_ASSERT_EQUAL_HEX8(0xAB, out[0]);   // mismo ID que la consulta
  TEST_ASSERT_EQUAL_HEX8(0xCD, out[1]);
  TEST_ASSERT_EQUAL_HEX8(1, out[7]);      // ANCOUNT = 1
}

void test_bloquea_subdominios() {
  uint8_t q[300], out[512];
  size_t n = consulta("x.y.ads.example.com", 1, q);
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.blocked);
}

void test_dominio_permitido_se_reenvia() {
  uint8_t q[300], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.blocked);
  TEST_ASSERT_EQUAL_UINT32(0, d.response_len);
  TEST_ASSERT_EQUAL_STRING("www.google.com", d.question.name);
  TEST_ASSERT_EQUAL_UINT16(1, d.question.qtype);
}

void test_aaaa_bloqueado_da_respuesta_vacia() {
  uint8_t q[300], out[512];
  size_t n = consulta("tracker.net", 28, q);
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.blocked);
  TEST_ASSERT_EQUAL_UINT32(n, d.response_len);
  TEST_ASSERT_EQUAL_HEX8(0, out[7]);      // ANCOUNT = 0
}

void test_ignora_mayusculas_y_minusculas() {
  uint8_t q[300], out[512];
  size_t n = consulta("ADS.Example.COM", 1, q);
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
}

void test_paquetes_invalidos_se_ignoran() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);

  DnsDecision corto = dns_handle_query(g_bl, BLOCK_NULL_IP, q, 5, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_IGNORE, corto.action);
  TEST_ASSERT_FALSE(corto.blocked);

  q[2] |= 0x80;                           // bit QR: es una respuesta, no una consulta
  DnsDecision resp = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_IGNORE, resp.action);
}

void test_modo_nxdomain() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NXDOMAIN, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_EQUAL_UINT32(n, d.response_len);
  TEST_ASSERT_EQUAL_HEX8(3, out[3] & 0x0F);   // rcode = NXDOMAIN
}

void test_clase_distinta_de_in_se_reenvia() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);
  q[n - 1] = 3;                           // clase CH
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.blocked);
}

void test_buffer_pequeno_deja_pasar() {
  uint8_t q[300], out[10];
  size_t n = consulta("ads.example.com", 1, q);
  DnsDecision d = dns_handle_query(g_bl, BLOCK_NULL_IP, q, n, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.blocked);
  TEST_ASSERT_EQUAL_UINT32(0, d.response_len);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_bloquea_dominio_de_la_lista);
  RUN_TEST(test_bloquea_subdominios);
  RUN_TEST(test_dominio_permitido_se_reenvia);
  RUN_TEST(test_aaaa_bloqueado_da_respuesta_vacia);
  RUN_TEST(test_ignora_mayusculas_y_minusculas);
  RUN_TEST(test_paquetes_invalidos_se_ignoran);
  RUN_TEST(test_modo_nxdomain);
  RUN_TEST(test_clase_distinta_de_in_se_reenvia);
  RUN_TEST(test_buffer_pequeno_deja_pasar);
  return UNITY_END();
}