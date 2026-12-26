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

// Respuesta de un upstream a la consulta `q` (misma pregunta, un registro A con `ttl`).
// El campo TTL queda en len - 10.
static size_t respuesta_upstream(const uint8_t* q, size_t qn, uint32_t ttl, uint8_t* out) {
  memcpy(out, q, qn);
  out[2] = 0x81; out[3] = 0x80;   // QR, RD, RA
  out[6] = 0; out[7] = 1;         // ANCOUNT = 1
  size_t pos = qn;
  out[pos++] = 0xC0; out[pos++] = 0x0C;   // puntero al nombre
  out[pos++] = 0; out[pos++] = 1;         // tipo A
  out[pos++] = 0; out[pos++] = 1;         // clase IN
  out[pos++] = (uint8_t)(ttl >> 24); out[pos++] = (uint8_t)(ttl >> 16);
  out[pos++] = (uint8_t)(ttl >> 8);  out[pos++] = (uint8_t)ttl;
  out[pos++] = 0; out[pos++] = 4;         // longitud de los datos
  out[pos++] = 1; out[pos++] = 2; out[pos++] = 3; out[pos++] = 4;
  return pos;
}

static uint32_t r32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static std::vector<uint8_t> g_datos;
static Blocklist g_bl;
static std::vector<DnsCacheEntry> g_store;
static DnsCache g_cache;

void setUp() {
  g_datos = construir({"ads.example.com", "tracker.net"});
  TEST_ASSERT_TRUE(blocklist_init(g_bl, g_datos.data(), g_datos.size()));
  g_store.assign(8, DnsCacheEntry());
  dns_cache_init(g_cache, g_store.data(), 8);
}
void tearDown() {}

static DnsDecision manejar(const uint8_t* q, size_t n, uint64_t ahora, uint8_t* out, size_t cap,
                           DnsBlockMode modo = BLOCK_NULL_IP) {
  return dns_handle_query(g_bl, g_cache, modo, q, n, ahora, out, cap);
}

// ---------- Bloqueo, reenvio e invalidos (los de antes, con la cache vacia) ----------

void test_bloquea_dominio_de_la_lista() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.blocked);
  TEST_ASSERT_FALSE(d.from_cache);
  TEST_ASSERT_EQUAL_UINT32(n + 16, d.response_len);
  TEST_ASSERT_EQUAL_HEX8(0xAB, out[0]);   // mismo ID que la consulta
  TEST_ASSERT_EQUAL_HEX8(0xCD, out[1]);
  TEST_ASSERT_EQUAL_HEX8(1, out[7]);      // ANCOUNT = 1
}

void test_bloquea_subdominios() {
  uint8_t q[300], out[512];
  size_t n = consulta("x.y.ads.example.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.blocked);
}

void test_dominio_permitido_sin_cache_se_reenvia() {
  uint8_t q[300], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.blocked);
  TEST_ASSERT_FALSE(d.from_cache);
  TEST_ASSERT_EQUAL_UINT32(0, d.response_len);
  TEST_ASSERT_EQUAL_STRING("www.google.com", d.question.name);
  TEST_ASSERT_EQUAL_UINT16(1, d.question.qtype);
}

void test_aaaa_bloqueado_da_respuesta_vacia() {
  uint8_t q[300], out[512];
  size_t n = consulta("tracker.net", 28, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.blocked);
  TEST_ASSERT_EQUAL_UINT32(n, d.response_len);
  TEST_ASSERT_EQUAL_HEX8(0, out[7]);      // ANCOUNT = 0
}

void test_ignora_mayusculas_y_minusculas() {
  uint8_t q[300], out[512];
  size_t n = consulta("ADS.Example.COM", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
}

void test_paquetes_invalidos_se_ignoran() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);

  DnsDecision corto = manejar(q, 5, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_IGNORE, corto.action);
  TEST_ASSERT_FALSE(corto.blocked);

  q[2] |= 0x80;                           // bit QR: es una respuesta, no una consulta
  DnsDecision resp = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_IGNORE, resp.action);
}

void test_modo_nxdomain() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out), BLOCK_NXDOMAIN);
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_EQUAL_UINT32(n, d.response_len);
  TEST_ASSERT_EQUAL_HEX8(3, out[3] & 0x0F);   // rcode = NXDOMAIN
}

void test_clase_distinta_de_in_se_reenvia() {
  uint8_t q[300], out[512];
  size_t n = consulta("ads.example.com", 1, q);
  q[n - 1] = 3;                           // clase CH
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.blocked);
}

void test_buffer_pequeno_deja_pasar() {
  uint8_t q[300], out[10];
  size_t n = consulta("ads.example.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.blocked);
  TEST_ASSERT_EQUAL_UINT32(0, d.response_len);
}

// ---------- Cache ----------

void test_guarda_y_sirve_desde_cache() {
  uint8_t q[300], resp[512], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);

  size_t rn = respuesta_upstream(q, n, 300, resp);
  TEST_ASSERT_TRUE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));

  q[0] = 0x12; q[1] = 0x34;               // otra consulta, con otro ID
  d = manejar(q, n, 5000, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.from_cache);
  TEST_ASSERT_FALSE(d.blocked);
  TEST_ASSERT_EQUAL_UINT32(rn, d.response_len);
  TEST_ASSERT_EQUAL_HEX8(0x12, out[0]);
  TEST_ASSERT_EQUAL_HEX8(0x34, out[1]);
  TEST_ASSERT_EQUAL_UINT32(295, r32(out + rn - 10));   // 300 - 5 segundos
}

void test_la_cache_repite_las_mayusculas_de_la_consulta() {
  uint8_t q[300], q2[300], resp[512], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  size_t rn = respuesta_upstream(q, n, 300, resp);
  TEST_ASSERT_TRUE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));

  size_t n2 = consulta("WwW.GooGle.com", 1, q2);
  d = manejar(q2, n2, 1000, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.from_cache);
  TEST_ASSERT_EQUAL_INT(0, memcmp(out + 12, q2 + 12, n2 - 12));
}

void test_dominio_bloqueado_no_se_sirve_de_la_cache() {
  uint8_t q[300], resp[512], out[512];
  size_t n = consulta("ads.example.com", 1, q);
  size_t rn = respuesta_upstream(q, n, 300, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "ads.example.com", 1, 1, resp, rn, 0));

  DnsDecision d = manejar(q, n, 1000, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.blocked);
  TEST_ASSERT_FALSE(d.from_cache);
  TEST_ASSERT_EQUAL_UINT32(60, r32(out + d.response_len - 10));   // TTL del bloqueo, no el de la cache
}

void test_respuesta_caducada_se_reenvia() {
  uint8_t q[300], resp[512], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  size_t rn = respuesta_upstream(q, n, 10, resp);
  TEST_ASSERT_TRUE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));

  d = manejar(q, n, 10000, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.from_cache);
}

void test_la_cache_distingue_el_tipo_de_consulta() {
  uint8_t q[300], q6[300], resp[512], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  size_t rn = respuesta_upstream(q, n, 300, resp);
  TEST_ASSERT_TRUE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));

  size_t n6 = consulta("www.google.com", 28, q6);   // AAAA
  d = manejar(q6, n6, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
}

void test_no_guarda_respuesta_con_otro_id() {
  uint8_t q[300], resp[512], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  size_t rn = respuesta_upstream(q, n, 300, resp);
  resp[1] ^= 0xFF;                        // ID distinto
  TEST_ASSERT_FALSE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));

  d = manejar(q, n, 0, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
}

void test_no_guarda_respuesta_de_otro_dominio() {
  uint8_t q[300], qx[300], resp[512], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  size_t nx = consulta("otro.com", 1, qx);
  size_t rn = respuesta_upstream(qx, nx, 300, resp);   // misma ID, pero contesta a otro dominio
  TEST_ASSERT_FALSE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));
}

void test_acepta_respuesta_con_otras_mayusculas() {
  uint8_t q[300], qu[300], resp[512], out[512];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  size_t nu = consulta("WWW.GOOGLE.COM", 1, qu);
  size_t rn = respuesta_upstream(qu, nu, 300, resp);   // el upstream repite otras mayusculas
  TEST_ASSERT_TRUE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));

  d = manejar(q, n, 1000, out, sizeof(out));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_RESPOND, d.action);
  TEST_ASSERT_TRUE(d.from_cache);
}

void test_buffer_pequeno_con_cache_deja_pasar() {
  uint8_t q[300], resp[512], out[512], poco[10];
  size_t n = consulta("www.google.com", 1, q);
  DnsDecision d = manejar(q, n, 0, out, sizeof(out));
  size_t rn = respuesta_upstream(q, n, 300, resp);
  TEST_ASSERT_TRUE(dns_store_upstream_response(g_cache, q, n, d.question, resp, rn, 0));

  d = manejar(q, n, 1000, poco, sizeof(poco));
  TEST_ASSERT_EQUAL_INT(DNS_ACTION_FORWARD, d.action);
  TEST_ASSERT_FALSE(d.from_cache);
  TEST_ASSERT_EQUAL_UINT32(0, d.response_len);
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_bloquea_dominio_de_la_lista);
  RUN_TEST(test_bloquea_subdominios);
  RUN_TEST(test_dominio_permitido_sin_cache_se_reenvia);
  RUN_TEST(test_aaaa_bloqueado_da_respuesta_vacia);
  RUN_TEST(test_ignora_mayusculas_y_minusculas);
  RUN_TEST(test_paquetes_invalidos_se_ignoran);
  RUN_TEST(test_modo_nxdomain);
  RUN_TEST(test_clase_distinta_de_in_se_reenvia);
  RUN_TEST(test_buffer_pequeno_deja_pasar);
  RUN_TEST(test_guarda_y_sirve_desde_cache);
  RUN_TEST(test_la_cache_repite_las_mayusculas_de_la_consulta);
  RUN_TEST(test_dominio_bloqueado_no_se_sirve_de_la_cache);
  RUN_TEST(test_respuesta_caducada_se_reenvia);
  RUN_TEST(test_la_cache_distingue_el_tipo_de_consulta);
  RUN_TEST(test_no_guarda_respuesta_con_otro_id);
  RUN_TEST(test_no_guarda_respuesta_de_otro_dominio);
  RUN_TEST(test_acepta_respuesta_con_otras_mayusculas);
  RUN_TEST(test_buffer_pequeno_con_cache_deja_pasar);
  return UNITY_END();
}