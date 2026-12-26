#include <unity.h>
#include <string.h>
#include <vector>
#include "dns_cache.h"

static void w16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void w32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint32_t r32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static size_t escribir_nombre(uint8_t* out, size_t pos, const char* dominio) {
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
  return pos;
}

// Respuesta A de un upstream: un registro con `ttl`. El campo TTL queda en len - 10.
static size_t respuesta_a(const char* dominio, uint16_t id, uint32_t ttl, uint8_t* out) {
  memset(out, 0, 12);
  w16(out, id); w16(out + 2, 0x8180); w16(out + 4, 1); w16(out + 6, 1);
  size_t pos = escribir_nombre(out, 12, dominio);
  w16(out + pos, 1); w16(out + pos + 2, 1); pos += 4;
  w16(out + pos, 0xC00C); w16(out + pos + 2, 1); w16(out + pos + 4, 1);
  w32(out + pos + 6, ttl); w16(out + pos + 10, 4);
  out[pos + 12] = 1; out[pos + 13] = 2; out[pos + 14] = 3; out[pos + 15] = 4;
  return pos + 16;
}

// Respuesta NXDOMAIN con un registro SOA en la seccion de autoridad. El TTL queda en len - 28.
static size_t respuesta_nxdomain(const char* dominio, uint16_t id, uint32_t soa_ttl, uint8_t* out) {
  memset(out, 0, 12);
  w16(out, id); w16(out + 2, 0x8183); w16(out + 4, 1); w16(out + 8, 1);
  size_t pos = escribir_nombre(out, 12, dominio);
  w16(out + pos, 1); w16(out + pos + 2, 1); pos += 4;
  w16(out + pos, 0xC00C); w16(out + pos + 2, 6); w16(out + pos + 4, 1);
  w32(out + pos + 6, soa_ttl); w16(out + pos + 10, 22);
  memset(out + pos + 12, 0, 22);
  return pos + 34;
}

static std::vector<DnsCacheEntry> g_store;
static DnsCache g_cache;

void setUp() {
  g_store.assign(8, DnsCacheEntry());
  dns_cache_init(g_cache, g_store.data(), 8);
}
void tearDown() {}

void test_guarda_y_devuelve_con_id_y_ttl_ajustados() {
  uint8_t resp[512], out[512];
  size_t n = respuesta_a("example.com", 0x1111, 300, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));

  size_t m = dns_cache_get(g_cache, "example.com", 1, 1, 0x2222, 1000, out, sizeof(out));
  TEST_ASSERT_EQUAL_UINT32(n, m);
  TEST_ASSERT_EQUAL_HEX8(0x22, out[0]);   // ID de la consulta nueva
  TEST_ASSERT_EQUAL_HEX8(0x22, out[1]);
  TEST_ASSERT_EQUAL_INT(0, memcmp(out + 2, resp + 2, n - 12));
  TEST_ASSERT_EQUAL_UINT32(299, r32(out + n - 10));   // 300 - 1 segundo
  TEST_ASSERT_EQUAL_INT(0, memcmp(out + n - 6, resp + n - 6, 6));  // longitud de datos + IP
}

void test_no_confunde_tipo_ni_dominio() {
  uint8_t resp[512], out[512];
  size_t n = respuesta_a("example.com", 1, 300, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "example.com", 28, 1, 1, 0, out, sizeof(out)));
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "example.org", 1, 1, 1, 0, out, sizeof(out)));
}

void test_caduca_al_cumplirse_el_ttl() {
  uint8_t resp[512], out[512];
  size_t n = respuesta_a("example.com", 1, 10, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));
  TEST_ASSERT_TRUE(dns_cache_get(g_cache, "example.com", 1, 1, 1, 9999, out, sizeof(out)) > 0);
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "example.com", 1, 1, 1, 10000, out, sizeof(out)));
}

void test_ttl_cero_no_se_cachea() {
  uint8_t resp[512];
  size_t n = respuesta_a("example.com", 1, 0, resp);
  TEST_ASSERT_FALSE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));
}

void test_nxdomain_se_cachea_con_el_ttl_del_soa() {
  uint8_t resp[512], out[512];
  size_t n = respuesta_nxdomain("nope.example.com", 0x3333, 60, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "nope.example.com", 1, 1, resp, n, 0));

  size_t m = dns_cache_get(g_cache, "nope.example.com", 1, 1, 0x4444, 10000, out, sizeof(out));
  TEST_ASSERT_EQUAL_UINT32(n, m);
  TEST_ASSERT_EQUAL_HEX8(3, out[3] & 0x0F);            // sigue siendo NXDOMAIN
  TEST_ASSERT_EQUAL_UINT32(50, r32(out + n - 28));     // 60 - 10 segundos
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "nope.example.com", 1, 1, 1, 60000, out, sizeof(out)));
}

void test_no_cachea_errores_ni_truncadas() {
  uint8_t resp[512], r2[512];
  size_t n = respuesta_a("example.com", 1, 300, resp);

  memcpy(r2, resp, n);
  r2[3] = (uint8_t)((r2[3] & 0xF0) | 2);   // SERVFAIL
  TEST_ASSERT_FALSE(dns_cache_put(g_cache, "example.com", 1, 1, r2, n, 0));

  memcpy(r2, resp, n);
  r2[2] |= 0x02;                           // bit TC
  TEST_ASSERT_FALSE(dns_cache_put(g_cache, "example.com", 1, 1, r2, n, 0));

  memcpy(r2, resp, n);
  r2[2] &= 0x7F;                           // QR = 0: es una consulta
  TEST_ASSERT_FALSE(dns_cache_put(g_cache, "example.com", 1, 1, r2, n, 0));
}

void test_rechaza_paquetes_invalidos() {
  uint8_t resp[512];
  size_t n = respuesta_a("example.com", 1, 300, resp);
  TEST_ASSERT_FALSE(dns_cache_put(g_cache, "example.com", 1, 1, resp, 5, 0));        // demasiado corto
  TEST_ASSERT_FALSE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n - 2, 0));    // truncado
}

void test_expulsa_la_menos_usada() {
  dns_cache_init(g_cache, g_store.data(), 2);
  uint8_t r[512], out[512];
  size_t n = respuesta_a("a.com", 1, 300, r);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "a.com", 1, 1, r, n, 0));
  n = respuesta_a("b.com", 1, 300, r);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "b.com", 1, 1, r, n, 0));
  TEST_ASSERT_TRUE(dns_cache_get(g_cache, "a.com", 1, 1, 1, 10, out, sizeof(out)) > 0);  // usa "a"
  n = respuesta_a("c.com", 1, 300, r);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "c.com", 1, 1, r, n, 20));

  TEST_ASSERT_TRUE(dns_cache_get(g_cache, "a.com", 1, 1, 1, 30, out, sizeof(out)) > 0);
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "b.com", 1, 1, 1, 30, out, sizeof(out)));
  TEST_ASSERT_TRUE(dns_cache_get(g_cache, "c.com", 1, 1, 1, 30, out, sizeof(out)) > 0);
}

void test_las_caducadas_se_reutilizan_antes_que_las_vigentes() {
  dns_cache_init(g_cache, g_store.data(), 2);
  uint8_t r[512], out[512];
  size_t n = respuesta_a("a.com", 1, 10, r);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "a.com", 1, 1, r, n, 0));
  n = respuesta_a("b.com", 1, 300, r);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "b.com", 1, 1, r, n, 0));
  n = respuesta_a("c.com", 1, 300, r);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "c.com", 1, 1, r, n, 20000));  // "a" ya caduco

  TEST_ASSERT_TRUE(dns_cache_get(g_cache, "b.com", 1, 1, 1, 20001, out, sizeof(out)) > 0);
  TEST_ASSERT_TRUE(dns_cache_get(g_cache, "c.com", 1, 1, 1, 20001, out, sizeof(out)) > 0);
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "a.com", 1, 1, 1, 20001, out, sizeof(out)));
}

void test_guardar_de_nuevo_reemplaza_la_entrada() {
  uint8_t resp[512], out[512];
  size_t n = respuesta_a("example.com", 1, 300, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));
  n = respuesta_a("example.com", 1, 20, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "example.com", 1, 1, 1, 25000, out, sizeof(out)));
}

void test_el_ttl_tiene_tope_de_una_hora() {
  uint8_t resp[512], out[512];
  size_t n = respuesta_a("example.com", 1, 100000, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));
  TEST_ASSERT_TRUE(dns_cache_get(g_cache, "example.com", 1, 1, 1, 3599999, out, sizeof(out)) > 0);
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "example.com", 1, 1, 1, 3600000, out, sizeof(out)));
}

void test_buffer_de_salida_pequeno() {
  uint8_t resp[512], out[512];
  size_t n = respuesta_a("example.com", 1, 300, resp);
  TEST_ASSERT_TRUE(dns_cache_put(g_cache, "example.com", 1, 1, resp, n, 0));
  TEST_ASSERT_EQUAL_UINT32(0, dns_cache_get(g_cache, "example.com", 1, 1, 1, 0, out, n - 1));
  TEST_ASSERT_EQUAL_UINT32(n, dns_cache_get(g_cache, "example.com", 1, 1, 1, 0, out, n));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_guarda_y_devuelve_con_id_y_ttl_ajustados);
  RUN_TEST(test_no_confunde_tipo_ni_dominio);
  RUN_TEST(test_caduca_al_cumplirse_el_ttl);
  RUN_TEST(test_ttl_cero_no_se_cachea);
  RUN_TEST(test_nxdomain_se_cachea_con_el_ttl_del_soa);
  RUN_TEST(test_no_cachea_errores_ni_truncadas);
  RUN_TEST(test_rechaza_paquetes_invalidos);
  RUN_TEST(test_expulsa_la_menos_usada);
  RUN_TEST(test_las_caducadas_se_reutilizan_antes_que_las_vigentes);
  RUN_TEST(test_guardar_de_nuevo_reemplaza_la_entrada);
  RUN_TEST(test_el_ttl_tiene_tope_de_una_hora);
  RUN_TEST(test_buffer_de_salida_pequeno);
  return UNITY_END();
}