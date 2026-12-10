#include <unity.h>
#include <string.h>
#include <algorithm>
#include <string>
#include <vector>
#include "blocklist.h"

// Construye en memoria una lista con el mismo formato que genera tools/build_blocklist.py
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

void setUp() {}
void tearDown() {}

void test_hash_coincide_con_python() {
  // Valores calculados con tools/build_blocklist.py (hash40)
  TEST_ASSERT_EQUAL_UINT64(0x634e2714c6ULL, blocklist_hash("example.com"));
  TEST_ASSERT_EQUAL_UINT64(0x58979aa55eULL, blocklist_hash("ads.example.com"));
  TEST_ASSERT_EQUAL_UINT64(0xd9058e1ed2ULL, blocklist_hash("tracker.net"));
}

void test_init_rechaza_datos_invalidos() {
  Blocklist bl;
  const uint8_t corto[] = {'B', 'L', 'K', '1'};
  TEST_ASSERT_FALSE(blocklist_init(bl, corto, sizeof(corto)));

  std::vector<uint8_t> mala = construir({"a.com"});
  mala[0] = 'X';
  TEST_ASSERT_FALSE(blocklist_init(bl, mala.data(), mala.size()));

  std::vector<uint8_t> truncada = construir({"a.com", "b.com"});
  truncada.pop_back();
  TEST_ASSERT_FALSE(blocklist_init(bl, truncada.data(), truncada.size()));
}

void test_encuentra_dominios_exactos() {
  auto datos = construir({"ads.example.com", "tracker.net", "doubleclick.net"});
  Blocklist bl;
  TEST_ASSERT_TRUE(blocklist_init(bl, datos.data(), datos.size()));
  TEST_ASSERT_EQUAL_UINT32(3, bl.count);
  TEST_ASSERT_TRUE(blocklist_is_blocked(bl, "ads.example.com"));
  TEST_ASSERT_TRUE(blocklist_is_blocked(bl, "tracker.net"));
  TEST_ASSERT_FALSE(blocklist_is_blocked(bl, "example.com"));
  TEST_ASSERT_FALSE(blocklist_is_blocked(bl, "google.com"));
}

void test_bloquea_subdominios_de_un_dominio_bloqueado() {
  auto datos = construir({"tracker.net"});
  Blocklist bl;
  TEST_ASSERT_TRUE(blocklist_init(bl, datos.data(), datos.size()));
  TEST_ASSERT_TRUE(blocklist_is_blocked(bl, "cdn.eu.tracker.net"));
  TEST_ASSERT_FALSE(blocklist_is_blocked(bl, "mitracker.net"));  // no es subdominio
}

void test_no_comprueba_el_tld_solo() {
  auto datos = construir({"com"});
  Blocklist bl;
  TEST_ASSERT_TRUE(blocklist_init(bl, datos.data(), datos.size()));
  TEST_ASSERT_FALSE(blocklist_is_blocked(bl, "example.com"));
}

void test_lista_vacia() {
  auto datos = construir({});
  Blocklist bl;
  TEST_ASSERT_TRUE(blocklist_init(bl, datos.data(), datos.size()));
  TEST_ASSERT_FALSE(blocklist_is_blocked(bl, "ads.example.com"));
}

void test_busqueda_binaria_con_muchas_entradas() {
  std::vector<std::string> nombres;
  std::vector<const char*> ptrs;
  for (int i = 0; i < 5000; i++) nombres.push_back("host" + std::to_string(i) + ".test.org");
  for (auto& s : nombres) ptrs.push_back(s.c_str());
  auto datos = construir(ptrs);
  Blocklist bl;
  TEST_ASSERT_TRUE(blocklist_init(bl, datos.data(), datos.size()));
  for (int i = 0; i < 5000; i += 7)
    TEST_ASSERT_TRUE(blocklist_is_blocked(bl, nombres[i].c_str()));
  TEST_ASSERT_FALSE(blocklist_is_blocked(bl, "host5000.test.org"));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_hash_coincide_con_python);
  RUN_TEST(test_init_rechaza_datos_invalidos);
  RUN_TEST(test_encuentra_dominios_exactos);
  RUN_TEST(test_bloquea_subdominios_de_un_dominio_bloqueado);
  RUN_TEST(test_no_comprueba_el_tld_solo);
  RUN_TEST(test_lista_vacia);
  RUN_TEST(test_busqueda_binaria_con_muchas_entradas);
  return UNITY_END();
}