#include <unity.h>
#include <stdio.h>
#include <string.h>
#include "stats.h"

static Stats g_s;

void setUp() { stats_reset(g_s); }
void tearDown() {}

static void registrar(StatsOutcome o, const char* name, uint16_t qtype, int veces) {
  for (int i = 0; i < veces; i++) stats_record(g_s, o, name, qtype);
}

void test_empieza_a_cero() {
  StatsTopEntry out[4];
  TEST_ASSERT_EQUAL_UINT32(0, stats_total_queries(g_s));
  TEST_ASSERT_EQUAL_UINT32(0, g_s.invalid);
  TEST_ASSERT_EQUAL_UINT32(0, stats_top_list(g_s.top_queried, out, 4));
  TEST_ASSERT_EQUAL_UINT32(0, stats_top_list(g_s.top_blocked, out, 4));
}

void test_cuenta_cada_resultado() {
  registrar(STATS_BLOCKED, "ads.com", 1, 2);
  registrar(STATS_FORWARDED, "ok.com", 1, 1);
  registrar(STATS_CACHE_HIT, "ok.com", 1, 1);
  registrar(STATS_UPSTREAM_FAIL, "caido.com", 1, 1);
  registrar(STATS_INVALID, NULL, 0, 1);
  TEST_ASSERT_EQUAL_UINT32(2, g_s.blocked);
  TEST_ASSERT_EQUAL_UINT32(1, g_s.forwarded);
  TEST_ASSERT_EQUAL_UINT32(1, g_s.cache_hits);
  TEST_ASSERT_EQUAL_UINT32(1, g_s.upstream_fail);
  TEST_ASSERT_EQUAL_UINT32(1, g_s.invalid);
  TEST_ASSERT_EQUAL_UINT32(5, stats_total_queries(g_s));   // los invalidos no cuentan
}

void test_cuenta_tipos_de_consulta() {
  registrar(STATS_FORWARDED, "a.com", 1, 3);
  registrar(STATS_FORWARDED, "a.com", 28, 2);
  registrar(STATS_FORWARDED, "a.com", 15, 1);   // MX
  TEST_ASSERT_EQUAL_UINT32(3, g_s.qtype_a);
  TEST_ASSERT_EQUAL_UINT32(2, g_s.qtype_aaaa);
  TEST_ASSERT_EQUAL_UINT32(1, g_s.qtype_other);
}

void test_invalidos_no_afectan_a_tipos_ni_rankings() {
  stats_record(g_s, STATS_INVALID, "x.com", 1);
  StatsTopEntry out[4];
  TEST_ASSERT_EQUAL_UINT32(1, g_s.invalid);
  TEST_ASSERT_EQUAL_UINT32(0, g_s.qtype_a);
  TEST_ASSERT_EQUAL_UINT32(0, stats_top_list(g_s.top_queried, out, 4));
}

void test_ranking_ordenado_de_mayor_a_menor() {
  registrar(STATS_FORWARDED, "a.com", 1, 3);
  registrar(STATS_FORWARDED, "b.com", 1, 1);
  registrar(STATS_FORWARDED, "c.com", 1, 2);
  StatsTopEntry out[8];
  size_t n = stats_top_list(g_s.top_queried, out, 8);
  TEST_ASSERT_EQUAL_UINT32(3, n);
  TEST_ASSERT_EQUAL_STRING("a.com", out[0].name);
  TEST_ASSERT_EQUAL_UINT32(3, out[0].count);
  TEST_ASSERT_EQUAL_STRING("c.com", out[1].name);
  TEST_ASSERT_EQUAL_UINT32(2, out[1].count);
  TEST_ASSERT_EQUAL_STRING("b.com", out[2].name);
  TEST_ASSERT_EQUAL_UINT32(1, out[2].count);
}

void test_ranking_de_bloqueados_solo_cuenta_bloqueados() {
  registrar(STATS_BLOCKED, "ads.com", 1, 2);
  registrar(STATS_FORWARDED, "ok.com", 1, 5);
  StatsTopEntry out[8];

  size_t nb = stats_top_list(g_s.top_blocked, out, 8);
  TEST_ASSERT_EQUAL_UINT32(1, nb);
  TEST_ASSERT_EQUAL_STRING("ads.com", out[0].name);
  TEST_ASSERT_EQUAL_UINT32(2, out[0].count);

  size_t nq = stats_top_list(g_s.top_queried, out, 8);
  TEST_ASSERT_EQUAL_UINT32(2, nq);
  TEST_ASSERT_EQUAL_STRING("ok.com", out[0].name);   // el mas consultado
}

void test_tabla_llena_sustituye_al_de_menor_cuenta() {
  registrar(STATS_FORWARDED, "frecuente.com", 1, 10);
  char nombre[32];
  for (int i = 0; i < STATS_TOP_SLOTS - 1; i++) {      // rellena el resto de huecos
    snprintf(nombre, sizeof(nombre), "host%d.com", i);
    stats_record(g_s, STATS_FORWARDED, nombre, 1);
  }
  registrar(STATS_FORWARDED, "nuevo.com", 1, 1);       // tabla llena: sustituye a uno de cuenta 1

  StatsTopEntry out[STATS_TOP_SLOTS];
  size_t n = stats_top_list(g_s.top_queried, out, STATS_TOP_SLOTS);
  TEST_ASSERT_EQUAL_UINT32(STATS_TOP_SLOTS, n);
  TEST_ASSERT_EQUAL_STRING("frecuente.com", out[0].name);
  TEST_ASSERT_EQUAL_UINT32(10, out[0].count);
  TEST_ASSERT_EQUAL_STRING("nuevo.com", out[1].name);
  TEST_ASSERT_EQUAL_UINT32(2, out[1].count);           // cuenta heredada (1) + 1
}

void test_la_lista_respeta_el_maximo_pedido() {
  registrar(STATS_FORWARDED, "a.com", 1, 5);
  registrar(STATS_FORWARDED, "b.com", 1, 4);
  registrar(STATS_FORWARDED, "c.com", 1, 3);
  registrar(STATS_FORWARDED, "d.com", 1, 2);
  registrar(STATS_FORWARDED, "e.com", 1, 1);
  StatsTopEntry out[3];
  size_t n = stats_top_list(g_s.top_queried, out, 3);
  TEST_ASSERT_EQUAL_UINT32(3, n);
  TEST_ASSERT_EQUAL_STRING("a.com", out[0].name);
  TEST_ASSERT_EQUAL_STRING("c.com", out[2].name);
}

void test_reset_deja_todo_a_cero() {
  registrar(STATS_BLOCKED, "ads.com", 1, 3);
  stats_reset(g_s);
  StatsTopEntry out[4];
  TEST_ASSERT_EQUAL_UINT32(0, g_s.blocked);
  TEST_ASSERT_EQUAL_UINT32(0, stats_total_queries(g_s));
  TEST_ASSERT_EQUAL_UINT32(0, stats_top_list(g_s.top_blocked, out, 4));
}

void test_guarda_nombres_largos_completos() {
  char largo[254];
  memset(largo, 'a', 253);
  largo[253] = '\0';
  stats_record(g_s, STATS_FORWARDED, largo, 1);
  StatsTopEntry out[2];
  TEST_ASSERT_EQUAL_UINT32(1, stats_top_list(g_s.top_queried, out, 2));
  TEST_ASSERT_EQUAL_STRING(largo, out[0].name);
}

void test_nombre_nulo_no_rompe() {
  stats_record(g_s, STATS_BLOCKED, NULL, 1);
  StatsTopEntry out[2];
  TEST_ASSERT_EQUAL_UINT32(1, g_s.blocked);
  TEST_ASSERT_EQUAL_UINT32(0, stats_top_list(g_s.top_blocked, out, 2));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_empieza_a_cero);
  RUN_TEST(test_cuenta_cada_resultado);
  RUN_TEST(test_cuenta_tipos_de_consulta);
  RUN_TEST(test_invalidos_no_afectan_a_tipos_ni_rankings);
  RUN_TEST(test_ranking_ordenado_de_mayor_a_menor);
  RUN_TEST(test_ranking_de_bloqueados_solo_cuenta_bloqueados);
  RUN_TEST(test_tabla_llena_sustituye_al_de_menor_cuenta);
  RUN_TEST(test_la_lista_respeta_el_maximo_pedido);
  RUN_TEST(test_reset_deja_todo_a_cero);
  RUN_TEST(test_guarda_nombres_largos_completos);
  RUN_TEST(test_nombre_nulo_no_rompe);
  return UNITY_END();
}