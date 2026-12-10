#include <unity.h>
#include <string.h>
#include "dns_packet.h"

// Consulta A para "WwW.Example.com" (mayusculas a proposito)
static const uint8_t QUERY_A[] = {
  0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  3, 'W', 'w', 'W', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
  0x00, 0x01, 0x00, 0x01
};

void setUp() {}
void tearDown() {}

void test_parsea_nombre_y_tipo() {
  DnsQuestion q;
  TEST_ASSERT_TRUE(dns_parse_question(QUERY_A, sizeof(QUERY_A), q));
  TEST_ASSERT_EQUAL_STRING("www.example.com", q.name);
  TEST_ASSERT_EQUAL_UINT16(1, q.qtype);
  TEST_ASSERT_EQUAL_UINT16(1, q.qclass);
  TEST_ASSERT_EQUAL_UINT32(sizeof(QUERY_A), q.end_offset);
}

void test_rechaza_paquete_corto() {
  DnsQuestion q;
  TEST_ASSERT_FALSE(dns_parse_question(QUERY_A, 5, q));
}

void test_rechaza_paquete_truncado() {
  DnsQuestion q;
  TEST_ASSERT_FALSE(dns_parse_question(QUERY_A, sizeof(QUERY_A) - 3, q));
}

void test_rechaza_respuestas() {
  uint8_t resp[sizeof(QUERY_A)];
  memcpy(resp, QUERY_A, sizeof(QUERY_A));
  resp[2] |= 0x80;  // bit QR = respuesta
  DnsQuestion q;
  TEST_ASSERT_FALSE(dns_parse_question(resp, sizeof(resp), q));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_parsea_nombre_y_tipo);
  RUN_TEST(test_rechaza_paquete_corto);
  RUN_TEST(test_rechaza_paquete_truncado);
  RUN_TEST(test_rechaza_respuestas);
  return UNITY_END();
}