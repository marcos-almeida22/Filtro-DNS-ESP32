#include <unity.h>
#include <string.h>
#include "dns_packet.h"
#include "dns_response.h"

// Consulta A para "WwW.Example.com"
static const uint8_t QUERY_A[] = {
  0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  3, 'W', 'w', 'W', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
  0x00, 0x01, 0x00, 0x01
};

void setUp() {}
void tearDown() {}

static DnsQuestion parsear(const uint8_t* pkt, size_t len) {
  DnsQuestion q;
  TEST_ASSERT_TRUE(dns_parse_question(pkt, len, q));
  return q;
}

void test_a_devuelve_0_0_0_0() {
  DnsQuestion q = parsear(QUERY_A, sizeof(QUERY_A));
  uint8_t out[512];
  size_t n = dns_build_block_response(QUERY_A, sizeof(QUERY_A), q, BLOCK_NULL_IP, out, sizeof(out));
  TEST_ASSERT_EQUAL_UINT32(sizeof(QUERY_A) + 16, n);
  TEST_ASSERT_EQUAL_HEX8(0x12, out[0]);   // mismo ID
  TEST_ASSERT_EQUAL_HEX8(0x34, out[1]);
  TEST_ASSERT_EQUAL_HEX8(0x81, out[2]);   // QR=1, RD=1
  TEST_ASSERT_EQUAL_HEX8(0x80, out[3]);   // RA=1, rcode=0
  TEST_ASSERT_EQUAL_HEX8(0x00, out[6]);
  TEST_ASSERT_EQUAL_HEX8(0x01, out[7]);   // ANCOUNT = 1
  TEST_ASSERT_EQUAL_INT(0, memcmp(out + 12, QUERY_A + 12, sizeof(QUERY_A) - 12));
  const uint8_t* a = out + sizeof(QUERY_A);
  TEST_ASSERT_EQUAL_HEX8(0xC0, a[0]);
  TEST_ASSERT_EQUAL_HEX8(0x0C, a[1]);
  TEST_ASSERT_EQUAL_HEX8(4, a[11]);
  for (int i = 12; i < 16; i++) TEST_ASSERT_EQUAL_HEX8(0, a[i]);
}

void test_aaaa_devuelve_respuesta_vacia() {
  uint8_t q6[sizeof(QUERY_A)];
  memcpy(q6, QUERY_A, sizeof(QUERY_A));
  q6[sizeof(QUERY_A) - 3] = 28;           // qtype = AAAA
  DnsQuestion q = parsear(q6, sizeof(q6));
  uint8_t out[512];
  size_t n = dns_build_block_response(q6, sizeof(q6), q, BLOCK_NULL_IP, out, sizeof(out));
  TEST_ASSERT_EQUAL_UINT32(sizeof(q6), n);
  TEST_ASSERT_EQUAL_HEX8(0x80, out[3]);   // NOERROR
  TEST_ASSERT_EQUAL_HEX8(0x00, out[7]);   // ANCOUNT = 0
}

void test_nxdomain() {
  DnsQuestion q = parsear(QUERY_A, sizeof(QUERY_A));
  uint8_t out[512];
  size_t n = dns_build_block_response(QUERY_A, sizeof(QUERY_A), q, BLOCK_NXDOMAIN, out, sizeof(out));
  TEST_ASSERT_EQUAL_UINT32(sizeof(QUERY_A), n);
  TEST_ASSERT_EQUAL_HEX8(0x83, out[3]);   // rcode = 3
  TEST_ASSERT_EQUAL_HEX8(0x00, out[7]);
}

void test_buffer_pequeno() {
  DnsQuestion q = parsear(QUERY_A, sizeof(QUERY_A));
  uint8_t out[40];                        // cabe la pregunta, no la respuesta A
  TEST_ASSERT_EQUAL_UINT32(
      0, dns_build_block_response(QUERY_A, sizeof(QUERY_A), q, BLOCK_NULL_IP, out, sizeof(out)));
}

int main(int, char**) {
  UNITY_BEGIN();
  RUN_TEST(test_a_devuelve_0_0_0_0);
  RUN_TEST(test_aaaa_devuelve_respuesta_vacia);
  RUN_TEST(test_nxdomain);
  RUN_TEST(test_buffer_pequeno);
  return UNITY_END();
}