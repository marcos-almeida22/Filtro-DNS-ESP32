#include "dns_forwarder.h"
#include <WiFi.h>
#include <WiFiUdp.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include "dns_handler.h"

static const uint16_t DNS_PORT = 53;
static const size_t QUERY_BUF = 512;       // las consultas normales caben de sobra
static const size_t REPLY_BUF = 512;       // respuestas de bloqueo o de la cache
static const size_t UPSTREAM_BUF = 1500;   // respuestas del upstream

static WiFiUDP g_server;     // recibe las consultas de los clientes (puerto 53)
static WiFiUDP g_upstream;   // envia al upstream y recibe sus respuestas (puerto efimero)
static DnsForwarderConfig g_cfg;
static DnsCache g_cache;
static Stats g_stats;
static bool g_started = false;

static uint8_t g_query[QUERY_BUF];
static uint8_t g_reply[REPLY_BUF];
static uint8_t g_resp[UPSTREAM_BUF];

static DnsCacheEntry* g_cache_mem = nullptr;
static uint32_t g_cache_len = 0;

static uint64_t ahora_ms() {
  return (uint64_t)(esp_timer_get_time() / 1000);
}

static void log_consulta(const char* etiqueta, const DnsQuestion* q) {
  if (!g_cfg.log) return;
  if (q) Serial.printf("%-14s %s (tipo %u)\n", etiqueta, q->name, (unsigned)q->qtype);
  else Serial.printf("%-14s\n", etiqueta);
}

static void registrar_invalida() {
  stats_record(g_stats, STATS_INVALID, nullptr, 0);
  log_consulta("INVALIDO", nullptr);
}

static void enviar(const IPAddress& ip, uint16_t puerto, const uint8_t* datos, size_t n) {
  g_server.beginPacket(ip, puerto);
  g_server.write(datos, n);
  g_server.endPacket();
}

// Pregunta a un upstream y espera su respuesta (en g_resp). Devuelve su longitud, o 0.
static size_t preguntar(const IPAddress& servidor, const uint8_t* q, size_t qn, const DnsQuestion& qs) {
  while (g_upstream.parsePacket() > 0) g_upstream.flush();   // restos de consultas anteriores

  g_upstream.beginPacket(servidor, DNS_PORT);
  g_upstream.write(q, qn);
  if (!g_upstream.endPacket()) return 0;

  const uint32_t t0 = millis();
  while (millis() - t0 < g_cfg.upstream_timeout_ms) {
    const int tam = g_upstream.parsePacket();
    if (tam <= 0) {
      delay(1);
      continue;
    }
    const bool origen_ok = (g_upstream.remoteIP() == servidor && g_upstream.remotePort() == DNS_PORT);
    if (!origen_ok || (size_t)tam > UPSTREAM_BUF) {
      g_upstream.flush();
      continue;
    }
    const int n = g_upstream.read(g_resp, UPSTREAM_BUF);
    if (n > 0 && dns_response_matches_query(q, qn, qs, g_resp, (size_t)n)) return (size_t)n;
    // paquete que no corresponde a la consulta: se descarta y se sigue esperando
  }
  return 0;
}

static size_t consultar_upstream(const uint8_t* q, size_t qn, const DnsQuestion& qs) {
  size_t n = preguntar(g_cfg.upstream1, q, qn, qs);
  if (n == 0 && (uint32_t)g_cfg.upstream2 != 0) n = preguntar(g_cfg.upstream2, q, qn, qs);
  return n;
}

bool dns_forwarder_begin(const DnsForwarderConfig& cfg) {
  if (g_started) return true;
  if (!cfg.blocklist) return false;
  g_cfg = cfg;

  if (!g_cache_mem) {                      // la cache se reserva una sola vez, aunque se reintente
    size_t entradas = cfg.cache_entries;
    g_cache_mem = (DnsCacheEntry*)heap_caps_malloc(entradas * sizeof(DnsCacheEntry),
                                                   MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!g_cache_mem) {                    // sin PSRAM: cache pequena en el heap normal
      entradas = 32;
      g_cache_mem = (DnsCacheEntry*)malloc(entradas * sizeof(DnsCacheEntry));
    }
    if (!g_cache_mem) return false;
    g_cache_len = (uint32_t)entradas;
    dns_cache_init(g_cache, g_cache_mem, g_cache_len);
    stats_reset(g_stats);
  }

  if (!g_server.begin(DNS_PORT)) return false;
  if (!g_upstream.begin(0)) return false;

  g_started = true;
  return true;
}

bool dns_forwarder_update() {
  if (!g_started) return false;

  const int tam = g_server.parsePacket();
  if (tam <= 0) return false;

  const IPAddress cliente = g_server.remoteIP();
  const uint16_t puerto = g_server.remotePort();

  if ((size_t)tam > QUERY_BUF) {
    g_server.flush();
    registrar_invalida();
    return true;
  }
  const int n = g_server.read(g_query, QUERY_BUF);
  if (n <= 0) {
    registrar_invalida();
    return true;
  }

  DnsDecision d = dns_handle_query(*g_cfg.blocklist, g_cache, g_cfg.block_mode, g_query, (size_t)n,
                                   ahora_ms(), g_reply, sizeof(g_reply));

  if (d.action == DNS_ACTION_IGNORE) {
    registrar_invalida();
    return true;
  }

  if (d.action == DNS_ACTION_RESPOND) {
    enviar(cliente, puerto, g_reply, d.response_len);
    if (d.blocked) {
      stats_record(g_stats, STATS_BLOCKED, d.question.name, d.question.qtype);
      log_consulta("BLOQUEADO", &d.question);
    } else {
      stats_record(g_stats, STATS_CACHE_HIT, d.question.name, d.question.qtype);
      log_consulta("CACHE", &d.question);
    }
    return true;
  }

  // DNS_ACTION_FORWARD
  const size_t rn = consultar_upstream(g_query, (size_t)n, d.question);
  if (rn == 0) {
    stats_record(g_stats, STATS_UPSTREAM_FAIL, d.question.name, d.question.qtype);
    log_consulta("SIN RESPUESTA", &d.question);
    return true;
  }

  enviar(cliente, puerto, g_resp, rn);     // primero al cliente, despues a la cache
  if (d.question.qclass == 1) {
    dns_store_upstream_response(g_cache, g_query, (size_t)n, d.question, g_resp, rn, ahora_ms());
  }
  stats_record(g_stats, STATS_FORWARDED, d.question.name, d.question.qtype);
  log_consulta("REENVIADO", &d.question);
  return true;
}

const Stats& dns_forwarder_stats() {
  return g_stats;
}

void dns_forwarder_clear_cache() {
  if (g_started) dns_cache_clear(g_cache);
}