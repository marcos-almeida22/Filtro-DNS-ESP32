#include "net_manager.h"
#include <WiFi.h>

static const uint32_t BACKOFF_MIN_MS = 5000;
static const uint32_t BACKOFF_MAX_MS = 60000;

static NetConfig g_cfg = {nullptr, nullptr, nullptr};
static bool g_started = false;
static bool g_was_connected = false;
static uint32_t g_last_attempt_ms = 0;
static uint32_t g_backoff_ms = BACKOFF_MIN_MS;
static uint32_t g_drops = 0;

void net_begin(const NetConfig& cfg) {
  g_cfg = cfg;
  WiFi.persistent(false);              // no escribir las credenciales en la flash
  WiFi.setHostname(cfg.hostname);      // antes de activar el modo estacion
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);                // radio siempre despierta: menos latencia
  WiFi.setAutoReconnect(true);
  WiFi.begin(cfg.ssid, cfg.password);

  g_started = true;
  g_was_connected = false;
  g_last_attempt_ms = millis();
  g_backoff_ms = BACKOFF_MIN_MS;
}

void net_update() {
  if (!g_started) return;
  const uint32_t ahora = millis();

  if (WiFi.status() == WL_CONNECTED) {
    if (!g_was_connected) {            // acaba de (re)conectar
      g_was_connected = true;
      g_backoff_ms = BACKOFF_MIN_MS;
    }
    return;
  }

  if (g_was_connected) {               // acaba de perder la conexion
    g_was_connected = false;
    g_drops++;
    g_last_attempt_ms = ahora;
    return;                            // el framework ya intenta reconectar solo
  }

  if (ahora - g_last_attempt_ms >= g_backoff_ms) {
    WiFi.disconnect();
    WiFi.begin(g_cfg.ssid, g_cfg.password);
    g_last_attempt_ms = ahora;
    g_backoff_ms = g_backoff_ms * 2 > BACKOFF_MAX_MS ? BACKOFF_MAX_MS : g_backoff_ms * 2;
  }
}

bool net_wait_connected(uint32_t timeout_ms) {
  const uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < timeout_ms) delay(100);
  return WiFi.status() == WL_CONNECTED;
}

bool net_is_connected() { return WiFi.status() == WL_CONNECTED; }
IPAddress net_local_ip() { return WiFi.localIP(); }
IPAddress net_gateway_ip() { return WiFi.gatewayIP(); }
int net_rssi() { return net_is_connected() ? (int)WiFi.RSSI() : 0; }
uint32_t net_drop_count() { return g_drops; }