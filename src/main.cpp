#include <Arduino.h>
#include "net_manager.h"
#include "blocklist_storage.h"
#include "dns_forwarder.h"
#include "secrets.h"

// 1 = imprime el estado y una linea por consulta por el puerto serie (para probar con el monitor).
// 0 = silencioso: lo que conviene cuando la placa funciona sola, sin portatil.
#define MODO_DEPURACION 0

static Blocklist g_bl = {nullptr, 0};   // vacia = no bloquea nada, solo reenvia
static bool g_filtro_activo = false;
static uint32_t g_ultimo_intento = 0;

static void iniciarFiltro() {
  DnsForwarderConfig cfg;
  cfg.blocklist = &g_bl;
  cfg.upstream1.fromString(UPSTREAM_DNS_1);
  cfg.upstream2.fromString(UPSTREAM_DNS_2);
  cfg.log = MODO_DEPURACION;
  g_filtro_activo = dns_forwarder_begin(cfg);
#if MODO_DEPURACION
  if (g_filtro_activo) Serial.printf("Filtro DNS escuchando en %s:53\n", net_local_ip().toString().c_str());
  else Serial.println("ERROR: no se pudo arrancar el filtro DNS; se reintentara");
#endif
}

void setup() {
#if MODO_DEPURACION
  Serial.begin(115200);
  uint32_t t0 = millis();
  while (!Serial && millis() - t0 < 5000) delay(10);
#endif

  NetConfig net = {WIFI_SSID, WIFI_PASSWORD, DEVICE_HOSTNAME};
  net_begin(net);
  net_wait_connected(20000);

  const bool lista_ok = blocklist_storage_load(g_bl);
#if MODO_DEPURACION
  if (lista_ok) {
    Serial.printf("Lista de bloqueo: %u dominios (%u KB)\n", (unsigned)g_bl.count,
                  (unsigned)(blocklist_storage_size() / 1024));
  } else {
    Serial.println("SIN lista de bloqueo: no se bloqueara nada. Has ejecutado uploadfs con data/blocklist.bin?");
  }
#else
  (void)lista_ok;
#endif

  if (net_is_connected()) iniciarFiltro();
}

void loop() {
  net_update();

  if (!g_filtro_activo) {                       // sin WiFi al arrancar: reintenta cada 5 s
    if (net_is_connected() && millis() - g_ultimo_intento >= 5000) {
      g_ultimo_intento = millis();
      iniciarFiltro();
    }
    delay(10);
    return;
  }

  if (!dns_forwarder_update()) delay(1);        // solo duerme si no habia nada que atender

#if MODO_DEPURACION
  static uint32_t ultimo = 0;
  if (millis() - ultimo >= 30000) {
    ultimo = millis();
    const Stats& s = dns_forwarder_stats();
    Serial.printf("--- IP %s | lista %u dominios | consultas %u | bloqueadas %u | cache %u | reenviadas %u | sin respuesta %u | invalidas %u\n",
                  net_local_ip().toString().c_str(), (unsigned)g_bl.count,
                  (unsigned)stats_total_queries(s), (unsigned)s.blocked, (unsigned)s.cache_hits,
                  (unsigned)s.forwarded, (unsigned)s.upstream_fail, (unsigned)s.invalid);
  }
#endif
}