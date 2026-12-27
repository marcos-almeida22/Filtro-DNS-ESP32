#pragma once
#include <Arduino.h>
#include <IPAddress.h>
#include "blocklist.h"
#include "dns_response.h"
#include "stats.h"

// Servidor DNS de la placa: recibe consultas por UDP (puerto 53), las resuelve con dns_handler
// y reenvia al upstream las que hacen falta. Modulo de hardware: solo se prueba con la placa.

struct DnsForwarderConfig {
  const Blocklist* blocklist = nullptr;   // obligatorio; debe seguir vivo mientras se use
  IPAddress upstream1;                    // DNS al que se reenvia (obligatorio)
  IPAddress upstream2;                    // DNS de respaldo (0.0.0.0 = ninguno)
  DnsBlockMode block_mode = BLOCK_NULL_IP;
  uint32_t upstream_timeout_ms = 1500;    // espera maxima por cada upstream
  uint32_t cache_entries = 2000;          // ~544 bytes cada una, en PSRAM
  bool log = false;                       // una linea por consulta por el puerto serie
};

// Reserva la cache y abre el puerto 53. Llamar cuando el WiFi ya este conectado.
bool dns_forwarder_begin(const DnsForwarderConfig& cfg);

// Atiende, como mucho, una consulta. Devuelve true si habia un paquete que atender.
// Llamar en cada vuelta del loop().
bool dns_forwarder_update();

// Estadisticas acumuladas desde el arranque.
const Stats& dns_forwarder_stats();

// Vacia la cache (p. ej. tras actualizar la lista de bloqueo).
void dns_forwarder_clear_cache();