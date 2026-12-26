#pragma once
#include <Arduino.h>
#include <IPAddress.h>

// Gestion de la conexion WiFi (modo estacion). Modulo de hardware: solo se prueba con la placa.

struct NetConfig {
  const char* ssid;       // no se copian: deben seguir vivos (p. ej. los #define de secrets.h)
  const char* password;
  const char* hostname;
};

// Inicia la conexion WiFi. No bloquea.
void net_begin(const NetConfig& cfg);

// Llamar en cada vuelta del loop(): si la conexion se cae, reintenta con espera creciente.
void net_update();

// Espera (bloqueando) hasta conectar o agotar el tiempo. Devuelve true si hay conexion.
bool net_wait_connected(uint32_t timeout_ms);

bool net_is_connected();
IPAddress net_local_ip();
IPAddress net_gateway_ip();
int net_rssi();                 // intensidad de la senal en dBm (0 si no hay conexion)
uint32_t net_drop_count();      // veces que se ha perdido la conexion desde el arranque