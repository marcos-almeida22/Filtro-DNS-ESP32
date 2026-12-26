# Arquitectura

Filtro DNS para red domestica sobre ESP32-S3 (N16R8), desarrollado con PlatformIO + Arduino.

## Flujo de una consulta

```
Cliente --UDP:53--> [net_manager] --> [dns_core: parsear]
                                          |
                                  [blocklist: ¿bloqueado?]
                                   |si              |no
                        [dns_core: respuesta     [dns_cache: ¿en cache?]
                         0.0.0.0 / NXDOMAIN]       |si          |no
                                   |               |     [dns_forwarder -> upstream]
                                   +------> respuesta al cliente <----+
                                   |
                               [stats: contadores y log]
```

## Modulos (carpeta `lib/`)

| Modulo | Responsabilidad | Depende de hardware |
|---|---|---|
| `dns_core` | Parsear consultas y construir respuestas (bloqueo, error) | No (se prueba en PC) |
| `blocklist` | Hash de dominios (40 bits) y busqueda binaria del dominio y sus padres | No (se prueba en PC); la carga desde flash si |
| `dns_cache` | Cache con TTL (en PSRAM) | Casi no |
| `dns_forwarder` | Reenvio al upstream, tabla de consultas pendientes (ID -> cliente), timeouts | Si (sockets) |
| `net_manager` | WiFi (y Ethernet W5500 mas adelante), IP fija, reconexion | Si |
| `stats` | Contadores (total, bloqueadas, por cliente) y registro circular | No |
| `webui` | Panel web de estadisticas y configuracion (ficheros en `data/`) | Si |
| `config` | Ajustes persistentes (upstream, listas, excepciones) en NVS | Si |

Regla: la logica pura (parseo, hash, busqueda, cache, stats) no incluye cabeceras de Arduino/ESP,
para poder probarla con `pio test -e native`. Lo que toca hardware va en `net_manager`,
`dns_forwarder`, `webui` y `config`, y `src/main.cpp` solo conecta las piezas.

## Almacenamiento de la blocklist

- Fichero binario de hashes de 40 bits (5 bytes) ordenados, generado en el PC con `tools/`.
- Se guarda en una particion de datos propia (`blocklist`) y se accede por mapeo en memoria.
- Busqueda binaria; se comprueba el dominio y cada dominio padre (`a.b.com` -> `b.com`).
- Lista de excepciones (allowlist) con prioridad sobre el bloqueo.

## Tareas (FreeRTOS)

Propuesta inicial, a validar con la placa: una tarea de red/DNS en un nucleo y la web/estadisticas
en el otro, para que el panel nunca retrase una respuesta DNS.

## Decisiones tomadas

- Chip: ESP32-S3 N16R8, priorizando funcionalidad y margen a largo plazo.
- Framework: Arduino sobre PlatformIO (se puede pasar a ESP-IDF si el rendimiento lo exige).
- Sin SQLite ni formatos complejos de listas: hashes ordenados en flash.
- Respuesta de bloqueo: `0.0.0.0` para consultas A y respuesta vacía (NOERROR, sin registros) para AAAA y otros tipos. NXDOMAIN quedará como modo alternativo en `dns_core`. 

## Pendiente de decidir

- Particiones (`partitions.csv` propio con particion `blocklist`).
- WiFi vs Ethernet (W5500).
- Politica cuando falla el upstream o la blocklist no esta disponible.
