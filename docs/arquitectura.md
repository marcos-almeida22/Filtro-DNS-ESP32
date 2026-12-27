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

## Descripciones de modulos y partes de ellos

### blocklist
Guarda la lista de dominios bloqueados de forma compacta y la consulta con rapidez.
- Cada dominio se convierte en un hash de 40 bits (FNV-1a de 64 bits recortado), así que cada entrada ocupa 5 bytes.
- Formato del fichero `blocklist.bin`: cabecera de 16 bytes (`BLK1`, número de entradas en little-endian y 8 bytes reservados) seguida de las entradas, ordenadas, sin duplicados y en big-endian.
- Búsqueda binaria sobre los hashes. Se comprueba el dominio y sus dominios padre (`cdn.tracker.net` se bloquea si lo está `tracker.net`), pero nunca el TLD solo.
- Riesgo conocido: colisiones de hash entre dos dominios distintos. Con 40 bits y listas de cientos de miles de dominios son muy raras, y el script generador las cuenta.
- Funciones: `blocklist_hash`, `blocklist_init`, `blocklist_contains_hash`, `blocklist_is_blocked`.
- Lógica pura, probada en PC.

### dns_core
Todo lo relacionado con paquetes DNS y la decisión sobre cada consulta. Tres partes:
- `dns_packet`: lee la primera pregunta de una consulta (nombre en minúsculas, tipo y clase). Rechaza paquetes de menos de 12 bytes, respuestas (bit QR), etiquetas de más de 63 bytes, nombres de más de 253 y punteros de compresión en la pregunta. Nunca debe leer fuera del buffer.
- `dns_response`: construye la respuesta de bloqueo a partir de la consulta original. Modo por defecto `BLOCK_NULL_IP`: `0.0.0.0` (TTL 60 s) para consultas A y respuesta vacía sin error para AAAA y el resto de tipos. Modo alternativo `BLOCK_NXDOMAIN`.
- `dns_handler`: dentro de `dns_core`; une el parser, la blocklist y la respuesta de bloqueo, y decide si bloquear, reenviar o ignorar cada consulta. Lógica pura, probada en PC. Orden de decisión:
  1. Paquete inválido → ignorar.
  2. Clase distinta de IN → reenviar sin tocar nada.
  3. Dominio bloqueado (o subdominio) → responder con el bloqueo. Va antes que la caché, así que un dominio bloqueado nunca se sirve de ella.
  4. Respuesta vigente en la caché → responder con ella (con el ID de la consulta nueva, los TTL descontados y la pregunta repetida tal como la envió el cliente).
  5. En cualquier otro caso → reenviar al upstream.
  Si la respuesta de bloqueo no cabe en el buffer, la consulta se reenvía en lugar de quedarse sin contestar.
  - `dns_response_matches_query`: comprueba que una respuesta del upstream corresponde a la consulta (mismo ID, es una respuesta, misma pregunta sin distinguir mayúsculas).
  - `dns_store_upstream_response`: valida la respuesta con la función anterior y la guarda en la caché. Evita que una respuesta falsa o de otra consulta envenene la caché.
  - Limitación: la clave de la caché no incluye el bit RD ni el uso de EDNS. 

### dns_cache
Guarda las respuestas del upstream hasta que caduca su TTL (máx. 1 h). Tabla de tamaño fijo en PSRAM, sustituye la entrada menos usada. No cachea errores ni respuestas truncadas. Lógica pura, probada en PC.
Se usa desde `dns_handler`, que la consulta antes de reenviar y la rellena con las respuestas validadas del upstream.

### stats
Cuenta lo que hace el filtro para mostrarlo en el panel web (y, más adelante, en una app móvil). Lógica pura, probada en PC.
- Contadores por resultado: bloqueadas, respondidas desde la caché, reenviadas con respuesta, reenviadas sin respuesta del upstream y paquetes inválidos. El total de consultas no incluye los inválidos.
- Contadores por tipo de consulta: A, AAAA y otros.
- Dos rankings de 32 huecos (dominios más consultados y más bloqueados) con el algoritmo Space-Saving: si la tabla está llena, el dominio nuevo sustituye al de menor cuenta y hereda su contador más uno. La memoria no crece nunca, y las cuentas de dominios poco frecuentes pueden salir algo infladas.
- La estructura `Stats` ocupa unos 17 KB (guarda los nombres), así que se declara global o estática.
- Los datos viven en RAM y se pierden al reiniciar. Si el servidor DNS y el panel web usan tareas distintas, el código de hardware debe proteger el acceso con un mutex.
- Funciones: `stats_reset`, `stats_record`, `stats_total_queries`, `stats_top_list`.

### net_manager
Mantiene la placa conectada al WiFi (modo estación). Módulo de hardware: no tiene tests automáticos, se prueba con la placa.
- `net_begin` inicia la conexión sin bloquear; `net_wait_connected` espera con tiempo máximo si hace falta; `net_update` se llama desde el `loop()`.
- Si la conexión se cae, reintenta con espera creciente (5 s, 10 s, 20 s, 40 s, máximo 60 s) y cuenta las caídas.
- Desactiva el ahorro de energía del WiFi para reducir la latencia de cada consulta DNS.
- No usa IP fija: la placa recibe la IP por DHCP y la reserva se hace en el router.
- Expone el estado: conexión, IP, puerta de enlace, señal (dBm) y número de caídas.
- Solo guarda punteros a los datos de `NetConfig`, que vienen de `secrets.h` a través de `main.cpp`.

### dns_forwarder
Servidor DNS de la placa. Módulo de hardware: no tiene tests automáticos, se prueba con la placa. Abre el puerto UDP 53, recibe las consultas de los clientes y actúa según la decisión de `dns_handler`:
- Inválida → no contesta. Bloqueada o en caché → envía la respuesta que ha preparado el handler.
- Permitida y sin caché → reenvía la consulta al upstream, valida la respuesta (origen, ID y pregunta), se la envía al cliente y la guarda en la caché.
- Atiende una consulta cada vez. Prueba `UPSTREAM_DNS_1` y, si no contesta en 1,5 s, `UPSTREAM_DNS_2`. Si ninguno contesta, no responde y el cliente reintenta.
- La caché (2000 entradas, ~1,1 MB) se reserva en PSRAM; sin PSRAM usa 32 entradas en el heap.
- Registra cada consulta en `stats`. Opcionalmente imprime una línea por consulta por el puerto serie (solo para pruebas).
- Limitaciones: sin TCP, consultas de más de 512 bytes y respuestas de más de 1500 bytes descartadas, y sin SERVFAIL cuando falla el upstream.
- Funciones: `dns_forwarder_begin`, `dns_forwarder_update`, `dns_forwarder_stats`, `dns_forwarder_clear_cache`.

### config: blocklist_storage
Carga la lista de bloqueo desde la flash. Módulo de hardware: no tiene tests automáticos, se prueba con la placa.
- La lista (`data/blocklist.bin`, generada por `tools/build_blocklist.py`) se guarda en la partición LittleFS con `pio run -t uploadfs` y se copia a la PSRAM al arrancar.
- Valida el fichero (cabecera y tamaño) y no modifica la lista actual si algo falla. Se puede recargar llamando de nuevo a la función.
- Las listas de texto originales van en `listas/` (fuera de git y de `data/`, porque todo `data/` se copia a la flash).
- Capacidad: la partición de datos ronda los 3,4 MB, unos 600.000 dominios.

### src/main.cpp
Solo conecta los módulos: WiFi (`net_manager`), carga de la lista (`blocklist_storage`) y servidor DNS (`dns_forwarder`).
- Si la lista no se puede cargar, el filtro arranca igualmente sin bloquear nada, para que la red siga funcionando.
- Si no hay WiFi al arrancar (por ejemplo, tras un corte de luz), reintenta iniciar el filtro cada 5 segundos.
- `MODO_DEPURACION` a 1 imprime estado y una línea por consulta; a 0 no imprime nada, que es el modo para uso normal sin portátil.

### tools/build_blocklist.py
Se ejecuta en el PC, no en la placa. Convierte listas de texto (formato hosts o un dominio por línea) en el `blocklist.bin`.
- Ignora comentarios, líneas inválidas y nombres como `localhost`.
- Pasa todo a minúsculas, elimina duplicados y ordena los hashes.
- Al terminar indica cuántos dominios válidos hay, cuántas líneas se descartaron y cuántas colisiones hubo.

### platform.ini
Define dos entornos:
- `esp32s3`: la placa real (ESP32-S3 N16R8, Arduino, flash de 16 MB, PSRAM octal, puerto serie por el USB nativo).
- `native`: compila y ejecuta los tests en el PC, sin placa.

### Test
- Framework Unity, un test por carpeta en `test/` (`test_blocklist`, `test_dns_packet`, `test_dns_response`, `test_dns_handler`, `test_dns_cache`).
- Se ejecutan en el PC con `pio test -e native` (o `-f test_nombre` para una sola carpeta). Nunca se suben a la placa.
- Solo cubren la lógica pura. El código que depende del hardware solo se puede probar con la placa.

### Configuración y secrets.h
- WiFi, hostname y DNS upstream van en `src/secrets.h`, que no se sube a Git. El repo incluye `src/secrets.h.example` como plantilla.
- Solo `src/main.cpp` incluye `secrets.h` y pasa los valores a los módulos, para que `lib/` no dependa de él y los tests en PC funcionen sin ese archivo.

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
- La lista de bloqueo se guarda en LittleFS y se carga en PSRAM al arrancar. Lista inicial: StevenBlack/hosts (unos 150.000 dominios).

## Pendiente de decidir

- Particiones (`partitions.csv` propio con particion `blocklist`).
- WiFi vs Ethernet (W5500).