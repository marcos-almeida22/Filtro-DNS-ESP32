# Filtro DNS anti-anuncios en un ESP32-S3
Servidor DNS para una red doméstica que bloquea anuncios, rastreadores y dominios maliciosos **para todos los dispositivos de la casa** (móviles, ordenadores, televisores...), al estilo de Pi-hole, pero en un microcontrolador ESP32-S3 de bajo consumo que funciona solo mediante Wi-Fi, conectado a la corriente

## Cómo funciona

Antes de conectarse a una web o a un servidor de anuncios, cada dispositivo pregunta a un servidor DNS por la dirección de ese dominio. Este proyecto pone un servidor DNS propio en medio:

- Si el dominio está en la **lista de bloqueo**, la placa responde con una dirección que no lleva a ningún sitio y el anuncio no se carga.
- Si no, pregunta a un **DNS público** (por ejemplo, Cloudflare o Quad9), devuelve la respuesta y la guarda en una **caché** para contestar más rápido la próxima vez.

Para que funcione, el router (o cada dispositivo) debe usar la IP de la placa como servidor DNS.

### Esquema del bloqueo

```
Dispositivo --> ESP32-S3 (puerto 53)
                   |
                   v
 1. ¿Consulta válida?        no --> se ignora
 2. ¿Dominio en la lista?    sí --> BLOQUEO  (A: 0.0.0.0 / AAAA: vacía)
 3. ¿Respuesta en caché?     sí --> la devuelve
 4. Si no --> pregunta al DNS upstream --> responde y guarda en caché
```

| Situación | Qué recibe el dispositivo |
|---|---|
| Dominio bloqueado, consulta A (IPv4) | `0.0.0.0` (TTL de 60 s): la conexión falla al instante |
| Dominio bloqueado, consulta AAAA u otros tipos | Respuesta vacía, sin error |
| Dominio permitido | La respuesta real del DNS upstream (o de la caché) |
| El upstream no contesta | Nada: el dispositivo reintenta |

Detalles del bloqueo:

- Si `tracker.net` está en la lista, también se bloquean sus subdominios (`cdn.eu.tracker.net`). El dominio de primer nivel solo (`com`) nunca se comprueba.
- La comprobación va **antes** que la caché: un dominio bloqueado nunca se sirve desde ella.
- La lista se guarda de forma compacta: cada dominio se convierte en un hash de 40 bits (5 bytes) y se busca con búsqueda binaria, así que consultar una lista de cientos de miles de dominios es casi instantáneo.

## Características

- Bloqueo de anuncios, rastreadores y malware para toda la red, sin instalar nada en los dispositivos.
- Lista de bloqueo de hasta unos 600.000 dominios, cargada en la memoria PSRAM de la placa.
- Caché DNS de 2.000 entradas respetando el TTL de cada respuesta.
- Reconexión automática al WiFi, y reinicio del filtro si no había WiFi al arrancar.
- Dos DNS upstream (principal y de respaldo).
- Estadísticas internas: consultas totales, bloqueadas, de caché, reenviadas y dominios más consultados y bloqueados.
- Pruebas automáticas de toda la lógica que no depende del hardware, ejecutables en el PC.

## Requisitos

- Una placa **ESP32-S3 con 16 MB de flash y 8 MB de PSRAM** (probado con un módulo N16R8).
- Un cargador USB de 5 V y 1 A o más para dejarla funcionando sola.
- Una red WiFi de **2,4 GHz** con DHCP, y acceso a la configuración del router.
- En el PC: [Visual Studio Code](https://code.visualstudio.com/) con la extensión [PlatformIO](https://platformio.org/), y [Python 3](https://www.python.org/).
- Opcional, para ejecutar las pruebas automáticas: un compilador de C++ (en Windows, [MSYS2](https://www.msys2.org/) con `gcc`).

## Estructura del repositorio

```
.
├── src/         main.cpp (conecta los módulos) y secrets.h.example
├── lib/         módulos del firmware
├── test/        pruebas automáticas (se ejecutan en el PC, no en la placa)
├── tools/       build_blocklist.py: genera la lista binaria para la placa
├── data/        ficheros que se graban en la flash (blocklist.bin)
├── listas/      listas de texto descargadas (no se sube a Git)
├── docs/        arquitectura.md: diseño y descripción detallada de cada módulo
└── platformio.ini
```

| Módulo (`lib/`) | Qué hace | Se prueba en |
|---|---|---|
| `blocklist` | Guarda la lista de dominios bloqueados en memoria compacta y la consulta | PC |
| `dns_core` | Lee las consultas (`dns_packet`), construye la respuesta de bloqueo (`dns_response`) y decide qué hacer con cada una (`dns_handler`) | PC |
| `dns_cache` | Caché de respuestas del upstream, con TTL | PC |
| `stats` | Contadores y rankings de dominios | PC |
| `net_manager` | Conexión y reconexión WiFi | Placa |
| `dns_forwarder` | Servidor UDP en el puerto 53 y reenvío al upstream | Placa |
| `config` | Carga de la lista de bloqueo desde la flash | Placa |
| `webui` | Panel web de estadísticas (pendiente) | Placa |

Para el diseño completo, consulta [`docs/arquitectura.md`](docs/arquitectura.md).

# Manual de uso

Los comandos están escritos para PowerShell (Windows). En Linux o macOS, cambia `Invoke-WebRequest ... -OutFile` por `curl -L -o`.

### 1. Descargar el proyecto

```powershell
git clone https://github.com/marcos-almeida22/Filtro-DNS-ESP32.git
cd Filtro-DNS-ESP32
```

Ábrelo con VS Code y deja que PlatformIO instale las herramientas la primera vez.

### 2. Configurar la red

Copia la plantilla y rellénala con tus datos:

```powershell
copy src\secrets.h.example src\secrets.h
```

```cpp
#define WIFI_SSID       "nombre_de_tu_wifi"
#define WIFI_PASSWORD   "clave_de_tu_wifi"
#define DEVICE_HOSTNAME "filtro-dns"
#define UPSTREAM_DNS_1  "9.9.9.9"
#define UPSTREAM_DNS_2  "149.112.112.112"
```

`src/secrets.h` contiene tu contraseña y está excluido de Git. No lo subas nunca.

Los dos servidores DNS de upstream que ponemos corresponden a Quad9, que nos serviran como DNS adicional para bloquear automáticamente el acceso a sitios asociados con malware, phising y botnets. Para añadir una capa más de seguridad para bloquear más webs, anuncios y malwares.

### 3. Preparar la lista de bloqueo

La lista se descarga en formato texto y un script la convierte al formato binario que lee la placa. Las listas aceptadas son las de formato *hosts* (`0.0.0.0 dominio`) o de un dominio por línea. **No** vale el formato Adblock (`||dominio^`).

Una combinación equilibrada de dos listas conocidas:

```powershell
mkdir listas
Invoke-WebRequest https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts -OutFile listas\stevenblack.txt
Invoke-WebRequest https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt -OutFile listas\hagezi_pro.txt
python tools/build_blocklist.py listas/stevenblack.txt listas/hagezi_pro.txt -o data/blocklist.bin
```

El script elimina duplicados y muestra cuántos dominios únicos hay en la lista final. Cada dominio ocupa 5 bytes, y en la partición de datos por defecto caben unos 600.000. Con listas más agresivas aumenta el riesgo de que alguna web legítima quede bloqueada.

> No guardes las listas de texto dentro de `data/`: todo lo que haya en esa carpeta se graba en la flash de la placa.

### 4. Grabar la placa

Conecta la placa al PC por el puerto USB etiquetado como **USB** (el nativo) y ejecuta:

```powershell
pio run -e esp32s3 -t uploadfs
pio run -e esp32s3 -t upload
```

El primer comando graba la lista de bloqueo y el segundo, el programa. Si PlatformIO no encuentra el puerto, pon la placa en modo descarga: mantén pulsado **BOOT**, pulsa y suelta **RESET**, suelta **BOOT** y repite el comando.

Cuando termine, la placa ya puede funcionar sola con cualquier cargador USB

### 5. Reservar una IP fija en el router

El filtro solo funciona si los dispositivos preguntan siempre a la misma dirección. En la configuración de tu router, busca la placa en la lista de equipos conectados (`filtro-dns`) y asígnale una IP fija mediante una **reserva DHCP**. Cada router lo llama de una manera: "reserva DHCP", "IP estática" o "Static Lease".

Comprueba que, tras desenchufar y volver a enchufar la placa, mantiene la misma IP.

### 6. Probar el filtro

Desde el PC, con la IP de la placa:

```powershell
nslookup doubleclick.net 192.168.1.50
nslookup www.google.com 192.168.1.50
```

El primero debe devolver `0.0.0.0` (bloqueado) y el segundo una dirección real.

### 7. Usar el filtro

Hazlo primero en **un solo dispositivo** y úsalo unos días antes de pasar toda la red.

- **Un dispositivo:** pon la IP de la placa como DNS manual en los ajustes de su WiFi (en iPhone, *Configurar DNS → Manual*; en Android, IP estática con la IP de la placa en DNS 1; en Windows, *Asignación del servidor DNS → Manual*)
- **Toda la red:** en el router, indica la IP de la placa como servidor DNS que reparte por DHCP (si tu router lo permite). Los dispositivos la usarán cuando renueven su conexión

Si algo falla, vuelve a poner el DNS en automático y todo vuelve a funcionar al instante.

Para que no se salten el filtro, desactiva el "DNS seguro" de los navegadores (Chrome, Firefox), el "DNS privado" de Android y la "Retransmisión privada" de iCloud.

### 8. Actualizar la lista

Repite el paso 3 (volver a descargar y generar `blocklist.bin`), ejecuta `uploadfs` y reinicia la placa, desenchufándola y enchufándola, para vaciar la caché.

### 9. Ver qué hace la placa (modo depuración)

El firmware normal no imprime nada. Para ver cada consulta por el puerto serie, graba la variante de depuración y abre el monitor:

```powershell
pio run -e depuracion -t upload
pio device monitor
```

Verás líneas como estas, y un resumen cada 30 segundos con la IP, el tamaño de la lista y los contadores:

```
BLOQUEADO      doubleclick.net (tipo 1)
REENVIADO      www.google.com (tipo 1)
CACHE          www.google.com (tipo 1)
SIN RESPUESTA  ejemplo.org (tipo 1)
```

Para volver al modo silencioso, el de uso normal: `pio run -e esp32s3 -t upload`.

### 10. Ejecutar las pruebas automáticas

La lógica que no depende del hardware se prueba en el PC, sin placa:

```powershell
pio test -e native
```

## Solución de problemas

| Problema | Qué revisar |
|---|---|
| No graba: "No serial data received" | Usa el puerto **USB** nativo y un cable de datos; pon la placa en modo descarga (BOOT + RESET) |
| No conecta al WiFi | La red debe ser de 2,4 GHz; revisa `src/secrets.h` |
| No bloquea nada | ¿Ejecutaste `uploadfs`? ¿El fichero es `data/blocklist.bin`? En modo depuración, el resumen indica el tamaño de la lista cargada |
| El dispositivo no pasa por el filtro | Desactiva DNS seguro/privado; reconecta el WiFi del dispositivo; prueba el `nslookup` indicando la IP de la placa |
| Una web legítima no carga | Casi seguro es un falso positivo de la lista. Anota el dominio (en modo depuración sale como `BLOQUEADO`), quítalo de la lista y regénerala |
| La placa cambia de IP | Falta la reserva DHCP en el router (paso 5) |
| Sin internet al apagar la placa | Es lo esperado si es el único DNS de la red; configura un DNS de respaldo en el router si no quieres depender de ella |

## Limitaciones conocidas

- Atiende **una consulta cada vez**, con un tiempo máximo de 1,5 s por cada DNS upstream. Es suficiente para una red doméstica
- No admite DNS sobre **TCP**, ni consultas de más de 512 bytes ni respuestas de más de 1.500
- No responde con error cuando falla el upstream: el dispositivo espera y reintenta
- No hay **lista blanca**: para desbloquear un dominio hay que quitarlo de la lista y regenerarla
- La conexión con el DNS upstream **no está cifrada**
- Las estadísticas viven en RAM y se pierden al reiniciar

## Privacidad y seguridad

- La placa guarda en RAM los dominios más consultados, solo para las estadísticas, y no escribe ningún registro en la flash
- Las consultas que no se bloquean viajan sin cifrar hasta el DNS upstream que elijas: tu operadora puede verlas, y el servicio upstream ve todas tus consultas
- La contraseña del WiFi queda dentro del firmware. No subas `src/secrets.h` a ningún repositorio

## Hoja de ruta a seguir en un futuro

- Panel web con estadísticas y dominios más bloqueados
- Interfaz para una aplicación móvil basada en eventos
- Lista blanca de dominios

## Autores y licencia

Proyecto de Marcos y Lucas. Distribuido bajo la licencia MIT; consulta el archivo [LICENSE](LICENSE).

Las listas de bloqueo que se descargan para usarlo (StevenBlack, HaGeZi...) no forman parte del repositorio y mantienen sus propias licencias.