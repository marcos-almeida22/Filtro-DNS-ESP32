#include "blocklist_storage.h"
#include <Arduino.h>
#include <LittleFS.h>
#include <esp_heap_caps.h>

static uint8_t* g_data = nullptr;
static size_t g_size = 0;

bool blocklist_storage_load(Blocklist& bl, const char* path) {
  if (!LittleFS.begin(false)) return false;          // false: no formatear si no se puede montar

  File f = LittleFS.open(path, "r");
  if (!f || f.isDirectory()) return false;
  const size_t size = f.size();
  if (size < 16) {
    f.close();
    return false;
  }

  uint8_t* mem = (uint8_t*)heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!mem) mem = (uint8_t*)malloc(size);            // sin PSRAM: heap normal (si cabe)
  if (!mem) {
    f.close();
    return false;
  }

  const size_t leidos = f.read(mem, size);
  f.close();

  Blocklist nueva;
  if (leidos != size || !blocklist_init(nueva, mem, size)) {
    free(mem);
    return false;
  }

  bl = nueva;                                        // a partir de aqui `bl` usa los datos nuevos
  free(g_data);                                      // y se libera la lista anterior, si habia
  g_data = mem;
  g_size = size;
  return true;
}

size_t blocklist_storage_size() {
  return g_size;
}