#pragma once
#include <stddef.h>
#include "blocklist.h"

// Carga la lista de bloqueo desde LittleFS (flash) a la PSRAM.
// Modulo de hardware: solo se prueba con la placa.

// Lee `path`, lo valida y deja `bl` apuntando a los datos. Si falla, `bl` no se modifica.
// Se puede volver a llamar para recargar la lista.
bool blocklist_storage_load(Blocklist& bl, const char* path = "/blocklist.bin");

// Bytes que ocupa la lista cargada (0 si no hay ninguna).
size_t blocklist_storage_size();