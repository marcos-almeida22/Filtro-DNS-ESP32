#!/usr/bin/env python3
"""Convierte listas de dominios (formato hosts o un dominio por linea)
en el fichero binario que usa lib/blocklist.

Formato del fichero (ver lib/blocklist/blocklist.h):
  cabecera de 16 bytes: "BLK1" + count (uint32 little-endian) + 8 bytes reservados
  count entradas de 5 bytes (hash FNV-1a de 64 bits recortado a 40 bits),
  ordenadas de menor a mayor, en big-endian y sin duplicados.

Uso:
  python tools/build_blocklist.py lista1.txt lista2.txt -o data/blocklist.bin
"""
import argparse
import re
import struct
import sys

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF
MASK40 = 0xFFFFFFFFFF

DOMAIN_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")
IGNORED = {"localhost", "localhost.localdomain", "local", "broadcasthost",
           "ip6-localhost", "ip6-loopback", "0.0.0.0"}
HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::1", "::", "255.255.255.255"}


def hash40(domain: str) -> int:
    h = FNV_OFFSET
    for b in domain.encode("ascii"):
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h & MASK40


def parse_line(line: str):
    line = line.split("#", 1)[0].strip().lower()
    if not line:
        return None
    parts = line.split()
    if len(parts) >= 2 and parts[0] in HOSTS_IPS:
        domain = parts[1]
    elif len(parts) == 1:
        domain = parts[0]
    else:
        return None
    domain = domain.rstrip(".")
    if domain in IGNORED or not DOMAIN_RE.match(domain):
        return None
    return domain


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+", help="listas de dominios")
    ap.add_argument("-o", "--output", default="data/blocklist.bin")
    args = ap.parse_args()

    domains = set()
    skipped = 0
    for path in args.inputs:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                d = parse_line(line)
                if d is None:
                    if line.strip() and not line.lstrip().startswith("#"):
                        skipped += 1
                else:
                    domains.add(d)

    hashes = sorted({hash40(d) for d in domains})
    collisions = len(domains) - len(hashes)

    with open(args.output, "wb") as out:
        out.write(b"BLK1" + struct.pack("<I", len(hashes)) + bytes(8))
        for h in hashes:
            out.write(h.to_bytes(5, "big"))

    print(f"Dominios validos: {len(domains)}  (lineas descartadas: {skipped})")
    print(f"Hashes unicos:    {len(hashes)}  (colisiones: {collisions})")
    print(f"Escrito {args.output}: {16 + 5 * len(hashes)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())