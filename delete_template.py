#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Verwijder één vingerafdruksjabloon van de Broadcom 0a5c:5834 (opruimen na een test).

Volgorde: OPEN, ENUMERATE (type 7), DELETE_OBJECT (0x0a) alleen als de opgegeven handle in de
lijst staat, ENUMERATE ter controle, CLOSE.

Gebruik:
  python3 delete_template.py 0x00ee7cc1          # toont alleen het DELETE-pakket
  python3 delete_template.py 0x00ee7cc1 --send   # verwijdert het echt
"""

import struct
import sys

import cv_proto as cv
from capture_test import run
from enroll_test import delete_packet, list_handles
from open_close import close_packet, open_packet


def main():
    sys.stdout.reconfigure(line_buffering=True)
    args = [a for a in sys.argv[1:] if a != "--send"]
    if len(args) != 1:
        print(__doc__)
        return 2
    target = int(args[0], 0)
    print(f"DELETE_OBJECT voor sjabloon 0x{target:08x} (voorbeeldsessie 0x12345678):")
    cv.hexdump(delete_packet(0x12345678, target))
    if "--send" not in sys.argv[1:]:
        print("\nNiets verstuurd. Gebruik --send om het sjabloon echt te verwijderen.")
        return 0

    with cv.Device() as dev:
        hdr, params = run(dev, "OPEN", open_packet())
        if hdr["returnStatus"] != 0 or not params or len(params[0][1]) != 4:
            print("\nOPEN niet geslaagd; gestopt.")
            return 1
        h = struct.unpack("<I", params[0][1])[0]
        try:
            before = list_handles(dev, h, "vooraf")
            if before is None or target not in before:
                print(f"0x{target:08x} staat niet in de lijst; NIETS verwijderd.")
                return 1
            hdr, _ = run(dev, "DELETE_OBJECT", delete_packet(h, target))
            print("Verwijderd." if hdr["returnStatus"] == 0
                  else f"DELETE_OBJECT gaf 0x{hdr['returnStatus']:x}.")
            list_handles(dev, h, "na verwijderen")
        finally:
            run(dev, "CLOSE", close_packet(h))
    return 0


if __name__ == "__main__":
    sys.exit(main())
