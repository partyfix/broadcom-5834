#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Herkentest op de Broadcom 0a5c:5834: inschrijven, herkennen met dat sjabloon, opruimen.

LET OP: met --send SCHRIJFT dit script tijdelijk een sjabloon naar de chip en verwijdert het
aan het eind weer (ook als herkennen misgaat), tenzij je --keep meegeeft.

Volgorde:
  1. OPEN, ENUMERATE (nulmeting)
  2. Inschrijven zoals enroll_test.py: ENROLLMENT_STARTED, scans + UPDATE_ENROLLMENT, COMMIT
  3. ENUMERATE: precies één nieuwe handle, gelijk aan die van commit
  4. Poging A, ZELFDE vinger: CAPTURE_START, vinger, IDENTIFY (0x2f) met [sjabloonhandle].
     Verwacht: fpResult 1 (match) en die handle terug.
  5. Poging B, ANDERE vinger: idem. Verwacht: geen match.
  6. DELETE_OBJECT van alleen de nieuwe handle, ENUMERATE ter controle
  7. CAPTURE_CANCEL, CLOSE

IDENTIFY zelf vergelijkt alleen en schrijft niets.

Gebruik:
  python3 verify_test.py                 # toont alleen het IDENTIFY-pakket (standaard)
  python3 verify_test.py --send          # volledige test, sjabloon daarna weer weg
  python3 verify_test.py --send --keep   # sjabloon laten staan
"""

import struct
import sys

import cv_proto as cv
from capture_test import cancel_packet, run
from enroll_test import capture_once, delete_packet, enroll, list_handles
from identify_test import identify_packet
from open_close import close_packet, open_packet

CV_FP_MATCH = 1           # fpResult bij een match (test 11)
RESCAN_STATUSES = (0x89,)  # CV_NO_VALID_FP_IMAGE
MAX_TRIES = 3


def identify_attempt(dev, h, tmpl, label):
    """Eén herkenpoging; maximaal MAX_TRIES scans bij een onbruikbare scan."""
    print(f"\n######## Poging {label} ########")
    for t in range(1, MAX_TRIES + 1):
        if capture_once(dev, h) is None:
            return f"{label}: geen scan"
        hdr, params = run(dev, f"IDENTIFY ({label})", identify_packet(h, [tmpl]))
        st = hdr["returnStatus"]
        if st in RESCAN_STATUSES and t < MAX_TRIES:
            print("Scan onbruikbaar; nog een keer.")
            continue
        if st != 0:
            return f"{label}: status 0x{st:x} ({cv.CV_STATUS.get(st, 'onbekend')})"
        raw = [v.hex(" ") for _, v in params]
        result = struct.unpack("<I", params[0][1])[0] if params and len(params[0][1]) == 4 else None
        found = struct.unpack("<I", params[1][1])[0] if len(params) > 1 and len(params[1][1]) == 4 else None
        verdict = "MATCH" if result == CV_FP_MATCH else "geen match"
        s = (f"{label}: {verdict} (fpResult={result!r}, gevonden handle="
             f"{'-' if found is None else f'0x{found:08x}'}, ruw={raw})")
        print("  " + s)
        return s
    return f"{label}: geen bruikbare scan"


def main():
    sys.stdout.reconfigure(line_buffering=True)
    args = sys.argv[1:]
    print("IDENTIFY (voorbeeldhandle 0x12345678, sjabloon 0xabcd0001):")
    cv.hexdump(identify_packet(0x12345678, [0xABCD0001]))
    if "--send" not in args:
        print("\nNiets verstuurd. Gebruik --send om de test echt uit te voeren "
              "(schrijft tijdelijk een sjabloon naar de chip).")
        return
    keep = "--keep" in args
    summary = []

    with cv.Device() as dev:
        hdr, params = run(dev, "OPEN", open_packet())
        if hdr["returnStatus"] != 0 or not params or len(params[0][1]) != 4:
            print("\nOPEN niet geslaagd; gestopt.")
            return
        h = struct.unpack("<I", params[0][1])[0]
        tmpl = None
        before = None
        try:
            before = list_handles(dev, h, "vooraf")
            if before is None:
                print("Nulmeting mislukt; niets ingeschreven.")
                return
            print("\n>>> INSCHRIJVEN: gebruik steeds DEZELFDE vinger <<<")
            tmpl = enroll(dev, h)
            if tmpl is None:
                return
            print(f"\nSjabloon opgeslagen, handle 0x{tmpl:08x}.")
            after = list_handles(dev, h, "na inschrijven")
            new = [x for x in (after or []) if x not in before]
            if new != [tmpl]:
                print("Lijst klopt niet met de commit-handle; herkennen overgeslagen.")
            else:
                print("\n>>> POGING A: leg DEZELFDE vinger als bij het inschrijven <<<")
                summary.append(identify_attempt(dev, h, tmpl, "A (zelfde vinger)"))
                print("\n>>> POGING B: leg nu een ANDERE vinger <<<")
                summary.append(identify_attempt(dev, h, tmpl, "B (andere vinger)"))
        finally:
            if tmpl is not None and not keep:
                if tmpl in before:
                    print("Handle stond al in de nulmeting; NIET verwijderd.")
                else:
                    hdr, _ = run(dev, "DELETE_OBJECT", delete_packet(h, tmpl))
                    print("Verwijderd." if hdr["returnStatus"] == 0
                          else f"DELETE_OBJECT gaf 0x{hdr['returnStatus']:x}; sjabloon staat er mogelijk nog.")
                    list_handles(dev, h, "na verwijderen")
            elif tmpl is not None:
                print(f"--keep: sjabloon 0x{tmpl:08x} blijft staan.")
            run(dev, "CAPTURE_CANCEL", cancel_packet())
            run(dev, "CLOSE", close_packet(h))
    print("\n=== Samenvatting ===")
    for s in summary:
        print("  " + s)


if __name__ == "__main__":
    main()
