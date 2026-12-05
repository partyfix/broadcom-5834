#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Meet hoe vaak de 5834 de goede vinger herkent (en een andere afwijst).

LET OP: met --send SCHRIJFT dit script tijdelijk een sjabloon naar de chip en verwijdert het
aan het eind weer (ook als er iets misgaat), tenzij je --keep meegeeft.

Volgorde:
  1. OPEN, ENUMERATE (nulmeting), inschrijven met vinger A (zoals enroll_test.py)
  2. ROUNDS: herkenpogingen. Elke poging: CAPTURE_START, wachten op melding type 3,
     dan PAUZE seconden wachten (0 of 1,0), dan IDENTIFY met [sjabloon].
     Zo is te zien of de chip na de vingermelding nog tijd nodig heeft.
  3. DELETE van alleen het nieuwe sjabloon, ENUMERATE, CANCEL, CLOSE
  4. Samenvatting per pauze

Laat je vinger liggen tot het resultaat van een poging op het scherm staat; til hem dan op.

Gebruik:
  python3 measure_verify.py                   # toont alleen het schema (standaard)
  python3 measure_verify.py --send            # meting met/zonder pauze (test 19)
  python3 measure_verify.py --shift [--send]  # verschoven inschrijven, 6x A, 1x B
"""

import struct
import sys
import time

import cv_proto as cv
from capture_test import cancel_packet, run
from enroll_test import capture_once, delete_packet, enroll, list_handles
from identify_test import identify_packet
from open_close import close_packet, open_packet

# (vinger, pauze in seconden na de vingermelding)
ROUNDS = [("A", 0.0), ("A", 1.0), ("A", 0.0), ("A", 1.0), ("A", 0.0), ("A", 1.0), ("B", 1.0)]
# --shift (test 20): bij elke inschrijfscan de vinger anders leggen, zodat het sjabloon meer van
# de vinger dekt. Pauze maakte geen verschil (test 19), dus hier zonder pauze.
SHIFT_HINTS = ["midden", "iets HOGER (vingertop meer op de sensor)",
               "iets LAGER (meer van het midden van je vinger)", "iets naar LINKS",
               "iets naar RECHTS", "midden, iets gedraaid"]
SHIFT_ROUNDS = [("A", 0.0)] * 6 + [("B", 0.0)]
RESCAN = (0x89,)          # CV_NO_VALID_FP_IMAGE
MAX_TRIES = 3


def attempt(dev, h, tmpl, finger, pause):
    for _ in range(MAX_TRIES):
        if capture_once(dev, h) is None:
            return "geen scan"
        if pause:
            time.sleep(pause)
        hdr, params = run(dev, "IDENTIFY", identify_packet(h, [tmpl]))
        st = hdr["returnStatus"]
        if st in RESCAN:
            print("Scan onbruikbaar; nog een keer.")
            continue
        if st != 0 or len(params) < 2 or len(params[0][1]) != 4:
            return f"fout 0x{st:x}"
        res = struct.unpack("<I", params[0][1])[0]
        return "MATCH" if res == 1 else "geen match"
    return "geen bruikbare scan"


def main():
    sys.stdout.reconfigure(line_buffering=True)
    shift = "--shift" in sys.argv[1:]
    rounds = SHIFT_ROUNDS if shift else ROUNDS
    hints = SHIFT_HINTS if shift else None
    if shift:
        print("Verschoven inschrijven, plaatsing per scan (herhaalt zich):")
        for i, hint in enumerate(SHIFT_HINTS, 1):
            print(f"  scan {i}: {hint}")
        print("Bij de herkenpogingen: leg je vinger zoals je dat normaal zou doen.\n")
    print("Schema na het inschrijven (vinger A):")
    for i, (finger, pause) in enumerate(rounds, 1):
        print(f"  poging {i}: vinger {finger}, pauze {pause:.1f} s")
    if "--send" not in sys.argv[1:]:
        print("\nNiets verstuurd. Gebruik --send om de meting echt uit te voeren "
              "(schrijft tijdelijk een sjabloon naar de chip).")
        return 0
    keep = "--keep" in sys.argv[1:]
    results = []

    with cv.Device() as dev:
        hdr, params = run(dev, "OPEN", open_packet())
        if hdr["returnStatus"] != 0 or not params or len(params[0][1]) != 4:
            print("\nOPEN niet geslaagd; gestopt.")
            return 1
        h = struct.unpack("<I", params[0][1])[0]
        tmpl, before = None, None
        try:
            before = list_handles(dev, h, "vooraf")
            if before is None:
                print("Nulmeting mislukt; niets ingeschreven.")
                return 1
            print("\n>>> INSCHRIJVEN: alleen vinger A <<<")
            tmpl = enroll(dev, h, hints)
            if tmpl is None:
                return 1
            print(f"\nSjabloon opgeslagen, handle 0x{tmpl:08x}.")
            for i, (finger, pause) in enumerate(rounds, 1):
                print(f"\n######## Poging {i}/{len(rounds)}: leg vinger {finger} "
                      f"(laat liggen tot het resultaat er staat) ########")
                r = attempt(dev, h, tmpl, finger, pause)
                results.append((i, finger, pause, r))
                print(f"  ==> poging {i}, vinger {finger}, pauze {pause:.1f} s: {r}")
        finally:
            if tmpl is not None and not keep:
                if tmpl in before:
                    print("Handle stond al in de nulmeting; NIET verwijderd.")
                else:
                    hdr, _ = run(dev, "DELETE_OBJECT", delete_packet(h, tmpl))
                    print("Verwijderd." if hdr["returnStatus"] == 0
                          else f"DELETE gaf 0x{hdr['returnStatus']:x}; sjabloon staat er mogelijk nog.")
                    list_handles(dev, h, "na verwijderen")
            run(dev, "CAPTURE_CANCEL", cancel_packet())
            run(dev, "CLOSE", close_packet(h))

    print("\n=== Samenvatting ===")
    for i, finger, pause, r in results:
        print(f"  poging {i}: vinger {finger}, pauze {pause:.1f} s -> {r}")
    for pause in sorted({p for _, _, p, _ in results}):
        a = [r for _, f, p, r in results if f == "A" and p == pause]
        print(f"  vinger A, pauze {pause:.1f} s: {a.count('MATCH')} van {len(a)} herkend")
    return 0


if __name__ == "__main__":
    sys.exit(main())
