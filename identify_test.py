#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Test of de 5834 een vingerafdruk wil vergelijken (identify), zonder opgeslagen sjablonen.

Volgorde:
  1. CV_CMD_OPEN (0x02)
  2. CV_CMD_FINGERPRINT_CAPTURE_START (0x66), enrollCount 2, fpCapControl 0x23
     (bij 0x85/0x0f: cancel en een tweede poging)
  3. Wachten op interrupt-melding type 3 ("vinger opgevangen"), maximaal WAIT_S seconden.
     Leg je vinger op de sensor zodra het script daarom vraagt.
  4. CV_CMD_FINGERPRINT_IDENTIFY (0x2f):
     fpControl 0x48, FAR 0x53e2, featureSetHandle 0, lijst van sjabloonhandles LEEG.
     Verwacht: "geen overeenkomst" of een foutcode; er staat niets om mee te vergelijken.
  5. CV_CMD_FINGERPRINT_CAPTURE_CANCEL (0x68), CV_CMD_CLOSE (0x04)

Identify vergelijkt alleen. Er wordt geen sjabloon aangemaakt, gewijzigd of gewist.

Gebruik:
  python3 identify_test.py          # toont alleen de pakketten (standaard)
  python3 identify_test.py --send   # stuurt ze echt
"""

import struct
import sys
import time

import cv_proto as cv
from capture_test import RETRY_STATUSES, cancel_packet, run, start_packet
from open_close import close_packet, open_packet

FP_CONTROL = 0x48
FAR_VAL = 0x53E2
FEATURE_SET_HANDLE = 0
WAIT_S = 20


def identify_packet(h, template_handles=()):
    # 5 invoer, 2 uitvoer (fpResult, gevonden handle).
    handles = b"".join(cv.u32(t) for t in template_handles)
    blob = (cv.param(cv.CV_ENCAP_STRUC, cv.u32(h))
            + cv.param(cv.CV_ENCAP_STRUC, cv.u32(FP_CONTROL))
            + cv.param(cv.CV_ENCAP_STRUC, cv.u32(FAR_VAL))
            + cv.param(cv.CV_ENCAP_STRUC, cv.u32(FEATURE_SET_HANDLE))
            + cv.param(cv.CV_ENCAP_LENVAL_PAIR, handles))
    return cv.build(cv.CV_CMD_FINGERPRINT_IDENTIFY, blob, h_session=h,
                    extra_flags=cv.FLAG_COMPLETION_CALLBACK)


def main():
    example = 0x12345678
    print(f"IDENTIFY (voorbeeldhandle 0x{example:08x}, geen sjablonen):")
    cv.hexdump(identify_packet(example))
    if "--send" not in sys.argv[1:]:
        print("\nNiets verstuurd. Gebruik --send om de test echt uit te voeren.")
        return

    with cv.Device() as dev:
        hdr, params = run(dev, "OPEN", open_packet())
        if hdr["returnStatus"] != 0 or not params or len(params[0][1]) != 4:
            print("\nOPEN niet geslaagd; gestopt.")
            return
        h = struct.unpack("<I", params[0][1])[0]
        try:
            hdr, _ = run(dev, "CAPTURE_START", start_packet(h))
            if hdr["returnStatus"] in RETRY_STATUSES:
                run(dev, "CAPTURE_CANCEL", cancel_packet())
                hdr, _ = run(dev, "CAPTURE_START (2e poging)", start_packet(h))
            if hdr["returnStatus"] not in (0, 1):
                print("\nScan niet gestart; identify overgeslagen.")
            else:
                print(f"\n*** LEG NU JE VINGER OP DE SENSOR (max {WAIT_S} s) ***")
                t0 = time.monotonic()
                note = dev.read_interrupt(WAIT_S * 1000)
                dt = time.monotonic() - t0
                if note is None:
                    print(f"Geen vinger gezien binnen {dt:.2f} s; identify overgeslagen.")
                else:
                    print(f"Melding na {dt:.2f} s: {note.hex(' ')}")
                    if note[:1] == b"\x03":
                        hdr, params = run(dev, "IDENTIFY", identify_packet(h))
                        for i, (_, val) in enumerate(params):
                            if len(val) == 4:
                                print(f"  uitvoer {i}: 0x{struct.unpack('<I', val)[0]:08x}")
                    else:
                        print("Onverwacht meldingstype; identify overgeslagen.")
            run(dev, "CAPTURE_CANCEL", cancel_packet())
        finally:
            run(dev, "CLOSE", close_packet(h))


if __name__ == "__main__":
    main()
