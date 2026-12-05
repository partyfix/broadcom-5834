#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Test of de 5834 een vingerafdrukscan wil starten in een onbeveiligde sessie.

Volgorde (niets dat iets opslaat of wist):
  1. CV_CMD_OPEN (0x02), opties 0x44, "myAppID"/"myUserID"
  2. CV_CMD_FINGERPRINT_CAPTURE_START (0x66):
     parameters: interne handle, enrollCount = 2, fpCapControl = 0x23;
     flags 0x46
     Bij status 0x85 (CV_FP_DEVICE_BUSY) of 0x0f: eerst CAPTURE_CANCEL, dan een tweede poging.
  3. Maximaal WAIT_S seconden luisteren op het interrupt-endpoint. Leg in die tijd gerust een
     vinger op de sensor; een eventuele melding wordt alleen getoond, niet beantwoord.
  4. CV_CMD_FINGERPRINT_CAPTURE_CANCEL (0x68), zonder sessie, parameter 0 (zoals de driver)
  5. CV_CMD_CLOSE (0x04)

Een vingerafdruk wordt niet opgehaald en niet opgeslagen; GET_RESULT (0x69) wordt niet gestuurd.

Gebruik:
  python3 capture_test.py          # toont alleen de pakketten (standaard)
  python3 capture_test.py --send   # stuurt ze echt
"""

import struct
import sys
import time

import cv_proto as cv
from open_close import open_packet, close_packet

ENROLL_COUNT = 2
FP_CAP_CONTROL = 0x23
WAIT_S = 15
RETRY_STATUSES = (0x0F, 0x85)   # CV_PARAM_BLOB_AUTH_FAIL, CV_FP_DEVICE_BUSY


def start_packet(h):
    # Drie invoerparameters, uitvoer 20 bytes (captureID).
    blob = (cv.param(cv.CV_ENCAP_STRUC, cv.u32(h))
            + cv.param(cv.CV_ENCAP_STRUC, cv.u32(ENROLL_COUNT))
            + cv.param(cv.CV_ENCAP_STRUC, cv.u32(FP_CAP_CONTROL)))
    return cv.build(cv.CV_CMD_FINGERPRINT_CAPTURE_START, blob, h_session=h,
                    extra_flags=cv.FLAG_COMPLETION_CALLBACK)


def cancel_packet():
    # Handle 0, een parameter met waarde 0.
    return cv.build(cv.CV_CMD_FINGERPRINT_CAPTURE_CANCEL, cv.param(cv.CV_ENCAP_STRUC, cv.u32(0)))


def run(dev, name, pkt):
    print(f"\n>> {name} versturen ({len(pkt)} bytes)")
    cv.hexdump(pkt)
    note, resp = dev.transact(pkt)
    print(f"interrupt-melding: {note.hex(' ')}")
    print(f"antwoord ({len(resp)} bytes):")
    cv.hexdump(resp)
    hdr, params = cv.parse(resp)
    cv.describe(hdr, params)
    return hdr, params


def main():
    example = 0x12345678
    print("OPEN:")
    cv.hexdump(open_packet())
    print(f"\nCAPTURE_START (voorbeeldhandle 0x{example:08x}):")
    cv.hexdump(start_packet(example))
    print("\nCAPTURE_CANCEL:")
    cv.hexdump(cancel_packet())
    print(f"\nCLOSE (voorbeeldhandle 0x{example:08x}):")
    cv.hexdump(close_packet(example))
    if "--send" not in sys.argv[1:]:
        print("\nNiets verstuurd. Gebruik --send om de pakketten echt te sturen.")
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
                # Bezet: cancel, dan nog een keer (werkte in test 3 en 4).
                print(f"\nStatus 0x{hdr['returnStatus']:x}: annuleren en een keer opnieuw starten.")
                run(dev, "CAPTURE_CANCEL", cancel_packet())
                hdr, _ = run(dev, "CAPTURE_START (2e poging)", start_packet(h))
            if hdr["returnStatus"] in (0, 1):
                print(f"\nScan lijkt gestart. {WAIT_S} s luisteren op het interrupt-endpoint.")
                t0 = time.monotonic()
                note = dev.read_interrupt(WAIT_S * 1000)
                dt = time.monotonic() - t0
                if note is None:
                    print(f"Geen melding binnen de wachttijd ({dt:.2f} s gewacht).")
                else:
                    print(f"Melding na {dt:.2f} s: {note.hex(' ')}")
                    if len(note) >= 8:
                        length = struct.unpack_from("<I", note, 4)[0]
                        if length:
                            print(f"De chip meldt {length} bytes klaar; ophalen:")
                            resp = dev.read_bulk(5000)
                            cv.hexdump(resp)
                            try:
                                cv.describe(*cv.parse(resp))
                            except ValueError as e:
                                print(f"  niet te ontleden: {e}")
            run(dev, "CAPTURE_CANCEL", cancel_packet())
        finally:
            run(dev, "CLOSE", close_packet(h))


if __name__ == "__main__":
    main()
