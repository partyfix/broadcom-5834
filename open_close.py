#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Open een onbeveiligde CV-sessie op de Broadcom 0a5c:5834 en sluit hem meteen weer.

Stuurt hooguit twee opdrachten:
  1. CV_CMD_OPEN (0x02):
     opties 0x44 (geen beveiligde sessie), app-ID "myAppID", user-ID "myUserID", geen wachtwoord.
  2. CV_CMD_CLOSE (0x04) met de interne handle die de chip bij OPEN teruggeeft.
     Alleen als OPEN slaagde en een handle opleverde.

Er wordt niets opgeslagen of gewist op de chip. Zie PROTOCOL.md.

Gebruik:
  python3 open_close.py          # toont alleen de pakketten (standaard)
  python3 open_close.py --send   # stuurt ze echt
"""

import struct
import sys

import cv_proto as cv

OPTIONS = 0x44
APP_ID = b"myAppID"
USER_ID = b"myUserID"


def open_packet():
    # Vier invoerparameters.
    blob = (cv.param(cv.CV_ENCAP_STRUC, cv.u32(OPTIONS))
            + cv.param(cv.CV_ENCAP_LENVAL_STRUC, APP_ID)
            + cv.param(cv.CV_ENCAP_LENVAL_STRUC, USER_ID)
            + cv.param(cv.CV_ENCAP_LENVAL_STRUC, b""))      # geen passphrase
    return cv.build(cv.CV_CMD_OPEN, blob, h_session=0)


def close_packet(internal_handle):
    # Een invoerparameter, de interne handle; hSession idem.
    blob = cv.param(cv.CV_ENCAP_STRUC, cv.u32(internal_handle))
    return cv.build(cv.CV_CMD_CLOSE, blob, h_session=internal_handle)


def main():
    send = "--send" in sys.argv[1:]
    pkt = open_packet()
    print(f"CV_CMD_OPEN ({len(pkt)} bytes):")
    cv.hexdump(pkt)
    print("\nCV_CMD_CLOSE met voorbeeldhandle 0x12345678 (echte handle komt uit het OPEN-antwoord):")
    cv.hexdump(close_packet(0x12345678))
    if not send:
        print("\nNiets verstuurd. Gebruik --send om de pakketten echt te sturen.")
        return

    with cv.Device() as dev:
        print("\n>> OPEN versturen")
        note, resp = dev.transact(pkt)
        print(f"interrupt-melding: {note.hex(' ')}")
        print(f"antwoord ({len(resp)} bytes):")
        cv.hexdump(resp)
        hdr, params = cv.parse(resp)
        cv.describe(hdr, params)

        if hdr["returnStatus"] != 0:
            print("\nOPEN niet geslaagd; er is geen sessie om te sluiten.")
            return
        handle = None
        for ptype, val in params:
            if len(val) == 4:
                handle = struct.unpack("<I", val)[0]
                break
        if handle is None:
            handle = hdr["hSession"] or None
        if handle is None:
            print("\nOPEN geslaagd, maar geen handle in het antwoord gevonden; CLOSE overgeslagen.")
            return

        print(f"\n>> CLOSE versturen met handle 0x{handle:08x}")
        cpkt = close_packet(handle)
        cv.hexdump(cpkt)
        note, resp = dev.transact(cpkt)
        print(f"interrupt-melding: {note.hex(' ')}")
        print(f"antwoord ({len(resp)} bytes):")
        cv.hexdump(resp)
        cv.describe(*cv.parse(resp))


if __name__ == "__main__":
    main()
