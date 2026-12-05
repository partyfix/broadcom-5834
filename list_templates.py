#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Toon welke vingerafdruksjablonen er al op de Broadcom 0a5c:5834 staan. Alleen lezen.

Stuurt:
  1. CV_CMD_OPEN (0x02), opties 0x44, "myAppID"/"myUserID"
  2. CV_CMD_ENUMERATE_OBJECTS (0x0d) voor objecttype 7 (vingerafdruksjablonen):
     interne handle, objType (u16),
     en een INOUT-buffer van BUF_LEN bytes voor de lijst met handles.
  3. CV_CMD_CLOSE (0x04)

Er wordt niets aangemaakt, gewijzigd of gewist.

Kanttekening: de chip toont mogelijk alleen objecten die bij deze sessie horen (app-ID
"myAppID"/"myUserID"). Sjablonen van Windows staan dan wel op de chip, maar niet in de lijst.

Gebruik:
  python3 list_templates.py          # toont alleen het pakket (standaard)
  python3 list_templates.py --send   # stuurt het echt
"""

import struct
import sys

import cv_proto as cv
from capture_test import run
from open_close import close_packet, open_packet

CV_CMD_ENUMERATE_OBJECTS = 0x0D
CV_TYPE_FINGERPRINT = 7
BUF_LEN = 0x400          # 256 handles; de driver staat 1..0x1064 toe


def enumerate_packet(h, obj_type=CV_TYPE_FINGERPRINT, buf_len=BUF_LEN):
    blob = (cv.param(cv.CV_ENCAP_STRUC, cv.u32(h))
            + cv.param(cv.CV_ENCAP_STRUC, struct.pack("<H", obj_type))
            + cv.param(cv.CV_ENCAP_INOUT_LENVAL_PAIR, b"\0" * buf_len))
    return cv.build(CV_CMD_ENUMERATE_OBJECTS, blob, h_session=h)


def main():
    example = 0x12345678
    print(f"ENUMERATE_OBJECTS type {CV_TYPE_FINGERPRINT} (voorbeeldhandle 0x{example:08x}):")
    cv.hexdump(enumerate_packet(example))
    if "--send" not in sys.argv[1:]:
        print("\nNiets verstuurd. Gebruik --send om het echt te sturen.")
        return

    with cv.Device() as dev:
        hdr, params = run(dev, "OPEN", open_packet())
        if hdr["returnStatus"] != 0 or not params or len(params[0][1]) != 4:
            print("\nOPEN niet geslaagd; gestopt.")
            return
        h = struct.unpack("<I", params[0][1])[0]
        try:
            hdr, params = run(dev, "ENUMERATE_OBJECTS", enumerate_packet(h))
            if hdr["returnStatus"] == 0:
                for i, (ptype, val) in enumerate(params):
                    n = len(val) // 4
                    handles = struct.unpack(f"<{n}I", val[:n * 4]) if n else ()
                    print(f"  uitvoer {i}: {len(val)} bytes, {n} handle(s): "
                          + ", ".join(f"0x{x:08x}" for x in handles))
        finally:
            run(dev, "CLOSE", close_packet(h))


if __name__ == "__main__":
    main()
