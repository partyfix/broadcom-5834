#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Vraag de USH-firmwareversie op bij een Broadcom 0a5c:5834 (BCM5880, Dell ControlVault).

Stuurt precies een opdracht: CV_CMD_USH_VERSIONS (0x39), zonder sessie en zonder
versleuteling. Deze opdracht leest alleen informatie en wijzigt niets op de chip.

Zie PROTOCOL.md voor het pakketformaat.

Gebruik:
  python3 ush_version.py          # toont alleen het pakket, stuurt niets (standaard)
  python3 ush_version.py --send   # stuurt het pakket echt naar de chip

Alleen libusb-1.0 (via ctypes) is nodig, geen extra Python-pakketten.
"""

import ctypes
import ctypes.util
import struct
import sys

VID, PID = 0x0A5C, 0x5834
INTERFACE = 0                    # "Broadcom USH w/touch sensor"
EP_OUT, EP_IN, EP_INT = 0x01, 0x81, 0x85
TIMEOUT_OUT_MS = 3000
TIMEOUT_IN_MS = 60000
INT_LEN = 0x20                   # interrupt-melding van 32 bytes
RESP_BUF = 0x1064                # ruim genoeg voor elk antwoord

CV_TRANS_TYPE_ENCAPSULATED = 1
CV_CMD_USH_VERSIONS = 0x39
FLAG_HOST64BIT = 1 << 2
FLAG_USBTRANSPORT = 1 << 6       # samen 0x44, zie PROTOCOL.md
CV_VERSION = (2, 0)
HEADER_LEN = 0x2C                # 44 bytes header vóór de parameterblob

CV_STATUS = {
    0: "CV_SUCCESS", 1: "CV_SUCCESS_SUBMISSION", 6: "CV_INVALID_HANDLE",
    12: "CV_INVALID_VERSION", 13: "CV_PARAM_BLOB_INVALID_LENGTH", 14: "CV_PARAM_BLOB_INVALID",
}


def param_entry(ptype, data):
    """Een parameter: u32 type, u32 lengte, data opgevuld tot een veelvoud van 4."""
    pad = (-len(data)) % 4
    return struct.pack("<II", ptype, len(data)) + data + b"\0" * pad


def build_packet():
    # Een invoerparameter van type CV_ENCAP_STRUC (0), 4 bytes, waarde 0.
    blob = param_entry(0, struct.pack("<I", 0))
    flags = FLAG_USBTRANSPORT | FLAG_HOST64BIT
    header = struct.pack(
        "<IIHHHHII16sI",
        CV_TRANS_TYPE_ENCAPSULATED,
        HEADER_LEN + len(blob),     # transportLen
        CV_CMD_USH_VERSIONS,
        flags,
        CV_VERSION[0], CV_VERSION[1],
        0,                          # hSession: geen sessie
        0,                          # returnStatus
        b"\0" * 16,                 # IV: ongebruikt zonder versleuteling
        len(blob),                  # parameterBlobLen
    )
    assert len(header) == HEADER_LEN
    return header + blob


def hexdump(data):
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"  {off:04x}  {hx:<48}  {asc}")


def parse_response(data):
    if len(data) < HEADER_LEN:
        print("Antwoord korter dan de header; niet te ontleden.")
        return
    (ttype, tlen, cmd, flags, vmaj, vmin, hsess, status, _iv, bloblen) = struct.unpack_from(
        "<IIHHHHII16sI", data)
    print(f"transportType={ttype} transportLen={tlen} commandID=0x{cmd:02x} flags=0x{flags:04x}")
    print(f"version={vmaj}.{vmin} hSession=0x{hsess:x} parameterBlobLen={bloblen}")
    print(f"returnStatus=0x{status:x} ({CV_STATUS.get(status, 'onbekend')})")
    off, end = HEADER_LEN, min(len(data), HEADER_LEN + bloblen)
    while off + 8 <= end:
        ptype, plen = struct.unpack_from("<II", data, off)
        val = data[off + 8:off + 8 + plen]
        print(f"param type={ptype} len={plen}")
        hexdump(val)
        txt = val.split(b"\0")[0]
        if txt and all(32 <= b < 127 for b in txt):
            print(f"  als tekst: {txt.decode()}")
        off += 8 + plen + ((-plen) % 4)


def send(packet):
    path = ctypes.util.find_library("usb-1.0")
    if not path:
        sys.exit("libusb-1.0 niet gevonden.")
    lib = ctypes.CDLL(path)
    lib.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p
    lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
    for fn in ("libusb_claim_interface", "libusb_release_interface", "libusb_kernel_driver_active"):
        getattr(lib, fn).argtypes = [ctypes.c_void_p, ctypes.c_int]
    xfer_args = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_char_p, ctypes.c_int,
                 ctypes.POINTER(ctypes.c_int), ctypes.c_uint]
    lib.libusb_bulk_transfer.argtypes = xfer_args
    lib.libusb_interrupt_transfer.argtypes = xfer_args
    lib.libusb_close.argtypes = [ctypes.c_void_p]
    lib.libusb_error_name.restype = ctypes.c_char_p

    def err(rc):
        return lib.libusb_error_name(rc).decode()

    ctx = ctypes.c_void_p()
    if lib.libusb_init(ctypes.byref(ctx)) != 0:
        sys.exit("libusb_init mislukt.")
    h = lib.libusb_open_device_with_vid_pid(ctx, VID, PID)
    if not h:
        lib.libusb_exit(ctx)
        sys.exit(f"Apparaat {VID:04x}:{PID:04x} niet te openen (bestaat het, en heb je toegang?).")
    try:
        if lib.libusb_kernel_driver_active(h, INTERFACE) == 1:
            sys.exit("Er hangt een kernel-driver aan interface 0; ik raak hem niet aan en stop.")
        rc = lib.libusb_claim_interface(h, INTERFACE)
        if rc != 0:
            sys.exit(f"claim_interface mislukt: {err(rc)}")
        try:
            n = ctypes.c_int()
            rc = lib.libusb_bulk_transfer(h, EP_OUT, packet, len(packet), ctypes.byref(n), TIMEOUT_OUT_MS)
            print(f"bulk OUT: {err(rc)}, {n.value} van {len(packet)} bytes verstuurd")
            if rc != 0:
                return

            ibuf = ctypes.create_string_buffer(INT_LEN)
            rc = lib.libusb_interrupt_transfer(h, EP_INT, ibuf, INT_LEN, ctypes.byref(n), TIMEOUT_IN_MS)
            print(f"interrupt IN: {err(rc)}, {n.value} bytes")
            if rc != 0:
                return
            hexdump(ibuf.raw[:n.value])

            rbuf = ctypes.create_string_buffer(RESP_BUF)
            rc = lib.libusb_bulk_transfer(h, EP_IN, rbuf, RESP_BUF, ctypes.byref(n), TIMEOUT_IN_MS)
            print(f"bulk IN: {err(rc)}, {n.value} bytes")
            if rc != 0:
                return
            resp = rbuf.raw[:n.value]
            hexdump(resp)
            print()
            parse_response(resp)
        finally:
            lib.libusb_release_interface(h, INTERFACE)
    finally:
        lib.libusb_close(h)
        lib.libusb_exit(ctx)


def main():
    packet = build_packet()
    print(f"Pakket CV_CMD_USH_VERSIONS ({len(packet)} bytes):")
    hexdump(packet)
    if "--send" not in sys.argv[1:]:
        print("\nNiets verstuurd. Gebruik --send om het pakket echt naar de chip te sturen.")
        return
    print()
    send(packet)


if __name__ == "__main__":
    main()
