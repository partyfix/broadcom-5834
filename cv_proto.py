# SPDX-License-Identifier: LGPL-2.1-or-later
"""Gedeelde code voor het ControlVault-protocol (CV 2.0) van de Broadcom 0a5c:5834.

Zie PROTOCOL.md voor het pakketformaat en de tests.
Alleen libusb-1.0 via ctypes, geen extra Python-pakketten.
"""

import ctypes
import ctypes.util
import struct

VID, PID = 0x0A5C, 0x5834
INTERFACE = 0                    # "Broadcom USH w/touch sensor"
EP_OUT, EP_IN, EP_INT = 0x01, 0x81, 0x85
TIMEOUT_OUT_MS = 3000
TIMEOUT_IN_MS = 60000
INT_LEN = 0x20
RESP_BUF = 0x1064

CV_TRANS_TYPE_ENCAPSULATED = 1
FLAG_HOST64BIT = 1 << 2
FLAG_USBTRANSPORT = 1 << 6
CV_VERSION = (2, 0)
HEADER_FMT = "<IIHHHHII16sI"
HEADER_LEN = struct.calcsize(HEADER_FMT)   # 44

# Parametertypes
CV_ENCAP_STRUC, CV_ENCAP_LENVAL_STRUC, CV_ENCAP_LENVAL_PAIR, CV_ENCAP_INOUT_LENVAL_PAIR = 0, 1, 2, 3

# Opdrachten
CV_CMD_OPEN = 0x02
CV_CMD_CLOSE = 0x04
CV_CMD_USH_VERSIONS = 0x39
CV_CMD_FINGERPRINT_IDENTIFY = 0x2F
CV_CMD_FINGERPRINT_CAPTURE_START = 0x66
CV_CMD_FINGERPRINT_CAPTURE_WAIT = 0x67
CV_CMD_FINGERPRINT_CAPTURE_CANCEL = 0x68
CV_CMD_FINGERPRINT_CAPTURE_GET_RESULT = 0x69

CV_STATUS = {
    0: "CV_SUCCESS", 1: "CV_SUCCESS_SUBMISSION", 4: "CV_READ_HID_CREDENTIAL",
    6: "CV_INVALID_HANDLE", 7: "CV_OBJECT_NOT_VALID", 8: "CV_AUTH_FAIL",
    12: "CV_INVALID_VERSION", 13: "CV_PARAM_BLOB_INVALID_LENGTH", 14: "CV_PARAM_BLOB_INVALID",
    15: "CV_PARAM_BLOB_AUTH_FAIL", 16: "CV_PARAM_BLOB_DECRYPTION_FAIL",
    19: "CV_SECURE_SESSION_SUITE_B_REQUIRED", 0x2F: "CV_CANCELLED_BY_USER",
    0x34: "CV_INVALID_OUTPUT_PARAMETER_LENGTH", 0x47: "CV_INVALID_INPUT_PARAMETER", 0x84: "CV_MANAGED_MODE_REQUIRED",
    0x85: "CV_FP_DEVICE_BUSY", 0x86: "CV_PERSISTED_FP_AVAILABLE", 0x89: "CV_NO_VALID_FP_IMAGE",
    0x59: "CV_FP_MATCH_GENERAL_ERROR", 0x5A: "CV_FP_DEVICE_GENERAL_ERROR",
    0x5D: "CV_IDENTIFY_USER_FAILED",
    0x87: "CV_NO_CAPTURE_INITIATED", 0x88: "CV_INVALID_CAPTURE_ID", 0x8C: "CV_FP_TEMPLATE_EXISTS",
    0x8D: "CV_NO_VALID_FP_TEMPLATE", 0x8E: "CV_INVALID_ENROLLMENT_ID",
    0x8F: "CV_MORE_DATA", 0x9A: "CV_FP_DUPLICATE", 0xA4: "CV_FP_SENSOR_ROLLBACK_REQUIRED",
}


def param(ptype, data=b""):
    """u32 type, u32 lengte, data opgevuld tot een veelvoud van 4 (type 3 zonder data)."""
    if ptype == CV_ENCAP_INOUT_LENVAL_PAIR:
        return struct.pack("<II", ptype, len(data))
    return struct.pack("<II", ptype, len(data)) + data + b"\0" * ((-len(data)) % 4)


def u32(v):
    return struct.pack("<I", v)


FLAG_COMPLETION_CALLBACK = 1 << 1


def build(cmd, blob, h_session=0, extra_flags=0):
    header = struct.pack(
        HEADER_FMT, CV_TRANS_TYPE_ENCAPSULATED, HEADER_LEN + len(blob), cmd,
        FLAG_USBTRANSPORT | FLAG_HOST64BIT | extra_flags, CV_VERSION[0], CV_VERSION[1],
        h_session, 0, b"\0" * 16, len(blob))
    return header + blob


def hexdump(data, indent="  "):
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{indent}{off:04x}  {hx:<48}  {asc}")


def parse(data):
    """Geeft (header-dict, lijst van (type, bytes)) terug."""
    if len(data) < HEADER_LEN:
        raise ValueError(f"antwoord van {len(data)} bytes is korter dan de header")
    f = struct.unpack_from(HEADER_FMT, data)
    hdr = dict(transportType=f[0], transportLen=f[1], commandID=f[2], flags=f[3],
               version=(f[4], f[5]), hSession=f[6], returnStatus=f[7], blobLen=f[9])
    params, off = [], HEADER_LEN
    end = min(len(data), HEADER_LEN + hdr["blobLen"])
    while off + 8 <= end:
        ptype, plen = struct.unpack_from("<II", data, off)
        params.append((ptype, data[off + 8:off + 8 + plen]))
        off += 8 + plen + ((-plen) % 4)
    return hdr, params


def describe(hdr, params):
    st = hdr["returnStatus"]
    print(f"  commandID=0x{hdr['commandID']:02x} flags=0x{hdr['flags']:04x} "
          f"hSession=0x{hdr['hSession']:x} blobLen={hdr['blobLen']}")
    print(f"  returnStatus=0x{st:x} ({CV_STATUS.get(st, 'onbekend')})")
    for i, (ptype, val) in enumerate(params):
        print(f"  param {i}: type={ptype} len={len(val)}")
        hexdump(val, indent="    ")


class Device:
    def __init__(self):
        path = ctypes.util.find_library("usb-1.0")
        if not path:
            raise RuntimeError("libusb-1.0 niet gevonden")
        lib = self.lib = ctypes.CDLL(path)
        lib.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p
        lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
        for fn in ("libusb_claim_interface", "libusb_release_interface", "libusb_kernel_driver_active"):
            getattr(lib, fn).argtypes = [ctypes.c_void_p, ctypes.c_int]
        xa = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_char_p, ctypes.c_int,
              ctypes.POINTER(ctypes.c_int), ctypes.c_uint]
        lib.libusb_bulk_transfer.argtypes = xa
        lib.libusb_interrupt_transfer.argtypes = xa
        lib.libusb_close.argtypes = [ctypes.c_void_p]
        lib.libusb_error_name.restype = ctypes.c_char_p
        self.ctx = ctypes.c_void_p()
        self.h = None
        self.claimed = False

    def err(self, rc):
        return self.lib.libusb_error_name(rc).decode()

    def __enter__(self):
        lib = self.lib
        if lib.libusb_init(ctypes.byref(self.ctx)) != 0:
            raise RuntimeError("libusb_init mislukt")
        self.h = lib.libusb_open_device_with_vid_pid(self.ctx, VID, PID)
        if not self.h:
            raise RuntimeError(f"apparaat {VID:04x}:{PID:04x} niet te openen")
        if lib.libusb_kernel_driver_active(self.h, INTERFACE) == 1:
            raise RuntimeError("er hangt een kernel-driver aan interface 0; ik raak hem niet aan")
        rc = lib.libusb_claim_interface(self.h, INTERFACE)
        if rc != 0:
            raise RuntimeError(f"claim_interface mislukt: {self.err(rc)}")
        self.claimed = True
        return self

    def __exit__(self, *exc):
        if self.claimed:
            self.lib.libusb_release_interface(self.h, INTERFACE)
        if self.h:
            self.lib.libusb_close(self.h)
        self.lib.libusb_exit(self.ctx)

    def read_interrupt(self, timeout_ms):
        """Wacht op een melding op het interrupt-endpoint. Geeft bytes terug, of None bij timeout."""
        n = ctypes.c_int()
        ibuf = ctypes.create_string_buffer(INT_LEN)
        rc = self.lib.libusb_interrupt_transfer(self.h, EP_INT, ibuf, INT_LEN, ctypes.byref(n), timeout_ms)
        if rc == -7:   # LIBUSB_ERROR_TIMEOUT
            return None
        if rc != 0:
            raise RuntimeError(f"interrupt IN: {self.err(rc)}")
        return ibuf.raw[:n.value]

    def read_bulk(self, timeout_ms=TIMEOUT_IN_MS):
        n = ctypes.c_int()
        rbuf = ctypes.create_string_buffer(RESP_BUF)
        rc = self.lib.libusb_bulk_transfer(self.h, EP_IN, rbuf, RESP_BUF, ctypes.byref(n), timeout_ms)
        if rc != 0:
            raise RuntimeError(f"bulk IN: {self.err(rc)}")
        return rbuf.raw[:n.value]

    def transact(self, packet):
        """bulk OUT, interrupt IN (lengtemelding), bulk IN. Geeft de ruwe antwoordbytes terug."""
        lib, n = self.lib, ctypes.c_int()
        rc = lib.libusb_bulk_transfer(self.h, EP_OUT, packet, len(packet), ctypes.byref(n), TIMEOUT_OUT_MS)
        if rc != 0 or n.value != len(packet):
            raise RuntimeError(f"bulk OUT: {self.err(rc)}, {n.value}/{len(packet)} bytes")
        ibuf = ctypes.create_string_buffer(INT_LEN)
        rc = lib.libusb_interrupt_transfer(self.h, EP_INT, ibuf, INT_LEN, ctypes.byref(n), TIMEOUT_IN_MS)
        if rc != 0:
            raise RuntimeError(f"interrupt IN: {self.err(rc)}")
        note = ibuf.raw[:n.value]
        rbuf = ctypes.create_string_buffer(RESP_BUF)
        rc = lib.libusb_bulk_transfer(self.h, EP_IN, rbuf, RESP_BUF, ctypes.byref(n), TIMEOUT_IN_MS)
        if rc != 0:
            raise RuntimeError(f"bulk IN: {self.err(rc)}")
        return note, rbuf.raw[:n.value]
