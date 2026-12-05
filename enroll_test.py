#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Testinschrijving van één vinger op de Broadcom 0a5c:5834, met opruimen na afloop.

LET OP: met --send SCHRIJFT dit script een sjabloon naar de chip (COMMIT_ENROLLMENT) en
verwijdert het daarna weer (DELETE_OBJECT), tenzij je --keep meegeeft.

Volgorde (zie PROTOCOL.md):
  1. OPEN (0x02)
  2. ENUMERATE_OBJECTS (0x0d) type 7: nulmeting
  3. ENROLLMENT_STARTED (0x8a)
  4. Per vingerlegging (max MAX_SCANS): CAPTURE_START (0x66), wachten op melding type 3,
     UPDATE_ENROLLMENT (0x6c). Stoppen zodra enrollmentComplete != 0.
     Status 0xa4/0x89: die scan telt niet, opnieuw leggen.
  5. COMMIT_ENROLLMENT (0x6e): sjabloon opslaan, met auth-lijst "BroadcomSFPD"
  6. ENUMERATE_OBJECTS: verwacht precies één nieuwe handle, gelijk aan die van commit
  7. DELETE_OBJECT (0x0a) van alleen die nieuwe handle, en ENUMERATE ter controle
  8. CAPTURE_CANCEL (0x68), CLOSE (0x04)
Gaat er iets mis tussen 3 en 5, dan stuurt het script DISCARD_ENROLLMENT (0x6d).

Veiligheid bij verwijderen: het script wist nooit een handle die al in de nulmeting stond,
en alleen als commit een handle gaf die daarna ook in de lijst verschijnt.

Gebruik:
  python3 enroll_test.py                 # toont alleen de pakketten (standaard)
  python3 enroll_test.py --send          # inschrijven, controleren, weer verwijderen
  python3 enroll_test.py --send --keep   # inschrijven en het sjabloon laten staan
"""

import struct
import sys
import time

import cv_proto as cv
from capture_test import RETRY_STATUSES, cancel_packet, run, start_packet
from list_templates import enumerate_packet
from open_close import close_packet, open_packet

CV_CMD_DELETE_OBJECT = 0x0A
CV_CMD_FINGERPRINT_UPDATE_ENROLLMENT = 0x6C
CV_CMD_FINGERPRINT_DISCARD_ENROLLMENT = 0x6D
CV_CMD_FINGERPRINT_COMMIT_ENROLLMENT = 0x6E
CV_CMD_ENROLLMENT_STARTED = 0x8A

MAX_SCANS = 12
WAIT_S = 20
# CV_FP_SENSOR_ROLLBACK_REQUIRED, CV_NO_VALID_FP_IMAGE, en 0x90-0x99 CV_FP_RSLT_* (te hoog, te
# laag, te snel, slechte kwaliteit, ...): deze scan telt niet, opnieuw leggen.
RESCAN_STATUSES = (0xA4, 0x89) + tuple(range(0x90, 0x9A))
CV_FP_DUPLICATE = 0x9A
CV_MORE_DATA = 0x8F

# Attributen: attribType 0 (CV_ATTRIB_TYPE_FLAGS), attribLen 4, waarde 4.
COMMIT_ATTRS = bytes.fromhex("0000 0400 0400 0000")
# Auth-lijst: 1 entry, listID 1, flags 0x00ff; CV_AUTH_PASSPHRASE len 14; len 13 "BroadcomSFPD\0".
AUTH_LIST = bytes.fromhex("0101ff00 00000e00 0d") + b"BroadcomSFPD\0"
assert len(COMMIT_ATTRS) == 8 and len(AUTH_LIST) == 0x16


def no_session_packet(cmd):
    # ENROLLMENT_STARTED / DISCARD: handle 0, één invoer type 0 u32 = 0.
    return cv.build(cmd, cv.param(cv.CV_ENCAP_STRUC, cv.u32(0)))


def started_packet():
    return no_session_packet(CV_CMD_ENROLLMENT_STARTED)


def discard_packet():
    return no_session_packet(CV_CMD_FINGERPRINT_DISCARD_ENROLLMENT)


def update_packet(h, capture_id):
    assert len(capture_id) == 20
    blob = (cv.param(cv.CV_ENCAP_STRUC, cv.u32(h))
            + cv.param(cv.CV_ENCAP_STRUC, capture_id)
            + cv.param(cv.CV_ENCAP_LENVAL_PAIR, b""))
    return cv.build(CV_CMD_FINGERPRINT_UPDATE_ENROLLMENT, blob, h_session=h)


def commit_packet(h, enroll_id):
    assert len(enroll_id) == 20
    blob = (cv.param(cv.CV_ENCAP_STRUC, cv.u32(h))
            + cv.param(cv.CV_ENCAP_STRUC, enroll_id)
            + cv.param(cv.CV_ENCAP_LENVAL_PAIR, COMMIT_ATTRS)
            + cv.param(cv.CV_ENCAP_LENVAL_PAIR, AUTH_LIST)
            + cv.param(cv.CV_ENCAP_INOUT_LENVAL_PAIR, b""))
    return cv.build(CV_CMD_FINGERPRINT_COMMIT_ENROLLMENT, blob, h_session=h)


def delete_packet(h, obj_handle):
    blob = (cv.param(cv.CV_ENCAP_STRUC, cv.u32(h))
            + cv.param(cv.CV_ENCAP_STRUC, cv.u32(obj_handle))
            + cv.param(cv.CV_ENCAP_LENVAL_PAIR, AUTH_LIST))
    return cv.build(CV_CMD_DELETE_OBJECT, blob, h_session=h,
                    extra_flags=cv.FLAG_COMPLETION_CALLBACK)


def list_handles(dev, h, label):
    hdr, params = run(dev, f"ENUMERATE_OBJECTS ({label})", enumerate_packet(h))
    if hdr["returnStatus"] != 0 or not params:
        return None
    val = params[-1][1]
    n = len(val) // 4
    handles = list(struct.unpack(f"<{n}I", val[:n * 4])) if n else []
    print(f"  sjablonen {label}: " + (", ".join(f"0x{x:08x}" for x in handles) or "geen"))
    return handles


def capture_once(dev, h):
    """CAPTURE_START + wachten op vinger. Geeft de captureID terug, of None."""
    hdr, params = run(dev, "CAPTURE_START", start_packet(h))
    if hdr["returnStatus"] in RETRY_STATUSES:
        run(dev, "CAPTURE_CANCEL", cancel_packet())
        hdr, params = run(dev, "CAPTURE_START (2e poging)", start_packet(h))
    if hdr["returnStatus"] not in (0, 1) or not params or len(params[0][1]) != 20:
        print("Scan niet gestart.")
        return None
    capture_id = params[0][1]
    print(f"\n*** LEG NU JE VINGER OP DE SENSOR (max {WAIT_S} s) ***")
    t0 = time.monotonic()
    note = dev.read_interrupt(WAIT_S * 1000)
    dt = time.monotonic() - t0
    if note is None:
        print(f"Geen vinger gezien binnen {dt:.2f} s.")
        return None
    print(f"Melding na {dt:.2f} s: {note.hex(' ')}")
    if note[:1] != b"\x03":
        print("Onverwacht meldingstype.")
        return None
    return capture_id


def enroll(dev, h, hints=None):
    """Stappen 3-5. Geeft de sjabloonhandle terug, of None (dan is er gediscard).

    hints: optionele lijst met plaatsingsaanwijzingen, één per scan (wordt herhaald)."""
    hdr, _ = run(dev, "ENROLLMENT_STARTED", started_packet())
    if hdr["returnStatus"] != 0:
        print("ENROLLMENT_STARTED niet geslaagd; gestopt.")
        return None
    committed = False
    try:
        enroll_id = None
        for scan in range(1, MAX_SCANS + 1):
            print(f"\n=== Scan {scan} van max {MAX_SCANS}; til je vinger tussendoor op ===")
            if hints:
                print(f"*** PLAATSING: {hints[(scan - 1) % len(hints)]} ***")
            capture_id = capture_once(dev, h)
            if capture_id is None:
                return None
            hdr, params = run(dev, "UPDATE_ENROLLMENT", update_packet(h, capture_id))
            st = hdr["returnStatus"]
            if st in RESCAN_STATUSES:
                print("Scan niet bruikbaar; nog een keer.")
                continue
            if st == CV_FP_DUPLICATE:
                print("Deze vinger staat al op de chip (CV_FP_DUPLICATE); gestopt.")
                return None
            if st not in (0, CV_MORE_DATA) or len(params) < 3:
                print("UPDATE_ENROLLMENT niet geslaagd; gestopt.")
                return None
            # enrollmentComplete is 1 byte. De chip vult alleen de eerste byte van
            # het 4-byte veld; de rest is restdata (in test 9 de bytes van de sessiehandle).
            complete = params[0][1][0] if params[0][1] else 0
            enroll_id = params[1][1]
            print(f"  enrollmentComplete={complete}, enrollmentID={enroll_id.hex()}")
            if complete:
                break
        else:
            print("Na het maximum aantal scans nog niet compleet; gestopt.")
            return None
        if len(enroll_id) != 20:
            print("Onverwachte lengte van enrollmentID; gestopt.")
            return None
        hdr, params = run(dev, "COMMIT_ENROLLMENT", commit_packet(h, enroll_id))
        if hdr["returnStatus"] not in (0, 0x34) or not params or len(params[-1][1]) != 4:
            print("COMMIT_ENROLLMENT niet geslaagd.")
            return None
        committed = True
        return struct.unpack("<I", params[-1][1])[0]
    finally:
        if not committed:
            run(dev, "DISCARD_ENROLLMENT", discard_packet())


def main():
    # Regel voor regel naar het scherm, ook via een pipe (tee): anders blijft de vingerprompt hangen.
    sys.stdout.reconfigure(line_buffering=True)
    args = sys.argv[1:]
    ex, cid = 0x12345678, bytes(range(20))
    for name, pkt in [("ENROLLMENT_STARTED", started_packet()),
                      ("UPDATE_ENROLLMENT (voorbeeld-captureID)", update_packet(ex, cid)),
                      ("COMMIT_ENROLLMENT (voorbeeld-enrollmentID)", commit_packet(ex, cid)),
                      ("DELETE_OBJECT (voorbeeldsjabloon 0xabcd0001)", delete_packet(ex, 0xABCD0001)),
                      ("DISCARD_ENROLLMENT", discard_packet())]:
        print(f"\n{name} (voorbeeldhandle 0x{ex:08x}):")
        cv.hexdump(pkt)
    if "--send" not in args:
        print("\nNiets verstuurd. Gebruik --send om de test echt uit te voeren "
              "(schrijft een sjabloon naar de chip).")
        return
    keep = "--keep" in args

    with cv.Device() as dev:
        hdr, params = run(dev, "OPEN", open_packet())
        if hdr["returnStatus"] != 0 or not params or len(params[0][1]) != 4:
            print("\nOPEN niet geslaagd; gestopt.")
            return
        h = struct.unpack("<I", params[0][1])[0]
        try:
            before = list_handles(dev, h, "vooraf")
            if before is None:
                print("Nulmeting mislukt; niets ingeschreven.")
                return
            tmpl = enroll(dev, h)
            if tmpl is None:
                return
            print(f"\nSjabloon opgeslagen, handle 0x{tmpl:08x}.")
            after = list_handles(dev, h, "na inschrijven")
            new = [x for x in (after or []) if x not in before]
            print(f"  nieuw: {', '.join(f'0x{x:08x}' for x in new) or 'geen'}")
            if keep:
                print("--keep: sjabloon blijft staan.")
            elif tmpl in before:
                print("Handle stond al in de nulmeting; NIET verwijderd.")
            elif new != [tmpl]:
                print("Lijst klopt niet met de commit-handle; NIET verwijderd. Controleer handmatig.")
            else:
                hdr, _ = run(dev, "DELETE_OBJECT", delete_packet(h, tmpl))
                print("Verwijderd." if hdr["returnStatus"] == 0
                      else f"DELETE_OBJECT gaf 0x{hdr['returnStatus']:x}; sjabloon staat er mogelijk nog.")
                list_handles(dev, h, "na verwijderen")
        finally:
            run(dev, "CAPTURE_CANCEL", cancel_packet())
            run(dev, "CLOSE", close_packet(h))


if __name__ == "__main__":
    main()
