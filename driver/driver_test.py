#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Test de bcm5834-plugin via libfprint zelf (zoals fprintd hem zou gebruiken), zonder installatie.

Laadt de plugin uit driver/build via FP_TOD_DRIVERS_DIR. fprintd hoeft niet te draaien en er
wordt niets in systeemmappen gezet.

Standaard: alleen de plugin laden en het apparaat zoeken. Er gaat niets naar de chip.

Met --send (schrijft tijdelijk een sjabloon naar de chip):
  1. open, list (nulmeting)
  2. enroll: steeds DEZELFDE vinger tot het klaar is
  3. list (verwacht: één nieuwe)
  4. verify met dezelfde vinger (verwacht: match)
  5. verify met een andere vinger (verwacht: geen match)
  6. delete van alleen de nieuwe print, list ter controle
  7. close
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["FP_TOD_DRIVERS_DIR"] = os.path.join(HERE, "build")
os.environ.setdefault("G_MESSAGES_DEBUG", "libfprint-bcm5834" if "--debug" not in sys.argv else "all")

import gi  # noqa: E402
gi.require_version("FPrint", "2.0")
from gi.repository import FPrint  # noqa: E402


def handle_of(print_):
    data = print_.props.fpi_data
    return data.unpack()[0] if data is not None else None


def show(prints, label):
    # Tests 16/17 crashed here: the driver put floating FpPrint refs in the list. Fixed in
    # bcm5834.c (g_object_ref_sink); reading the handles also checks that fix.
    hs = [handle_of(p) for p in prints]
    print(f"  {label}: " + (", ".join(f"0x{h:08x}" for h in hs) or "geen"))
    return len(hs)


def main():
    sys.stdout.reconfigure(line_buffering=True)
    ctx = FPrint.Context()
    devs = [d for d in ctx.get_devices() if d.get_driver() == "bcm5834"]
    print(f"Plugin-map: {os.environ['FP_TOD_DRIVERS_DIR']}")
    for d in ctx.get_devices():
        print(f"  apparaat: driver={d.get_driver()} naam={d.get_name()!r} "
              f"stappen={d.get_nr_enroll_stages()} features={d.get_features()}")
    if not devs:
        print("Geen bcm5834-apparaat gevonden; plugin niet geladen of lezer niet aanwezig.")
        return 1
    if "--send" not in sys.argv[1:]:
        print("\nNiets verstuurd. Gebruik --send voor de volledige test "
              "(schrijft tijdelijk een sjabloon naar de chip).")
        return 0

    dev = devs[0]
    dev.open_sync()
    new_print = None
    try:
        before = show(dev.list_prints_sync(), "sjablonen vooraf")

        def progress(device, stage, print_, data, error):
            if error:
                print(f"  stap {stage}: opnieuw leggen ({error.message})")
            else:
                print(f"  stap {stage}/{device.get_nr_enroll_stages()} - til je vinger op en leg hem opnieuw")

        template = FPrint.Print.new(dev)
        template.set_finger(FPrint.Finger.RIGHT_INDEX)
        template.set_username("bcm5834-test")
        print("\n*** INSCHRIJVEN: leg steeds DEZELFDE vinger (vinger A) ***")
        new_print = dev.enroll_sync(template, None, progress, None)
        h = handle_of(new_print)
        print(f"Ingeschreven: handle 0x{h:08x}")
        after = show(dev.list_prints_sync(), "sjablonen na inschrijven")
        if after != before + 1:
            print("  LET OP: verwacht precies één sjabloon erbij")

        for label in ("A: dezelfde vinger (A)", "B: een ANDERE vinger (B)"):
            print(f"\n*** VERIFY {label} ***")
            try:
                match, _ = dev.verify_sync(new_print)
                print(f"  resultaat: {'MATCH' if match else 'geen match'}")
            except gi.repository.GLib.Error as e:
                print(f"  fout: {e.message}")
    finally:
        if new_print is not None and "--keep" not in sys.argv:
            # new_print comes from enroll_sync (a single object, not affected by the list issue)
            h = handle_of(new_print)
            dev.delete_print_sync(new_print)
            print(f"\nVerwijderd: 0x{h:08x}")
            show(dev.list_prints_sync(), "sjablonen na verwijderen")
        dev.close_sync()
    return 0


if __name__ == "__main__":
    sys.exit(main())
