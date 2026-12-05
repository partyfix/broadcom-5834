# Broadcom 0a5c:5834 fingerprint reader on Linux

A libfprint driver for the Broadcom "5880" ControlVault fingerprint reader (USB ID `0a5c:5834`),
as found in the Dell Latitude 7390. With it, fprintd can enroll and verify fingers, so the reader
works for login and `sudo`.

Tested on one Latitude 7390 with Ubuntu 26.04.1, fprintd 1.94.5 and `libfprint-2-tod1`
1.95.1+tod1. Enroll and verify work through fprintd, login through PAM works, and a
different finger is rejected by `fprintd-verify`.

## Contents

- `driver/`: the libfprint TOD plugin (C, meson). Build, install and remove instructions are in
  [`driver/README.md`](driver/README.md).
- [`PROTOCOL.md`](PROTOCOL.md): the USB protocol as tested on the device, status codes, chip
  behaviour and a summary of the twenty tests.
- `*.py`: the Python test scripts used to work out the protocol step by step (libusb via ctypes,
  no other dependencies). Comments and output are in Dutch. Without `--send` they only print
  the packets; with `--send` they talk to the chip. `enroll_test.py`, `verify_test.py` and
  `measure_verify.py` write a template temporarily and delete it again;
  `delete_template.py` deletes one.

## Status

Known limits:

- Rejection of a different finger was checked by hand with `fprintd-verify`, not measured over
  many tries.
- Suspend during verify is not handled.
- Not tested whether templates enrolled under Windows are visible to this driver.

See the limits in `driver/README.md` and the open points at the end of `PROTOCOL.md`.

## Licence

LGPL-2.1-or-later, the same as libfprint. See [`LICENSE`](LICENSE).

## Disclaimer

Not affiliated with or endorsed by Broadcom or Dell. Use at your own risk: the scripts and the
driver write to the reader's secure storage.
