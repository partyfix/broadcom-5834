# bcm5834: libfprint driver for the Broadcom 0a5c:5834

Fingerprint driver for the Broadcom "5880" ControlVault with USB ID `0a5c:5834`, as found in the
Dell Latitude 7390. It is a TOD plugin for `libfprint-2-tod1`, so fprintd, the login screen and
`sudo` can use the reader.

The protocol is described in `../PROTOCOL.md`, together with the twenty tests it is based on.

## Build

Needs: `build-essential meson pkg-config libfprint-2-tod-dev`.

```bash
meson setup build
ninja -C build
```

Result: `build/libfprint-2-tod-1-bcm5834.so`.

## Test without installing

```bash
python3 driver_test.py          # only load the plugin and find the device
python3 driver_test.py --send   # enroll, verify, delete (writes a template temporarily)
```

The script sets `FP_TOD_DRIVERS_DIR` to `build/`. Stop fprintd from using the reader meanwhile.

## Install

```bash
sudo install -D -m 0644 build/libfprint-2-tod-1-bcm5834.so \
  /usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-2-tod-1-bcm5834.so
sudo systemctl restart fprintd
fprintd-enroll -f right-index-finger
fprintd-verify
```

**Enrolling:** move your finger a little between touches (centre, a bit higher, a bit lower,
left, right). The sensor is small and the chip considers an enrollment complete after 4 scans.
With shifted enrollment the right finger was recognised 7 out of 7 times, without it 4 out of 10.

Fingerprint login: `sudo pam-auth-update` and tick fingerprint authentication.

## Remove

```bash
fprintd-delete "$USER"
sudo rm /usr/lib/x86_64-linux-gnu/libfprint-2/tod-1/libfprint-2-tod-1-bcm5834.so
sudo systemctl restart fprintd
```

Run `fprintd-delete` before removing the driver: the templates live on the chip, and without the
driver fprintd cannot delete them. Afterwards `../delete_template.py <handle>` also works.

## How it works

- Session: ControlVault 2.0, plain (options 0x44, app ID "myAppID", user ID "myUserID").
  Nothing is encrypted.
- Templates live on the chip. The print stored by fprintd only holds the handle
  (`GVariant "(u)"`). Templates are protected with a fixed passphrase ("BroadcomSFPD"), which is
  needed again to delete them.
- Short commands run synchronously (milliseconds). Waiting for a finger is asynchronous and can
  be cancelled.
- Enrollment: the chip decides after 4 scans. If the scans cannot be merged (0x59, for example
  with two different fingers), the driver asks for new scans while the chip starts over
  internally. It gives up after 24 scans or 2 restarts.
- Verify/identify: "no match" is `CV_SUCCESS` with result 0, so the driver checks the result and
  not just the status.

## Known limits / not tested

- Rejecting a different finger: with narrow templates 3 of 3 correctly rejected in the tests.
  Against a finger enrolled through fprintd it was rejected in manual `fprintd-verify` tries;
  the number of tries was not recorded.
- Suspend during a verify: not tested. The driver has no suspend/resume handling.
- Not tested whether templates enrolled under Windows are visible (different app ID).
- libfprint stops after about 3 minutes of continuous use ("Device disabled to prevent
  overheating"). That is libfprint's default temperature model.
- After a libfprint update, rebuild and reinstall if the plugin no longer loads.
