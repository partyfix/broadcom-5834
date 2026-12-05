# Broadcom 0a5c:5834 fingerprint reader: protocol notes

What the driver in `driver/` sends to the reader, and how the chip answered in our tests on a
Dell Latitude 7390 (Ubuntu 26.04.1). The packets below were all sent to the device and
accepted. Fixed values that work but whose meaning we did not test (such as 2 and 0x23 in
CAPTURE_START) are noted as such.

## Device

USB ID `0a5c:5834`, "Broadcom 5880 ControlVault". Only interface 0 is used:

| Interface | Name | Endpoints |
|---|---|---|
| 0 | Broadcom USH w/touch sensor (class 254) | bulk OUT 0x01, bulk IN 0x81, interrupt IN 0x85 |
| 1, 2 | Contacted / contactless smartcard (CCID) | not used |
| 3 | Broadcom NFP | not used |

No kernel driver binds to interface 0.

Firmware on our unit (from command 0x39): `USH_CHIPID:05810211`, `USH_CV_VER:01000235`,
`USH_FP_NEXT_SENSOR:00010a01` (the sensor is a NEXT Biometrics part), build date Oct 21 2019.

## Transport

One exchange is:

1. bulk OUT 0x01: the command packet (timeout 3 s)
2. interrupt IN 0x85: an 8-byte note, `u32 type, u32 length`. Type 0 announces a response of
   `length` bytes.
3. bulk IN 0x81: the response (timeout 60 s)

Interrupt note type 3 with length 0 (`03 00 00 00 00 00 00 00`) means a finger was detected
after CAPTURE_START. It never arrived in 15 s without a finger (test 5).

After COMMIT_ENROLLMENT the bulk IN gave one byte more than `transportLen`. Ignore trailing bytes.

## Packet format

All integers little-endian. Header, 44 bytes (`struct` format `<IIHHHHII16sI`):

| Offset | Size | Field | Value sent |
|---|---|---|---|
| 0 | 4 | transport type | 1 |
| 4 | 4 | transport length | 44 + parameter length |
| 8 | 2 | command | see below |
| 10 | 2 | flags | 0x44, or 0x46 for commands marked "flags 0x46" |
| 12 | 2+2 | version | 2, 0 |
| 16 | 4 | session handle | from OPEN, or 0 |
| 20 | 4 | status | 0 in requests; result code in responses |
| 24 | 16 | IV | zeros (no encryption) |
| 40 | 4 | parameter length | |

Responses use the same header. The chip sets flags to 0x0144 / 0x0146.

Parameters follow the header back to back:

```
u32 type, u32 length, data padded with zeros to a multiple of 4
```

| Type | Meaning |
|---|---|
| 0 | fixed value (u32, u16 or a byte string) |
| 1 | length-prefixed value |
| 2 | length/value pair (list or blob) |
| 3 | in/out buffer: the request carries only type and length (capacity), no data |

Output parameters come back in the same format. The chip echoes the input buffer and overwrites
the output fields, so bytes it did not write contain leftovers (test 9).

## Session

No secure session is needed. Every command below worked in a plain session, and nothing is
encrypted.

## Commands

"h" is the session handle from OPEN. All in-parameters are listed in order.

| Cmd | Name | Session | Flags | In | Out |
|---|---|---|---|---|---|
| 0x02 | OPEN | no | 0x44 | `[0 u32 0x44]` `[1 "myAppID"]` `[1 "myUserID"]` `[1 ""]` | `[0 u32 h]` |
| 0x04 | CLOSE | h | 0x44 | `[0 u32 h]` | none |
| 0x39 | USH_VERSIONS | no | 0x44 | `[0 u32 0]` | `[1 text]` |
| 0x0d | ENUMERATE_OBJECTS | h | 0x44 | `[0 u32 h]` `[0 u16 7]` `[3 len 0x400]` | `[3 n × u32 template handle]` |
| 0x66 | CAPTURE_START | h | 0x46 | `[0 u32 h]` `[0 u32 2]` `[0 u32 0x23]` | `[0 20-byte capture ID]` |
| 0x68 | CAPTURE_CANCEL | no | 0x44 | `[0 u32 0]` | none |
| 0x8a | ENROLLMENT_STARTED | no | 0x44 | `[0 u32 0]` | none |
| 0x6c | UPDATE_ENROLLMENT | h | 0x44 | `[0 u32 h]` `[0 capture ID]` `[2 len 0]` | `[0 complete]` `[0 20-byte enrollment ID]` `[0 u32 duplicate handle]` |
| 0x6e | COMMIT_ENROLLMENT | h | 0x44 | `[0 u32 h]` `[0 enrollment ID]` `[2 attributes]` `[2 auth list]` `[3 len 0]` | `[3 len 0]` `[0 u32 template handle]` |
| 0x6d | DISCARD_ENROLLMENT | no | 0x44 | `[0 u32 0]` | none |
| 0x2f | IDENTIFY | h | 0x46 | `[0 u32 h]` `[0 u32 0x48]` `[0 u32 0x53e2]` `[0 u32 0]` `[2 n × u32 template handle]` | `[0 u32 result]` `[0 u32 matched handle]` |
| 0x0a | DELETE_OBJECT | h | 0x46 | `[0 u32 h]` `[0 u32 template handle]` `[2 auth list]` | none |

Details:

- **ENUMERATE_OBJECTS**: object type 7 is fingerprint templates. The chip shrinks the in/out
  length to what it returns (0 when empty).
- **CAPTURE_START**: the values 2 and 0x23 work; we did not test others. If it returns 0x85
  (busy) or 0x0f, send CAPTURE_CANCEL and try once more. That fixed a busy chip in test 3.
- **UPDATE_ENROLLMENT**: `complete` is one byte. Read only byte 0; bytes 1-3 are leftovers
  (test 9). The enrollment ID equals the capture ID of that scan; COMMIT uses the last one.
- **COMMIT_ENROLLMENT** stores the template on the chip. Attributes: `00 00 04 00 04 00 00 00`.
  Committing an incomplete enrollment gives 0x8d.
- **IDENTIFY**: 0x53e2 = 0x7fffffff / 100000, presumably a false accept rate of 1 in 100,000.
  The fourth value (0) means "use the last scan". An empty handle list gives 0x47.
- **DELETE_OBJECT** needs the same auth list as COMMIT.

Auth list, 22 bytes, used in COMMIT and DELETE:

```
01 01 ff 00              1 entry, list ID 1, flags 0x00ff
00 00 0e 00              passphrase entry, 14 bytes
0d 42 72 6f 61 64 63 6f  length 13, "BroadcomSFPD\0"
6d 53 46 50 44 00
```

This is a fixed value. Anyone who knows it can delete the templates it protects.

## Status codes

Only the codes marked "seen" were returned by the chip in our tests. The driver handles the
others defensively; that handling is untested.

| Code | Name | Seen | What the driver does |
|---|---|---|---|
| 0x00 | CV_SUCCESS | seen | |
| 0x0f | CV_PARAM_BLOB_AUTH_FAIL | | after CAPTURE_START: cancel, retry once |
| 0x1b | CV_INVALID_OBJECT_HANDLE | | "template not found" |
| 0x25, 0x26 | object directory full | | "storage full" |
| 0x34 | CV_INVALID_OUTPUT_PARAMETER_LENGTH | | accepted after COMMIT if a handle came back |
| 0x47 | CV_INVALID_INPUT_PARAMETER | seen | IDENTIFY with an empty list: reported as "no match" |
| 0x59 | CV_FP_MATCH_GENERAL_ERROR | seen | enrollment scans could not be merged, see below |
| 0x85 | CV_FP_DEVICE_BUSY | seen | after CAPTURE_START: cancel, retry once |
| 0x89 | CV_NO_VALID_FP_IMAGE | | scan again |
| 0x8d | CV_NO_VALID_FP_TEMPLATE | seen | enrollment not complete |
| 0x90-0x99 | finger too high / low / left / right / fast / slow, poor quality, skewed, short, merge failure | | scan again |
| 0x9a | CV_FP_DUPLICATE | | "finger already enrolled" |
| 0xa4 | CV_FP_SENSOR_ROLLBACK_REQUIRED | | scan again |

## Behaviour of the chip

- **Enrollment finishes after 4 scans.** In every successful enrollment `complete` became 1 on
  the fourth UPDATE.
- **0x59 on the fourth scan** means the 4 scans did not merge into one template. It happened with
  mixed fingers every time (tests 12, 15), and sometimes with one finger (test 14). After 0x59
  the chip starts over internally: the next 3 scans are accepted and the fourth decides again.
  A mixed-finger enrollment was never stored.
- **"No match" is not an error.** IDENTIFY returns CV_SUCCESS with result 0 and handle 0. A match
  is CV_SUCCESS with result 1 and the matching handle. Always check the result, not just the
  status.
- **Moving the finger slightly between enrollment scans matters.** The sensor is small and the
  chip is done after 4 scans. Without moving, the right finger was recognised 4 times out of 10;
  with a shifted enrollment (centre, higher, lower, left) 7 out of 7.
- A one-second pause between the finger note and IDENTIFY made no difference (test 19).
- A session left open by a crashed process did not block a new OPEN (test 17).
- Templates created through the driver can be deleted with the Python scripts and the other way
  round: they use the same app ID, user ID and auth list.

## Tests

Every test ran once, on purpose, with a fresh look at the result before the next one. The chip
was back in its starting state (no templates) after each test.

| # | Script | Result |
|---|---|---|
| 1 | `ush_version.py` | Firmware answers, same protocol version 2.0 |
| 2 | `open_close.py` | Plain session opens and closes |
| 3 | `capture_test.py` | CAPTURE_START → 0x85 busy; CANCEL works |
| 4 | `capture_test.py` | CAPTURE_START succeeds, finger note type 3 arrives |
| 5 | `capture_test.py` | No finger, no note in 15 s |
| 6 | `identify_test.py` | IDENTIFY with an empty list → 0x47 |
| 7 | `list_templates.py` | ENUMERATE works, no templates |
| 8 | `enroll_test.py` | ENROLLMENT_STARTED and DISCARD accepted (no finger in time) |
| 9 | `enroll_test.py` | First UPDATE; read 4 bytes of `complete`, early COMMIT → 0x8d |
| 10 | `enroll_test.py` | Full enroll, commit, list, delete |
| 11 | `verify_test.py` | Same finger matched twice |
| 12 | `verify_test.py` | Mixed fingers → 0x59 on scan 4 |
| 13 | `verify_test.py` | Other finger rejected; right finger also rejected once |
| 14 | `driver/driver_test.py` | Driver: 0x59 with one finger, clean abort |
| 15 | `driver/driver_test.py` | Driver: mixed fingers, every fourth scan 0x59, nothing stored |
| 16 | `driver/driver_test.py` | Driver: first successful enroll and delete |
| 17 | `driver/driver_test.py` | Driver: crash after listing (driver bug, fixed); template removed with `delete_template.py` |
| 18 | `driver/driver_test.py` | Driver: full chain; right finger rejected once, other finger rejected |
| 19 | `measure_verify.py` | Recognition 2 of 6 with or without a pause; other finger rejected |
| 20 | `measure_verify.py --shift` | Shifted enrollment: 7 of 7 recognised |

## Not tested

- Rejection of another finger over many tries. With narrow templates: 3 of 3 rejected in the
  tests. Against a finger enrolled through fprintd it was rejected in manual `fprintd-verify`
  tries; the number of tries was not recorded.
- Suspend during verify.
- Whether templates enrolled under Windows are visible (different app ID).
- Other values for the CAPTURE_START and IDENTIFY parameters.
