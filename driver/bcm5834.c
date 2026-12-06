/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * libfprint TOD driver for the Broadcom 0a5c:5834 ("5880" ControlVault) fingerprint reader,
 * as found in the Dell Latitude 7390.
 *
 * Protocol: Broadcom USH / ControlVault 2.0, unsecured session, as worked out in
 * ../PROTOCOL.md and tested with the Python scripts in ../ (tests 1-13).
 *
 * Templates live on the chip. A print stored by fprintd only carries the template handle
 * (GVariant "(u)").
 *
 * Design: short command/response exchanges are done synchronously (they take milliseconds,
 * as in the Python tests); waiting for a finger is an asynchronous, cancellable interrupt
 * transfer so that fprintd's main loop never blocks on the user.
 */

#define FP_COMPONENT "bcm5834"

#include <string.h>
#include <gmodule.h>
#include "drivers_api.h"

/* ---- USB ---------------------------------------------------------------------------- */

#define BCM_INTERFACE     0
#define EP_OUT            0x01
#define EP_IN             0x81
#define EP_INT            0x85
#define TIMEOUT_OUT_MS    3000
#define TIMEOUT_IN_MS     60000
#define INT_LEN           0x20
#define RESP_BUF          0x1064

/* ---- CV protocol -------------------------------------------------------------------- */

#define HEADER_LEN        44
#define FLAG_COMPLETION   (1 << 1)
#define FLAG_HOST64BIT    (1 << 2)
#define FLAG_USBTRANSPORT (1 << 6)

enum { P_STRUC = 0, P_LENVAL_STRUC = 1, P_LENVAL_PAIR = 2, P_INOUT = 3 };

enum {
  CMD_OPEN                = 0x02,
  CMD_CLOSE               = 0x04,
  CMD_DELETE_OBJECT       = 0x0a,
  CMD_ENUMERATE_OBJECTS   = 0x0d,
  CMD_FP_IDENTIFY         = 0x2f,
  CMD_FP_CAPTURE_START    = 0x66,
  CMD_FP_CAPTURE_CANCEL   = 0x68,
  CMD_FP_UPDATE_ENROLL    = 0x6c,
  CMD_FP_DISCARD_ENROLL   = 0x6d,
  CMD_FP_COMMIT_ENROLL    = 0x6e,
  CMD_ENROLLMENT_STARTED  = 0x8a,
};

enum {
  CV_SUCCESS                        = 0x00,
  CV_SUCCESS_SUBMISSION             = 0x01,
  CV_INVALID_HANDLE                 = 0x06,
  CV_PARAM_BLOB_AUTH_FAIL           = 0x0f,
  CV_INVALID_OBJECT_HANDLE          = 0x1b,
  CV_NO_PERSISTENT_OBJECT_ENTRY     = 0x25,
  CV_OBJECT_DIRECTORY_FULL          = 0x26,
  CV_INVALID_OUTPUT_PARAMETER_LEN   = 0x34,
  CV_FP_MATCH_GENERAL_ERROR         = 0x59,
  CV_FP_DEVICE_BUSY                 = 0x85,
  CV_NO_VALID_FP_IMAGE              = 0x89,
  CV_FP_RSLT_FIRST                  = 0x90,
  CV_FP_RSLT_LAST                   = 0x99,
  CV_FP_DUPLICATE                   = 0x9a,
  CV_FP_SENSOR_ROLLBACK_REQUIRED    = 0xa4,
};

#define OPEN_OPTIONS      0x44
#define APP_ID            "myAppID"
#define USER_ID           "myUserID"
#define ENROLL_COUNT      2
#define FP_CAP_CONTROL    0x23
#define FP_CONTROL        0x48
#define FAR_VALUE         0x53e2      /* 0x7fffffff / 100000 */
#define CV_TYPE_FP        7
#define ENUM_BUF_LEN      0x400
#define CV_NONCE_LEN      20
#define FP_MATCH          1           /* fpResult on a match (test 11) */

#define NR_ENROLL_STAGES  8           /* the chip needed 4 scans in tests 10, 11 and 13 */
#define MAX_ENROLL_SCANS  24
#define MAX_ENROLL_RESTARTS 2

/* Template attributes: CV_ATTRIB_TYPE_FLAGS, len 4, value 4. */
static const guint8 commit_attrs[8] = { 0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00 };

/* Auth list: 1 entry, listID 1, flags 0x00ff; passphrase entry len 14; len 13 "BroadcomSFPD\0".
 * Required again to delete the template. */
static const guint8 auth_list[22] = {
  0x01, 0x01, 0xff, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x0d,
  'B', 'r', 'o', 'a', 'd', 'c', 'o', 'm', 'S', 'F', 'P', 'D', 0x00,
};

/* ---- Device ------------------------------------------------------------------------- */

struct _FpiDeviceBcm5834
{
  FpDevice parent;

  guint32  session;
  gboolean claimed;

  /* enroll state */
  gint     enroll_scans;
  gint     enroll_stage;
  gboolean enroll_started;
  gint     merge_errors;    /* consecutive CV_FP_MATCH_GENERAL_ERROR */
  gint     enroll_restarts;
  guint8   capture_id[CV_NONCE_LEN];
  guint8   enroll_id[CV_NONCE_LEN];
};

G_DECLARE_FINAL_TYPE (FpiDeviceBcm5834, fpi_device_bcm5834, FPI, DEVICE_BCM5834, FpDevice)
G_DEFINE_TYPE (FpiDeviceBcm5834, fpi_device_bcm5834, FP_TYPE_DEVICE)

/* ---- Packet building ---------------------------------------------------------------- */

static void
put_u32 (GByteArray *a, guint32 v)
{
  guint8 b[4] = { v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff };

  g_byte_array_append (a, b, 4);
}

static void
put_u16 (GByteArray *a, guint16 v)
{
  guint8 b[2] = { v & 0xff, (v >> 8) & 0xff };

  g_byte_array_append (a, b, 2);
}

/* u32 type, u32 length, data padded to a multiple of 4. Type 3 (INOUT) carries no data. */
static void
put_param (GByteArray *blob, guint32 type, const guint8 *data, guint32 len)
{
  static const guint8 zeros[4] = { 0 };

  put_u32 (blob, type);
  put_u32 (blob, len);
  if (type == P_INOUT || len == 0)
    return;
  g_byte_array_append (blob, data, len);
  g_byte_array_append (blob, zeros, (4 - len % 4) % 4);
}

static void
put_param_u32 (GByteArray *blob, guint32 v)
{
  guint8 b[4] = { v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff };

  put_param (blob, P_STRUC, b, 4);
}

/* Wraps blob in the 44-byte encapsulated command header. Consumes blob. */
static GByteArray *
build_packet (guint16 cmd, GByteArray *blob, guint32 session, guint16 extra_flags)
{
  static const guint8 iv[16] = { 0 };
  GByteArray *pkt = g_byte_array_sized_new (HEADER_LEN + blob->len);

  put_u32 (pkt, 1);                             /* CV_TRANS_TYPE_ENCAPSULATED */
  put_u32 (pkt, HEADER_LEN + blob->len);
  put_u16 (pkt, cmd);
  put_u16 (pkt, FLAG_USBTRANSPORT | FLAG_HOST64BIT | extra_flags);
  put_u16 (pkt, 2);                             /* version 2.0 */
  put_u16 (pkt, 0);
  put_u32 (pkt, session);
  put_u32 (pkt, 0);                             /* returnStatus */
  g_byte_array_append (pkt, iv, sizeof iv);
  put_u32 (pkt, blob->len);
  g_byte_array_append (pkt, blob->data, blob->len);
  g_byte_array_unref (blob);
  return pkt;
}

/* ---- Response parsing --------------------------------------------------------------- */

#define MAX_PARAMS 8

typedef struct
{
  guint32 status;
  guint   n_params;
  struct
  {
    guint32       type;
    const guint8 *data;
    guint32       len;
  } p[MAX_PARAMS];
  guint8 *buf;
} CvResponse;

static guint32
get_u32 (const guint8 *p)
{
  return p[0] | (p[1] << 8) | (p[2] << 16) | ((guint32) p[3] << 24);
}

static void
cv_response_clear (CvResponse *r)
{
  g_clear_pointer (&r->buf, g_free);
}

static gboolean
parse_response (guint8 *buf, gsize len, CvResponse *r, GError **error)
{
  guint32 blob_len;
  gsize off, end;

  memset (r, 0, sizeof *r);
  r->buf = buf;
  if (len < HEADER_LEN)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "response of %" G_GSIZE_FORMAT " bytes is shorter than the header", len);
      return FALSE;
    }
  r->status = get_u32 (buf + 20);
  blob_len = get_u32 (buf + 40);
  /* The chip may send one byte more than transportLen (seen after COMMIT); ignore it. */
  end = MIN (len, HEADER_LEN + (gsize) blob_len);
  off = HEADER_LEN;
  while (off + 8 <= end && r->n_params < MAX_PARAMS)
    {
      guint32 plen = get_u32 (buf + off + 4);

      r->p[r->n_params].type = get_u32 (buf + off);
      r->p[r->n_params].data = buf + off + 8;
      r->p[r->n_params].len = MIN (plen, end - off - 8);
      r->n_params++;
      off += 8 + plen + (4 - plen % 4) % 4;
    }
  return TRUE;
}

/* ---- Synchronous command/response --------------------------------------------------- */

/* bulk OUT, interrupt IN (length note), bulk IN. Consumes pkt. */
static gboolean
cv_transact (FpDevice *dev, GByteArray *pkt, CvResponse *resp, GError **error)
{
  g_autoptr(FpiUsbTransfer) out = fpi_usb_transfer_new (dev);
  g_autoptr(FpiUsbTransfer) note = fpi_usb_transfer_new (dev);
  g_autoptr(FpiUsbTransfer) in = fpi_usb_transfer_new (dev);
  guint16 cmd = pkt->data[8] | (pkt->data[9] << 8);
  gsize pkt_len = pkt->len;

  fpi_usb_transfer_fill_bulk_full (out, EP_OUT, g_byte_array_free (pkt, FALSE), pkt_len, g_free);
  out->short_is_error = TRUE;
  if (!fpi_usb_transfer_submit_sync (out, TIMEOUT_OUT_MS, error))
    return FALSE;

  fpi_usb_transfer_fill_interrupt (note, EP_INT, INT_LEN);
  if (!fpi_usb_transfer_submit_sync (note, TIMEOUT_IN_MS, error))
    return FALSE;

  fpi_usb_transfer_fill_bulk (in, EP_IN, RESP_BUF);
  if (!fpi_usb_transfer_submit_sync (in, TIMEOUT_IN_MS, error))
    return FALSE;

  /* take the buffer out of the transfer so the response can outlive it */
  {
    guint8 *buf = g_memdup2 (in->buffer, in->actual_length);

    if (!parse_response (buf, in->actual_length, resp, error))
      {
        cv_response_clear (resp);
        return FALSE;
      }
  }
  fp_dbg ("cmd 0x%02x -> status 0x%x, %u params", cmd, resp->status, resp->n_params);
  return TRUE;
}

static GError *
cv_status_error (const gchar *what, guint32 status)
{
  switch (status)
    {
    case CV_INVALID_OBJECT_HANDLE:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_NOT_FOUND,
                                       "%s: template not found on the chip", what);

    case CV_OBJECT_DIRECTORY_FULL:
    case CV_NO_PERSISTENT_OBJECT_ENTRY:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_FULL, "%s: chip storage full", what);

    case CV_FP_DUPLICATE:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_DUPLICATE,
                                       "%s: finger already enrolled", what);

    case CV_FP_DEVICE_BUSY:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_BUSY, "%s: sensor busy", what);

    default:
      return fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL, "%s failed: CV status 0x%x",
                                       what, status);
    }
}

static gboolean
is_rescan_status (guint32 status)
{
  return status == CV_NO_VALID_FP_IMAGE ||
         status == CV_FP_SENSOR_ROLLBACK_REQUIRED ||
         (status >= CV_FP_RSLT_FIRST && status <= CV_FP_RSLT_LAST);
}

static GError *
rescan_error (guint32 status)
{
  switch (status)
    {
    case 0x90: case 0x91: case 0x92: case 0x93:      /* too high/low/left/right */
      return fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER);

    case 0x94:                                         /* too fast */
      return fpi_device_retry_new (FP_DEVICE_RETRY_TOO_FAST);

    case 0x98:                                         /* too short */
      return fpi_device_retry_new (FP_DEVICE_RETRY_TOO_SHORT);

    default:
      return fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL);
    }
}

/* Simple commands without a session: one u32 param = 0 (CANCEL, STARTED, DISCARD). */
static guint32
cv_simple (FpDevice *dev, guint16 cmd)
{
  GByteArray *blob = g_byte_array_new ();
  CvResponse r;
  g_autoptr(GError) error = NULL;
  guint32 status;

  put_param_u32 (blob, 0);
  if (!cv_transact (dev, build_packet (cmd, blob, 0, 0), &r, &error))
    {
      fp_warn ("cmd 0x%02x: %s", cmd, error->message);
      return G_MAXUINT32;
    }
  status = r.status;
  cv_response_clear (&r);
  return status;
}

static void
capture_cancel (FpDevice *dev)
{
  cv_simple (dev, CMD_FP_CAPTURE_CANCEL);
}

/* CAPTURE_START; on 0x85/0x0f cancel and retry once (a busy chip recovered this way in test 3). */
static gboolean
capture_start (FpiDeviceBcm5834 *self, GError **error)
{
  FpDevice *dev = FP_DEVICE (self);

  for (gint attempt = 0; attempt < 2; attempt++)
    {
      GByteArray *blob = g_byte_array_new ();
      CvResponse r;
      guint32 status;

      put_param_u32 (blob, self->session);
      put_param_u32 (blob, ENROLL_COUNT);
      put_param_u32 (blob, FP_CAP_CONTROL);
      if (!cv_transact (dev, build_packet (CMD_FP_CAPTURE_START, blob, self->session,
                                           FLAG_COMPLETION), &r, error))
        return FALSE;

      status = r.status;
      if ((status == CV_SUCCESS || status == CV_SUCCESS_SUBMISSION) &&
          r.n_params >= 1 && r.p[0].len == CV_NONCE_LEN)
        memcpy (self->capture_id, r.p[0].data, CV_NONCE_LEN);
      cv_response_clear (&r);

      if (status == CV_SUCCESS || status == CV_SUCCESS_SUBMISSION)
        return TRUE;
      if (attempt == 0 && (status == CV_FP_DEVICE_BUSY || status == CV_PARAM_BLOB_AUTH_FAIL))
        {
          fp_dbg ("capture start: status 0x%x, cancel and retry", status);
          capture_cancel (dev);
          continue;
        }
      g_propagate_error (error, cv_status_error ("capture start", status));
      return FALSE;
    }
  g_assert_not_reached ();
}

/* ---- Print data --------------------------------------------------------------------- */

static void
print_set_handle (FpPrint *print, guint32 handle)
{
  g_autofree gchar *descr = g_strdup_printf ("BCM5834 template 0x%08x", handle);

  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);
  g_object_set (print, "fpi-data", g_variant_new ("(u)", handle), NULL);
  if (!fp_print_get_description (print))
    fp_print_set_description (print, descr);
}

static gboolean
print_get_handle (FpPrint *print, guint32 *handle)
{
  g_autoptr(GVariant) data = NULL;

  g_object_get (print, "fpi-data", &data, NULL);
  if (!data || !g_variant_check_format_string (data, "(u)", FALSE))
    return FALSE;
  g_variant_get (data, "(u)", handle);
  return TRUE;
}

/* ---- Waiting for a finger (async) --------------------------------------------------- */

typedef void (*FingerCallback) (FpiDeviceBcm5834 *self);

static void wait_finger (FpiDeviceBcm5834 *self, FingerCallback cb);

static void action_fail (FpiDeviceBcm5834 *self, GError *error);

static void
wait_finger_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpiDeviceBcm5834 *self = FPI_DEVICE_BCM5834 (dev);
  FingerCallback cb = (FingerCallback) user_data;

  if (error)
    {
      /* cancelled by the caller (fprintd stops verify) or a USB error */
      action_fail (self, error);
      return;
    }
  if (transfer->actual_length >= 1 && transfer->buffer[0] == 3)
    {
      fpi_device_report_finger_status (dev, FP_FINGER_STATUS_PRESENT);
      cb (self);
      return;
    }
  fp_dbg ("unexpected interrupt note type %u while waiting for a finger",
          transfer->actual_length >= 1 ? transfer->buffer[0] : 0xff);
  wait_finger (self, cb);
}

static void
wait_finger (FpiDeviceBcm5834 *self, FingerCallback cb)
{
  FpDevice *dev = FP_DEVICE (self);
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);

  fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NEEDED);
  fpi_usb_transfer_fill_interrupt (transfer, EP_INT, INT_LEN);
  fpi_usb_transfer_submit (transfer, 0, fpi_device_get_cancellable (dev),
                           wait_finger_cb, (gpointer) cb);
}

/* Starts a scan and calls cb once the chip reports a finger. */
static void
scan (FpiDeviceBcm5834 *self, FingerCallback cb)
{
  GError *error = NULL;

  if (!capture_start (self, &error))
    {
      action_fail (self, error);
      return;
    }
  wait_finger (self, cb);
}

/* ---- Completing actions ------------------------------------------------------------- */

static void
action_fail (FpiDeviceBcm5834 *self, GError *error)
{
  FpDevice *dev = FP_DEVICE (self);

  capture_cancel (dev);
  fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NONE);

  switch (fpi_device_get_current_action (dev))
    {
    case FPI_DEVICE_ACTION_ENROLL:
      if (self->enroll_started)
        cv_simple (dev, CMD_FP_DISCARD_ENROLL);
      self->enroll_started = FALSE;
      fpi_device_enroll_complete (dev, NULL, error);
      break;

    case FPI_DEVICE_ACTION_VERIFY:
      /* libfprint rejects a retry error in *_complete: it must go through *_report and the
       * action then completes without an error. */
      if (error != NULL && error->domain == FP_DEVICE_RETRY)
        {
          fpi_device_verify_report (dev, FPI_MATCH_ERROR, NULL, error);
          fpi_device_verify_complete (dev, NULL);
        }
      else
        fpi_device_verify_complete (dev, error);
      break;

    case FPI_DEVICE_ACTION_IDENTIFY:
      if (error != NULL && error->domain == FP_DEVICE_RETRY)
        {
          fpi_device_identify_report (dev, NULL, NULL, error);
          fpi_device_identify_complete (dev, NULL);
        }
      else
        fpi_device_identify_complete (dev, error);
      break;

    default:
      fpi_device_action_error (dev, error);
    }
}

/* ---- open / close ------------------------------------------------------------------- */

static void
dev_open (FpDevice *dev)
{
  FpiDeviceBcm5834 *self = FPI_DEVICE_BCM5834 (dev);
  GByteArray *blob;
  CvResponse r;
  GError *error = NULL;

  if (!g_usb_device_claim_interface (fpi_device_get_usb_device (dev), BCM_INTERFACE, 0, &error))
    {
      fpi_device_open_complete (dev, error);
      return;
    }
  self->claimed = TRUE;

  /* A previous user may have left a capture running; clear it (harmless if idle). */
  capture_cancel (dev);

  blob = g_byte_array_new ();
  put_param_u32 (blob, OPEN_OPTIONS);
  put_param (blob, P_LENVAL_STRUC, (const guint8 *) APP_ID, strlen (APP_ID));
  put_param (blob, P_LENVAL_STRUC, (const guint8 *) USER_ID, strlen (USER_ID));
  put_param (blob, P_LENVAL_STRUC, NULL, 0);
  if (!cv_transact (dev, build_packet (CMD_OPEN, blob, 0, 0), &r, &error))
    goto fail;

  if (r.status != CV_SUCCESS || r.n_params < 1 || r.p[0].len != 4)
    {
      error = cv_status_error ("open session", r.status);
      cv_response_clear (&r);
      goto fail;
    }
  self->session = get_u32 (r.p[0].data);
  cv_response_clear (&r);
  fp_dbg ("session 0x%08x", self->session);
  fpi_device_open_complete (dev, NULL);
  return;

fail:
  g_usb_device_release_interface (fpi_device_get_usb_device (dev), BCM_INTERFACE, 0, NULL);
  self->claimed = FALSE;
  fpi_device_open_complete (dev, error);
}

static void
dev_close (FpDevice *dev)
{
  FpiDeviceBcm5834 *self = FPI_DEVICE_BCM5834 (dev);
  GError *error = NULL;

  capture_cancel (dev);
  if (self->session)
    {
      GByteArray *blob = g_byte_array_new ();
      CvResponse r;
      g_autoptr(GError) close_error = NULL;

      put_param_u32 (blob, self->session);
      if (cv_transact (dev, build_packet (CMD_CLOSE, blob, self->session, 0), &r, &close_error))
        cv_response_clear (&r);
      else
        fp_warn ("close session: %s", close_error->message);
      self->session = 0;
    }
  if (self->claimed)
    g_usb_device_release_interface (fpi_device_get_usb_device (dev), BCM_INTERFACE, 0, &error);
  self->claimed = FALSE;
  fpi_device_close_complete (dev, error);
}

/* ---- enroll ------------------------------------------------------------------------- */

static void enroll_scanned (FpiDeviceBcm5834 *self);

static void
enroll_commit (FpiDeviceBcm5834 *self)
{
  FpDevice *dev = FP_DEVICE (self);
  GByteArray *blob = g_byte_array_new ();
  FpPrint *print = NULL;
  CvResponse r;
  GError *error = NULL;
  guint32 handle;

  put_param_u32 (blob, self->session);
  put_param (blob, P_STRUC, self->enroll_id, CV_NONCE_LEN);
  put_param (blob, P_LENVAL_PAIR, commit_attrs, sizeof commit_attrs);
  put_param (blob, P_LENVAL_PAIR, auth_list, sizeof auth_list);
  put_param (blob, P_INOUT, NULL, 0);
  if (!cv_transact (dev, build_packet (CMD_FP_COMMIT_ENROLL, blob, self->session, 0),
                    &r, &error))
    {
      action_fail (self, error);
      return;
    }
  if ((r.status != CV_SUCCESS && r.status != CV_INVALID_OUTPUT_PARAMETER_LEN) ||
      r.n_params < 1 || r.p[r.n_params - 1].len != 4)
    {
      error = cv_status_error ("commit enrollment", r.status);
      cv_response_clear (&r);
      action_fail (self, error);
      return;
    }
  handle = get_u32 (r.p[r.n_params - 1].data);
  cv_response_clear (&r);
  self->enroll_started = FALSE;   /* committed: nothing to discard any more */
  fp_info ("enrolled template 0x%08x after %d scans", handle, self->enroll_scans);

  capture_cancel (dev);
  fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NONE);
  fpi_device_get_enroll_data (dev, &print);
  print_set_handle (print, handle);
  while (self->enroll_stage < NR_ENROLL_STAGES)
    fpi_device_enroll_progress (dev, ++self->enroll_stage, print, NULL);
  fpi_device_enroll_complete (dev, g_object_ref (print), NULL);
}

static void
enroll_scanned (FpiDeviceBcm5834 *self)
{
  FpDevice *dev = FP_DEVICE (self);
  GByteArray *blob = g_byte_array_new ();
  CvResponse r;
  GError *error = NULL;
  guint32 status;
  gboolean complete;

  self->enroll_scans++;
  put_param_u32 (blob, self->session);
  put_param (blob, P_STRUC, self->capture_id, CV_NONCE_LEN);
  put_param (blob, P_LENVAL_PAIR, NULL, 0);
  if (!cv_transact (dev, build_packet (CMD_FP_UPDATE_ENROLL, blob, self->session, 0),
                    &r, &error))
    {
      action_fail (self, error);
      return;
    }
  status = r.status;

  if (status == CV_FP_MATCH_GENERAL_ERROR)
    {
      /* The scan could not be merged with the earlier ones. Seen with a single finger
       * (test 14) as well as with mixed fingers (test 12).
       * First try: just scan again in the same enrollment. Twice in a row: restart it. */
      cv_response_clear (&r);
      self->merge_errors++;
      if (self->merge_errors >= 2)
        {
          guint32 st;

          if (self->enroll_restarts >= MAX_ENROLL_RESTARTS)
            {
              action_fail (self, cv_status_error ("update enrollment", status));
              return;
            }
          self->enroll_restarts++;
          self->merge_errors = 0;
          fp_info ("scans could not be merged twice; restarting enrollment (%d/%d)",
                   self->enroll_restarts, MAX_ENROLL_RESTARTS);
          capture_cancel (dev);
          cv_simple (dev, CMD_FP_DISCARD_ENROLL);
          self->enroll_started = FALSE;
          st = cv_simple (dev, CMD_ENROLLMENT_STARTED);
          if (st != CV_SUCCESS)
            {
              action_fail (self, cv_status_error ("restart enrollment", st));
              return;
            }
          self->enroll_started = TRUE;
        }
      else
        {
          fp_info ("scan could not be merged (0x59); asking for another scan");
        }
      fpi_device_enroll_progress (dev, self->enroll_stage, NULL,
                                  fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
    }
  else if (is_rescan_status (status))
    {
      cv_response_clear (&r);
      fpi_device_enroll_progress (dev, self->enroll_stage, NULL, rescan_error (status));
    }
  else if (status != CV_SUCCESS || r.n_params < 2 || r.p[0].len < 1 ||
           r.p[1].len != CV_NONCE_LEN)
    {
      cv_response_clear (&r);
      action_fail (self, cv_status_error ("update enrollment", status));
      return;
    }
  else
    {
      /* enrollmentComplete is one byte: only byte 0 is written (test 9) */
      self->merge_errors = 0;
      complete = r.p[0].data[0] != 0;
      memcpy (self->enroll_id, r.p[1].data, CV_NONCE_LEN);
      cv_response_clear (&r);
      if (complete)
        {
          enroll_commit (self);
          return;
        }
      if (self->enroll_stage < NR_ENROLL_STAGES - 1)
        fpi_device_enroll_progress (dev, ++self->enroll_stage, NULL, NULL);
    }

  if (self->enroll_scans >= MAX_ENROLL_SCANS)
    {
      action_fail (self, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                   "enrollment not complete after %d scans",
                                                   self->enroll_scans));
      return;
    }
  fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NONE);
  scan (self, enroll_scanned);
}

static void
dev_enroll (FpDevice *dev)
{
  FpiDeviceBcm5834 *self = FPI_DEVICE_BCM5834 (dev);
  guint32 status;

  self->enroll_scans = 0;
  self->enroll_stage = 0;
  self->merge_errors = 0;
  self->enroll_restarts = 0;
  status = cv_simple (dev, CMD_ENROLLMENT_STARTED);
  if (status != CV_SUCCESS)
    {
      fpi_device_enroll_complete (dev, NULL, cv_status_error ("start enrollment", status));
      return;
    }
  self->enroll_started = TRUE;
  scan (self, enroll_scanned);
}

/* ---- verify / identify -------------------------------------------------------------- */

/* IDENTIFY against handles. On success sets *matched and *found_handle. */
static gboolean
identify_handles (FpiDeviceBcm5834 *self, GArray *handles, gboolean *matched,
                  guint32 *found_handle, GError **error)
{
  FpDevice *dev = FP_DEVICE (self);
  GByteArray *blob = g_byte_array_new ();
  CvResponse r;
  guint32 status;

  put_param_u32 (blob, self->session);
  put_param_u32 (blob, FP_CONTROL);
  put_param_u32 (blob, FAR_VALUE);
  put_param_u32 (blob, 0);                       /* featureSetHandle: last scan */
  {
    GByteArray *list = g_byte_array_new ();

    for (guint i = 0; i < handles->len; i++)
      put_u32 (list, g_array_index (handles, guint32, i));
    put_param (blob, P_LENVAL_PAIR, list->data, list->len);
    g_byte_array_unref (list);
  }
  if (!cv_transact (dev, build_packet (CMD_FP_IDENTIFY, blob, self->session, FLAG_COMPLETION),
                    &r, error))
    return FALSE;

  status = r.status;
  if (is_rescan_status (status))
    {
      cv_response_clear (&r);
      g_propagate_error (error, rescan_error (status));
      return FALSE;
    }
  if (status != CV_SUCCESS || r.n_params < 2 || r.p[0].len != 4 || r.p[1].len != 4)
    {
      cv_response_clear (&r);
      g_propagate_error (error, cv_status_error ("identify", status));
      return FALSE;
    }
  /* no match is CV_SUCCESS with fpResult 0 and handle 0 (test 13) */
  *matched = get_u32 (r.p[0].data) == FP_MATCH;
  *found_handle = get_u32 (r.p[1].data);
  cv_response_clear (&r);
  return TRUE;
}

static void
match_scanned (FpiDeviceBcm5834 *self)
{
  FpDevice *dev = FP_DEVICE (self);
  g_autoptr(GArray) handles = g_array_new (FALSE, FALSE, sizeof (guint32));
  g_autoptr(GPtrArray) prints = NULL;
  FpiDeviceAction action = fpi_device_get_current_action (dev);
  GError *error = NULL;
  gboolean matched = FALSE;
  guint32 found = 0;

  if (action == FPI_DEVICE_ACTION_VERIFY)
    {
      FpPrint *print = NULL;

      fpi_device_get_verify_data (dev, &print);
      prints = g_ptr_array_new_with_free_func (g_object_unref);
      g_ptr_array_add (prints, g_object_ref (print));
    }
  else
    {
      GPtrArray *gallery = NULL;

      fpi_device_get_identify_data (dev, &gallery);
      prints = g_ptr_array_ref (gallery);
    }

  for (guint i = 0; i < prints->len; i++)
    {
      guint32 h;

      if (print_get_handle (g_ptr_array_index (prints, i), &h))
        g_array_append_val (handles, h);
    }
  /* The chip rejects an empty list with 0x47 (test 6). With nothing to compare against the
   * answer is simply "no match" (fprintd identifies against an empty gallery before the
   * first enrollment). */
  if (handles->len > 0 && !identify_handles (self, handles, &matched, &found, &error))
    {
      action_fail (self, error);
      return;
    }
  fp_dbg ("identify: match=%d handle=0x%08x", matched, found);
  capture_cancel (dev);
  fpi_device_report_finger_status (dev, FP_FINGER_STATUS_NONE);

  if (action == FPI_DEVICE_ACTION_VERIFY)
    {
      fpi_device_verify_report (dev, matched ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL, NULL, NULL);
      fpi_device_verify_complete (dev, NULL);
    }
  else
    {
      FpPrint *match = NULL;

      for (guint i = 0; matched && i < prints->len; i++)
        {
          guint32 h;

          if (print_get_handle (g_ptr_array_index (prints, i), &h) && h == found)
            {
              match = g_ptr_array_index (prints, i);
              break;
            }
        }
      fpi_device_identify_report (dev, match, NULL, NULL);
      fpi_device_identify_complete (dev, NULL);
    }
}

static void
dev_verify_identify (FpDevice *dev)
{
  scan (FPI_DEVICE_BCM5834 (dev), match_scanned);
}

/* ---- storage: list / delete --------------------------------------------------------- */

static void
dev_list (FpDevice *dev)
{
  FpiDeviceBcm5834 *self = FPI_DEVICE_BCM5834 (dev);
  GByteArray *blob = g_byte_array_new ();
  g_autoptr(GPtrArray) prints = g_ptr_array_new_with_free_func (g_object_unref);
  guint8 type[2] = { CV_TYPE_FP, 0 };
  CvResponse r;
  GError *error = NULL;

  put_param_u32 (blob, self->session);
  put_param (blob, P_STRUC, type, sizeof type);
  put_u32 (blob, P_INOUT);                      /* INOUT buffer, no data sent */
  put_u32 (blob, ENUM_BUF_LEN);
  if (!cv_transact (dev, build_packet (CMD_ENUMERATE_OBJECTS, blob, self->session, 0),
                    &r, &error))
    {
      fpi_device_list_complete (dev, NULL, error);
      return;
    }
  if (r.status != CV_SUCCESS || r.n_params < 1)
    {
      error = cv_status_error ("enumerate templates", r.status);
      cv_response_clear (&r);
      fpi_device_list_complete (dev, NULL, error);
      return;
    }
  for (guint off = 0; off + 4 <= r.p[r.n_params - 1].len; off += 4)
    {
      /* fp_print_new() returns a floating reference: sink it, or the array and the caller
       * both think they own the same reference (crash in test 17). */
      FpPrint *print = g_object_ref_sink (fp_print_new (dev));

      print_set_handle (print, get_u32 (r.p[r.n_params - 1].data + off));
      g_ptr_array_add (prints, print);
    }
  cv_response_clear (&r);
  fpi_device_list_complete (dev, g_steal_pointer (&prints), NULL);
}

static void
dev_delete (FpDevice *dev)
{
  FpiDeviceBcm5834 *self = FPI_DEVICE_BCM5834 (dev);
  GByteArray *blob;
  FpPrint *print = NULL;
  CvResponse r;
  GError *error = NULL;
  guint32 handle;

  fpi_device_get_delete_data (dev, &print);
  if (!print_get_handle (print, &handle))
    {
      fpi_device_delete_complete (dev, fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_INVALID,
                                                                 "print has no BCM5834 handle"));
      return;
    }
  blob = g_byte_array_new ();
  put_param_u32 (blob, self->session);
  put_param_u32 (blob, handle);
  put_param (blob, P_LENVAL_PAIR, auth_list, sizeof auth_list);
  if (!cv_transact (dev, build_packet (CMD_DELETE_OBJECT, blob, self->session, FLAG_COMPLETION),
                    &r, &error))
    {
      fpi_device_delete_complete (dev, error);
      return;
    }
  if (r.status != CV_SUCCESS)
    error = cv_status_error ("delete template", r.status);
  else
    fp_info ("deleted template 0x%08x", handle);
  cv_response_clear (&r);
  fpi_device_delete_complete (dev, error);
}

/* ---- GObject boilerplate ------------------------------------------------------------ */

static const FpIdEntry id_table[] = {
  { .vid = 0x0a5c, .pid = 0x5834 },
  { .vid = 0, .pid = 0 },
};

static void
fpi_device_bcm5834_init (FpiDeviceBcm5834 *self)
{
}

static void
fpi_device_bcm5834_class_init (FpiDeviceBcm5834Class *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id = "bcm5834";
  dev_class->full_name = "Broadcom 5880 ControlVault (0a5c:5834)";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = NR_ENROLL_STAGES;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;

  dev_class->open = dev_open;
  dev_class->close = dev_close;
  dev_class->enroll = dev_enroll;
  dev_class->verify = dev_verify_identify;
  dev_class->identify = dev_verify_identify;
  dev_class->list = dev_list;
  dev_class->delete = dev_delete;

  fpi_device_class_auto_initialize_features (dev_class);
}

/* TOD entry point, looked up by libfprint's tod-shared-loader. */
G_MODULE_EXPORT GType
fpi_tod_shared_driver_get_type (void)
{
  return fpi_device_bcm5834_get_type ();
}
