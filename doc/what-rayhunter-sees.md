# What Rayhunter Sees

Rayhunter is useful because of what it detects. It is safe to rely on only if
you also know what it *cannot* detect. This page is the second half.

Read this before you treat a green screen as an all-clear.

## Rayhunter watches its own modem, not your phone

Rayhunter reports what **its** modem saw, on **its** SIM, with **its** carrier
and band set. It is a second phone sitting next to yours, not a sensor attached
to yours.

That means a cell site simulator can target your phone and leave Rayhunter
untouched, if:

- your phone is on a different carrier,
- your phone supports bands the Rayhunter device does not,
- the simulator targets a specific IMSI or IMEI and ignores everything else,
- your phone attaches to a cell the Rayhunter device never sees.

A warning from Rayhunter is strong evidence that something happened near you.
The absence of a warning is much weaker evidence that nothing did.

## Every supported device is LTE-only

The supported devices are the Orbic RC400L, TP-Link M7350 and M7310, T-Mobile
TMOHS1, Wingtech CT2MHS01, UZ801, Moxee, and the PinePhone's Quectel EG25-G.
All of them are LTE modems.

All eight analyzers operate on LTE RRC and EPS NAS messages. **A phone attached
to 5G standalone is entirely outside Rayhunter's vision.** Rayhunter will show
no warnings for a 5G SA attach, not because it checked and found nothing, but
because it never looked.

The diag log mask does subscribe to `LOG_NR_RRC_OTA_MSG_LOG_C` (0xb821), but no
supported hardware emits it and nothing converts or analyzes it. If any such
frames ever arrive, the system stats table reports them under **"Captured, not
analyzed"** — a number there means exactly what it says.

## The web interface is unauthenticated until you configure it

By default the daemon listens on all interfaces with no password. Anyone who
can reach it can download every capture — including subscriber identifiers and,
with GPS enabled, a location trail — and can rewrite your configuration or
delete your recordings.

Set both `auth_username` and `auth_password` in your configuration to require
HTTP Basic auth. See [Configuration](./configuration.md).

This matters more if you enable WiFi client mode, which puts the interface on
whatever network you join.

## Captures are stored in plaintext by default

Recordings sit on the device unencrypted until you set `encrypt_to`. A device
that is seized, borrowed, or lost hands over everything it still holds.

Two options, which combine:

- `max_age_days` and `max_total_mb` bound how much history exists at any moment.
- `encrypt_to` encrypts each finished recording to an age public key. The
  device holds no private key and cannot decrypt its own captures.

### Deletion on flash is best-effort

Rayhunter overwrites a file with zeros before unlinking it. On the flash storage
these devices use, that is **not** a secure erase: wear-leveling means the
controller may write the zeros somewhere else entirely and leave the original
blocks intact and recoverable.

Do not treat deletion as destruction. If it matters that a capture never be
recoverable, the answer is `encrypt_to` — do not write the plaintext in the
first place.

## Timestamps are only as trustworthy as the clock

These devices have no real-time clock. Unless you have synced it, the device
clock comes from the cellular network — which is to say, potentially from the
same party a capture is meant to document.

Recordings made without a synced clock are marked **unverified** in the
recordings table. Use the clock sync control in the web interface to set the
offset; it is persisted and survives reboots. Recordings made afterward are
marked as manually set.
