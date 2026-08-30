# PX4-Autopilot MAVLink FTP: Heap Out-of-Bounds Read via Resend Path (Information Disclosure)

| | |
|---|---|
| **Affected project** | [PX4-Autopilot](https://github.com/PX4/PX4-Autopilot) |
| **Affected version** | master @ `7ff136a02086864b3c944a095f30b1830bf24e9c` (verified); code path is old and platform-independent |
| **Affected component** | `src/modules/mavlink/mavlink_ftp.cpp` / `mavlink_ftp.h` |
| **Issue** | [PX4/PX4-Autopilot#28347](https://github.com/PX4/PX4-Autopilot/issues/28347) |
| **Fix PR** | [PX4/PX4-Autopilot#28435](https://github.com/PX4/PX4-Autopilot/pull/28435) (by PX4 maintainer, `fixes #28347`) |
| **Class** | CWE-125 (Out-of-bounds Read) → information disclosure |
| **Reachability** | Default-on (FTP enabled by `mavlink start -x` / automatically on `/dev/ttyACM*`); unauthenticated MAVLink peer; 2 messages |
| **Status** | Confirmed by maintainer; fix in PR #28435 |

## Summary

`MavlinkFTP` caches the last reply in a **19-byte** buffer. When a MAVLink FTP client
resends a request with the previous sequence number, the server re-sends that cached
reply — but it does so by `reinterpret_cast`ing the 19-byte array to a full **254-byte**
`mavlink_file_transfer_protocol_t` and serializing the whole struct. The serializer reads
~235 bytes past the end of the buffer and transmits them to the peer: an unauthenticated
MAVLink client receives heap memory it should never see (adjacent `MavlinkFTP` /
`MavlinkReceiver` members — pointers and handles, useful for ASLR defeat).

## Background

To save RAM, `MavlinkFTP` does not cache full replies. The cache is declared as
(`mavlink_ftp.h:206`):

```cpp
uint8_t _last_reply[MAVLINK_MSG_ID_FILE_TRANSFER_PROTOCOL_LEN   // 254
                    - FIELD_PAYLOAD_LEN                          // 251
                    + sizeof(PayloadHeader)                      //  12
                    + sizeof(uint32_t)] = {};                    //   4  => 19 bytes
```

i.e. only the non-payload head of the message. When a reply is produced
(`_reply`, mavlink_ftp.cpp:302-305), exactly 19 bytes are `memcpy`ed into it.

## Root Cause

The resend branch in `_process_request` (mavlink_ftp.cpp:142-155) wants to replay the
cached reply, so it casts the small buffer to the full message type and hands it to the
MAVLink serializer:

```cpp
mavlink_file_transfer_protocol_t *last_reply =
    reinterpret_cast<mavlink_file_transfer_protocol_t *>(_last_reply);   // 19B -> 254B view
...
mavlink_msg_file_transfer_protocol_send_struct(_mavlink.get_channel(), last_reply);
```

`..._send_struct` serializes `sizeof(mavlink_file_transfer_protocol_t)` = 254 bytes, so it
reads `254 - 19 = 235` bytes past the end of `_last_reply`. The write side stores 19
bytes; the read side consumes 254 — the two sides of the cache never agreed on a length.

Triggering it takes two messages from any MAVLink peer:
1. any FTP request whose reply is small (e.g. `ResetSessions` — `payload->size <= 4`
   fills only the cached tail), then
2. the *same request resent with the same seq*: `payload->seq_number + 1` equals the
   cached reply's seq (replies use `req_seq + 1`), which is the resend condition.

## Evidence

Self-contained PoC (starts a `px4_sitl_default` instance, acts as an unauthenticated UDP
peer on port 18570, sends request + resend, dumps the 235 bytes after the cached prefix):

```
[round 0] first reply seq=501 opcode=0x80 size=0 (19-byte reply now cached)
[round 0] resent reply: 235 bytes past the cached prefix, 7 non-zero bytes:
  0000: 00 00 00 00 00 00 00 00 00 00 00 00 70 0b 00 24 0c 78 00 ...
  0032: 00 00 00 00 00 00 00 00 00 00 00 00 ff ff 00 ...
[round 1] (after restarting the process)
  0000: ... 70 0b 00 b8 16 74 00 ... ff ff 00 ...

[+] VULNERABILITY REPRODUCED: the resent reply returns heap memory beyond the
    19-byte _last_reply buffer
```

The non-zero bytes beyond the cached prefix change **across process restarts**
(`24 0c 78` vs `b8 16 74`) — the signature of live heap pointers, i.e. leaked
ASLR-relevant data rather than static content.

The bytes come from whatever follows `_last_reply` in the `MavlinkFTP` object
(`_our_errno`, then `MavlinkReceiver` members: a `Mavlink&` reference, `orb_advert_t`
handles, heap pointers).

## Reproduction

```bash
make px4_sitl_default
python3 poc1_ftp_resend_oob_read.py /path/to/PX4-Autopilot/build/px4_sitl_default
```

Requirements: `pymavlink`. The script prints `[+] VULNERABILITY REPRODUCED ...` on success.
(PoC attached to issue #28347.)

## Impact

* **Boundary crossed**: network peer → flight-controller heap memory contents.
* Any MAVLink link participant (telemetry radio, USB, companion computer) can read a
  235-byte window of heap memory without authentication; FTP is enabled by default.
* Leaked heap pointers facilitate follow-up memory-corruption exploitation (ASLR defeat).

## Fix

The fix in PR #28435 copies the cached tail into a full, stack-allocated
`ftp_req` message before serialization (`memcpy(ftp_req, _last_reply, sizeof(_last_reply))`
then `send_struct(.., ftp_req)`), so only initialized bytes are transmitted — the correct
direction: make the read side use the same length as the write side.

## Timeline

| Date (UTC) | Event |
|---|---|
| 2026-08-22/23 | Found during an authorized multi-agent CodeQL audit (evidence-gated pipeline, independent verification); reproduced locally |
| 2026-08-23 05:19 | Issue [#28347](https://github.com/PX4/PX4-Autopilot/issues/28347) filed with PoC |
| 2026-08-28 | Third-party fix attempt [#28424](https://github.com/PX4/PX4-Autopilot/pull/28424) closed by maintainer |
| 2026-08-28 21:46 | Maintainer fix PR [#28435](https://github.com/PX4/PX4-Autopilot/pull/28435) opened (`fixes #28347`, with regression tests) |

## References

* Issue: https://github.com/PX4/PX4-Autopilot/issues/28347
* Fix PR: https://github.com/PX4/PX4-Autopilot/pull/28435
* PoC: `poc1_ftp_resend_oob_read.py` (attached to the issue)
