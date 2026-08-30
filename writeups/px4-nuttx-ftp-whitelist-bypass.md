# PX4-Autopilot (NuttX): MAVLink FTP Write-Protection Whitelist Bypass via Scratch-Buffer Decoupling

| | |
|---|---|
| **Affected project** | [PX4-Autopilot](https://github.com/PX4/PX4-Autopilot) |
| **Affected version** | master @ `7ff136a02086864b3c944a095f30b1830bf24e9c` (verified against the official `px4_fmu-v5_default` build) |
| **Affected component** | `src/modules/mavlink/mavlink_ftp.cpp` (NuttX branch) |
| **Platform** | **All NuttX boards** (real hardware); not reachable on POSIX/SITL (the check is `#ifdef __PX4_NUTTX` only) |
| **Issue** | [PX4/PX4-Autopilot#28349](https://github.com/PX4/PX4-Autopilot/issues/28349) |
| **Fix PR** | [PX4/PX4-Autopilot#28435](https://github.com/PX4/PX4-Autopilot/pull/28435) (by PX4 maintainer, `fixes #28349`) |
| **Class** | Improper authorization (write whitelist bypass) → arbitrary write to protected system paths |
| **Reachability** | Default-on FTP; unauthenticated MAVLink peer; 3 commands; deterministic |
| **Status** | Confirmed by maintainer; fix in PR #28435 |

## Summary

On NuttX, the MAVLink FTP server protects system paths with a write whitelist before
every `Write`: the path must live under `CONFIG_BOARD_ROOT_PATH` (`/fs/microsd`). But the
check reads `_work_buffer1` — a **scratch buffer filled by whichever FTP command last
constructed a path**, not the path bound to the file descriptor actually being written.
Since opening a file for writing performs *no* whitelist check, an unauthenticated peer
can open a protected path (e.g. the parameter storage `/fs/mtd_params`), then issue a
benign `List("/fs/microsd")` to overwrite the scratch buffer with a whitelisted path, then
`Write` — the check passes and data lands on the protected file descriptor.

## Background

The protection (`mavlink_ftp.cpp`, `_validatePathIsWritable`, NuttX branch):

```cpp
// Don't allow writes to system paths as they are in RAM
if (strncmp(path, CONFIG_BOARD_ROOT_PATH "/", 12) != 0 || strstr(path, "/../") != nullptr) {
    PX4_ERR("Disallowing write to %s", path);
    return false;
}
```

It is called from `_workWrite` (mavlink_ftp.cpp ~:630):

```cpp
if (!_validatePathIsWritable(_work_buffer1)) {
    return kErrFailFileProtected;
}
```

## Root Cause — three independently true facts

1. **The check inspects the wrong object.** `_work_buffer1` is a shared scratch buffer;
   `_constructPath` writes it on every path-bearing command (`_workList`, `_workOpen`,
   `Remove`, `Rename`, ...). Its content has no binding to `_session_info.fd` — the fd the
   `Write` actually targets. Code behind by 2 s of idle (`send()`) even `delete[]`s the
   buffer and later re-`new`s it uninitialized, so the check can also `strncmp` over
   uninitialized heap memory.
2. **Open performs no whitelist check.** `_workOpen` (mavlink_ftp.cpp ~:514) only calls
   `_validatePath` (which rejects `..` traversal). Combined with `PX4_ROOTFSDIR == ""`
   on NuttX (`platforms/common/include/px4_platform_common/defines.h`), `OpenFileWO`
   accepts **any absolute path** — e.g. `/fs/mtd_params` (parameter storage) — and returns
   a writable fd.
3. **`List` is a legal pollution primitive.** `_workList` (mavlink_ftp.cpp ~:352) runs
   `_constructPath(_work_buffer1, ...)` on attacker-chosen input and does not touch the
   FTP session, so the writable fd stays open while the buffer is repointed at a
   whitelisted prefix.

### Attack sequence (deterministic — no heap grooming required)

```
1. OpenFileWO("/fs/mtd_params")   -> writable fd, session N   (no whitelist at open)
2. List("/fs/microsd")            -> _work_buffer1 := "/fs/microsd/..." (pollution)
3. WriteFile(session N, data)     -> whitelist reads buffer1, strncmp(...,12) passes,
                                     data is written to the /fs/mtd_params fd
4. OpenFileRO + ReadFile          -> verify the marker landed on the protected path
```

## Evidence

No FMU hardware was available, so the chain was verified against the **official
`px4_fmu-v5_default` firmware build** (same commit, unmodified toolchain):

| # | Fact | Evidence |
|---|---|---|
| E1 | The whitelist is compiled in | `_validatePathIsWritable` disassembly: `strncmp` with a 12-byte literal + `strstr("/../")` |
| E2 | `_workWrite` checks the scratch buffer, then writes the fd | Disassembly: first action `ldr r1, [r0, #28]` (`_work_buffer1`) → `bl _validatePathIsWritable`; write path uses `_session_info.fd` |
| E3 | Open performs no whitelist check | `_workOpen` disassembly contains **zero** calls to `_validatePathIsWritable` |
| E4 | Whitelist value & empty FTP root | `px4_boardconfig.h`: `CONFIG_BOARD_ROOT_PATH "/fs/microsd"`; `PX4_ROOTFSDIR ""` on NuttX |

The disassembly of `_workWrite`'s head makes the decoupling visible at the instruction
level — two unrelated data sources for the decision and the effect:

```
ldr  r1, [r0, #28]              ; r1 = this->_work_buffer1 (scratch)
bl   _validatePathIsWritable    ; decision
...
ldr  r0, [r6, #0]               ; r0 = _session_info.fd (target)
bl   lseek / write              ; effect
```

## Reproduction

On any NuttX board with default FTP:

```bash
python3 poc3_ftp_write_whitelist_bypass_hw.py --device /dev/ttyACM0 --baud 57600
# or over UDP telemetry: --udp <ip>:<port>
```

Expected output (PoC attached to the issue):

```
[+] step 1: OpenFileWO("/fs/mtd_params") accepted (open path has NO whitelist check)
[+] step 2: List("/fs/microsd") done — _work_buffer1 now holds the whitelisted prefix
[+] step 3: Write(11B marker) ACCEPTED — whitelist check bypassed
[+] step 4: read-back shows the marker inside the system path — REPRODUCED
```

## Impact

* **Boundary crossed**: the whitelist the project explicitly documents
  ("Don't allow writes to system paths") is bypassed by an *unauthenticated* MAVLink peer
  (telemetry radio / USB; FTP default-on) with three commands.
* Write targets include the parameter storage (`/fs/mtd_params`) — persistent,
  reboot-surviving modification of flight-controller configuration (arming policy,
  failsafes, gains) — and any other NuttX path outside `/fs/microsd`.

## Fix

The fix in PR #28435 reworks FTP session handling (`_session_open`/`_close_session`) so
the write decision is bound to the session's open state instead of the shared scratch
buffer — the correct direction: validate the path that the fd was opened with, not the
path the previous command happened to construct.

## Timeline

| Date (UTC) | Event |
|---|---|
| 2026-08-22/23 | Found during an authorized multi-agent audit; verified via firmware build + disassembly (SITL cannot run the NuttX branch) |
| 2026-08-23 05:19 | Issue [#28349](https://github.com/PX4/PX4-Autopilot/issues/28349) filed with hardware PoC |
| 2026-08-28 21:46 | Maintainer fix PR [#28435](https://github.com/PX4/PX4-Autopilot/pull/28435) opened (`fixes #28349`; PR text acknowledges the scratch-buffer overwrite) |

## References

* Issue: https://github.com/PX4/PX4-Autopilot/issues/28349
* Fix PR: https://github.com/PX4/PX4-Autopilot/pull/28435
* PoC: `poc3_ftp_write_whitelist_bypass_hw.py` (attached to the issue)
