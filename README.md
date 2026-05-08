# esp-p4-bootstat

Boot-status diagnostic record on a dedicated 4 KB ESP32-P4 flash
partition. Pure Rust, `no_std`, host-testable encode/decode/scan plus
ROM-flash helpers (read / erase / write) on `riscv32`. Sister crate to
[`esp-p4-ota`](https://github.com/babasha/esp-p4-ota),
[`esp-p4-boot-history`](https://github.com/babasha/esp-p4-boot-history),
and [`esp-p4-crashdump`](https://github.com/babasha/esp-p4-crashdump);
shares their CRC32 routine and on-flash framing conventions.

> **Status (2026-05-06):** library + state machine green, 32 host tests
> pass (including a cross-language byte-vector check against
> `tools/bootstat-gen.py`). Hardware integration into the
> mini-bootloader is the next step.

## What it stores

A single record carries everything a remote diagnostic consumer needs
to answer "is this device crashing?" without cooperation from the
running app:

```
seq                — monotonic counter for ordering records within the sector
boot_count         — total boots since manufacture (saturating u32)
crash_count        — boots ending with a "bad" reset reason
uptime_hours       — accumulated lifetime hours-running (saturating u32)
last_uptime_secs   — uptime of the run that just ended
last_panic_pc      — captured PC at last panic (0 if N/A)
last_reason        — normalized ResetReason (PowerOn / Brownout / Watchdog / …)
last_reason_raw    — raw chip-specific register byte (kept for future remap)
```

A "crash" is **confirmed** non-clean shutdown: `Brownout |
WatchdogTimer | PanicReset | Intrusion`. Clean exits (`PowerOn`,
`ExternalReset`, `SoftwareReset`, `DeepSleepWake`, `JtagReset`) and
the catch-all `Unknown` ("no info / register read failed") do **not**
bump `crash_count`. Counting `Unknown` as a crash would inflate the
metric on every cold boot where the bootloader has no reset-cause
register access — better to under-report than to make the number
meaningless.

## Why an append-log

NOR-flash sector erase is rated for ~100 k cycles. Boot status is hot
— written every boot and again every hour from the app to advance
`uptime_hours`. Single-sector overwrite would wear out the partition
in months on a chatty device.

Inside one 4 KB sector we lay out 64 fixed-size 64-byte records.
A new write programs the next free (`0xFF`-filled) slot — no erase
needed, NOR-flash bit-clearing handles it. Only when all 64 slots are
used do we erase the whole sector and re-program slot 0:

```
┌── 4 KB sector ─────────────────────────┐
│ slot 0:  [hdr|payload|crc]   used      │
│ slot 1:  [hdr|payload|crc]   used      │
│ slot 2:  [hdr|payload|crc]   used      │
│ slot 3:  0xFF... 0xFF        free  ←── │  next append lands here
│  ...                                   │
│ slot 63: 0xFF...             free      │
└────────────────────────────────────────┘
  reader: scan all 64, pick max(seq) with valid CRC
  full   ⇒ erase sector + write slot 0
```

That stretches one sector to ~64 × 100 k = 6.4 M writes, comfortable
for any realistic deployment. Power-loss mid-write costs at most one
slot; the next-newest valid record is still picked, and the next boot
fills in a fresh slot.

## Format on flash (one record, 64 bytes)

```
0x00  4   magic              = b"BSTA"
0x04  1   version            = 1
0x05  1   reserved           = 0
0x06  2   payload_len        = LE u16 = 52
0x08  4   seq                LE u32 monotonic
0x0C  4   boot_count         LE u32 saturating
0x10  4   crash_count        LE u32 saturating
0x14  4   uptime_hours       LE u32 saturating
0x18  4   last_uptime_secs   LE u32
0x1C  4   last_panic_pc      LE u32
0x20  1   last_reason        u8 (ResetReason discriminant)
0x21  1   last_reason_raw    u8 (chip-specific register byte)
0x22  2   reserved           zeros
0x24  24  reserved           zeros (room for v2 fields)
0x3C  4   crc32              LE u32 over [0x00..0x3C]
```

CRC32 is the IEEE 802.3 / zlib polynomial (`0xEDB88320`, reflected,
init `0xFFFFFFFF`, final XOR `0xFFFFFFFF`) — same routine and check
vector as `esp-p4-ota` and the other sister persistence crates, so a
single host script can checksum any of the blob types. The check is verified by
`crc32_matches_zlib_check_value` (`b"123456789"` → `0xCBF43926`).

## Partition layout

The canonical placement is one 4 KB sector. The example partition CSV
in `esp-p4-mini-bootloader/example-partitions.csv` reserves the slot
at offset `0x13000`, sharing the 64 KB stretch between `otadata` and
`ota_0` with the `crashdump` and `bootlog` partitions used by other
diagnostics crates. Pick any 4 KB sector that fits your layout — the
crate doesn't bake the offset in, the caller passes it to
`load_latest_or_fresh` / `append_record`.

## Bootloader integration

The mini-bootloader is the one place that sees *every* boot, including
ones that crash before the app runs a single instruction — that's why
the **bootloader** is the authoritative writer of the boot record, and
the app only ever updates the running-uptime counter.

```rust
use p4_bootstat::{ResetReason, BootStatus};

const BOOTSTAT_OFFSET: u32 = 0x13000;

// In the mini-bootloader's main, before jumping to the app:
//
// 1. Read the chip's reset-cause register. The exact MMIO address
//    lives in HP_SYS_CLKRST (`hp_sys_clkrst_hpcore0_reset_cause`);
//    cross-check against the IDF v5.3 SVD before relying on a hard-
//    coded constant.
let raw: u8 = unsafe { read_p4_reset_cause_register() };
let reason = ResetReason::from_p4_register(raw);

// 2. Load the previous record (or fresh if blank/all-corrupt).
//    SAFETY: single-hart, MSPI flash bus is up post-ROM-handoff.
let prev = unsafe { p4_bootstat::load_latest_or_fresh(BOOTSTAT_OFFSET) };

// 3. Compute the next state. `prev_uptime_seconds` comes from a
//    field the app stamps at every uptime tick (see App integration);
//    pass 0 if the previous run never reached one tick.
let next = prev.record_boot(reason, raw, prev.last_uptime_seconds);

// 4. Append the new record. SAFETY: 0x13000 is sector-aligned;
//    single-hart at boot.
unsafe { p4_bootstat::append_record(BOOTSTAT_OFFSET, &next).ok() };

// 5. Continue with the OTA-slot decision and segment load.
```

`record_boot` is pure — no I/O — so the same call works for the app
fallback path on a board that has no bootloader integration yet.

## App integration

The app's job is twofold: (a) advance the lifetime uptime counter, and
(b) optionally stash a panic PC before triggering reset.

```rust
use p4_bootstat::BootStatus;

const BOOTSTAT_OFFSET: u32 = 0x13000;

// Called from a supervisor task once an hour. If you call more
// frequently, pass `delta_hours = 0` for the in-between updates so
// only `last_uptime_seconds` advances and the hour counter doesn't
// over-bump.
fn hourly_uptime_tick(uptime_seconds: u32, hours_since_last_call: u32) {
    let prev = unsafe { p4_bootstat::load_latest_or_fresh(BOOTSTAT_OFFSET) };
    let next = prev.update_uptime(uptime_seconds, hours_since_last_call);
    let _ = unsafe { p4_bootstat::append_record(BOOTSTAT_OFFSET, &next) };
}

// In the panic handler, just before triggering the soft-reset:
fn on_panic(pc_at_panic: u32) -> ! {
    if let Ok(prev) = (|| -> Result<_, ()> { Ok(unsafe {
        p4_bootstat::load_latest_or_fresh(BOOTSTAT_OFFSET)
    }) })() {
        let next = prev.record_panic_pc(pc_at_panic);
        let _ = unsafe { p4_bootstat::append_record(BOOTSTAT_OFFSET, &next) };
    }
    // Trigger the chip reset; bootloader will pick up the next reset
    // cause + the panic PC we just recorded.
    unsafe { trigger_software_reset() }
}
```

A "service-token MQTT" path (or any diagnostic uplink) reads the
latest record once at connect time and includes it in the device
hello:

```rust
let stat = unsafe { p4_bootstat::load_latest_or_fresh(BOOTSTAT_OFFSET) };
hello.diagnostics.boot_count    = stat.boot_count;
hello.diagnostics.crash_count   = stat.crash_count;
hello.diagnostics.uptime_hours  = stat.uptime_hours;
hello.diagnostics.last_reason   = stat.last_reason as u8;
hello.diagnostics.last_panic_pc = stat.last_panic_pc;
```

## Provisioning / debugging tool

`tools/bootstat-gen.py` emits a 64-byte record in the on-flash format.
Useful for:

* Seeding a known initial state on a brand-new board:

  ```sh
  python tools/bootstat-gen.py --out bootstat.bin
  espflash write-bin --chip esp32p4 -p COM5 0x13000 bootstat.bin
  ```

* Reproducing a specific diagnostic state on bench:

  ```sh
  python tools/bootstat-gen.py \
      --seq 50 --boot-count 50 --crash-count 2 \
      --uptime-hours 480 --last-uptime-seconds 3600 \
      --reason watchdog --reason-raw 0x07 \
      --out bootstat.bin
  espflash write-bin --chip esp32p4 -p COM5 0x13000 bootstat.bin
  ```

The script's byte layout is locked to the firmware decoder by the host
test `cross_language_byte_vector_python` — if you change the format on
either side, that test fails immediately.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
