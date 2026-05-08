//! Boot status diagnostic record for ESP32-P4 firmware.
//!
//! # What this crate stores
//!
//! A small, append-logged record on a dedicated 4 KB flash partition that
//! survives every reset. Each record carries:
//!
//! ```text
//! seq                — monotonic counter for ordering records within the sector
//! boot_count         — total boots since manufacture (saturating u32)
//! crash_count        — boots that ended with a "bad" reset reason (panic / WDT / brownout / intrusion / unknown)
//! uptime_hours       — accumulated lifetime hours-running (saturating u32)
//! last_uptime_seconds — uptime of the run that just ended (or 0 if N/A)
//! last_panic_pc      — captured PC at last panic (or 0 if N/A)
//! last_reason        — normalized [`ResetReason`] enum from the most recent reset
//! last_reason_raw    — the raw chip-specific register byte (for diag / unmapped values)
//! ```
//!
//! Diagnostics consumers (a service-token MQTT path, a debug shell, a
//! field-engineering report) can decode the latest record and answer
//! "is this device crashing?" / "how stable is this fleet?" without
//! cooperation from the running app.
//!
//! # Why an append-log instead of overwrite-in-place
//!
//! NOR-flash sector erase is rated for ~100 k cycles. Boot status is a
//! *hot* record — written at every boot and again periodically (typically
//! once an hour) to bump the uptime counter. With single-sector
//! overwrite that's roughly one erase per boot, so on a chatty device
//! the partition would wear out in months.
//!
//! Inside one 4 KB sector we lay out [`RECORDS_PER_SECTOR`] = 64
//! fixed-size records of [`RECORD_LEN`] = 64 bytes each. A new write
//! programs the next free (`0xFF`-filled) slot — no erase needed. Only
//! when all 64 slots are used do we erase the whole sector and
//! re-program slot 0. That stretches one sector to ~64 × 100 k = 6.4 M
//! writes, comfortable for any realistic deployment.
//!
//! Reads scan all 64 slots, discard those with bad magic / version /
//! payload-length / CRC, and pick the survivor with the largest `seq`.
//! Power-loss mid-write leaves at most one corrupt slot; the next-newest
//! valid record is still picked, and the next boot's append fills in a
//! fresh slot.
//!
//! # Format on flash (one record, 64 bytes)
//!
//! ```text
//! 0x00  4   magic              = b"BSTA"
//! 0x04  1   version            = 1
//! 0x05  1   reserved           = 0
//! 0x06  2   payload_len        = LE u16, must equal PAYLOAD_LEN (52)
//! 0x08  4   seq                LE u32 monotonic
//! 0x0C  4   boot_count         LE u32 saturating
//! 0x10  4   crash_count        LE u32 saturating
//! 0x14  4   uptime_hours       LE u32 saturating
//! 0x18  4   last_uptime_secs   LE u32
//! 0x1C  4   last_panic_pc      LE u32
//! 0x20  1   last_reason        u8 (ResetReason discriminant)
//! 0x21  1   last_reason_raw    u8 (chip-specific register byte)
//! 0x22  2   reserved           zeros
//! 0x24  24  reserved           zeros (room for v2 fields without bumping format)
//! 0x3C  4   crc32              LE u32 over [0x00..0x3C]
//! ```
//!
//! CRC32 uses the standard IEEE 802.3 / zlib polynomial — same routine
//! and check vector as the rest of the P4 persistence crates
//! (`esp-p4-ota`, `esp-p4-boot-history`, `esp-p4-crashdump`), so a
//! single host script can checksum any of the blob types byte-for-byte.
//!
//! # Who writes it (recommended wiring)
//!
//! The mini-bootloader is the one place that sees *every* boot, including
//! ones that crash before the app runs a single instruction. It should:
//!
//! 1. Read the chip's reset-cause register.
//! 2. [`load_latest_or_fresh`] from the bootstat partition.
//! 3. Compute the next state with [`BootStatus::record_boot`].
//! 4. [`append_record`] it.
//! 5. Hand off to the app.
//!
//! The app, once it has reached a healthy state, calls
//! [`BootStatus::update_uptime`] periodically (e.g. every hour from a
//! supervisor task) to bump the lifetime counter.
//!
//! See `README.md` for full integration snippets.

#![cfg_attr(not(test), no_std)]

use core::fmt;

// ── Format constants ─────────────────────────────────────────────────────────

/// Magic bytes at offset 0 — `b"BSTA"` (Boot STAtus). Distinct from
/// the other P4 persistence-crate magics (e.g. `esp-p4-ota`'s
/// `b"OTAd"`), so a confused reader pointed at the wrong partition
/// fails fast on [`DecodeError::BadMagic`].
pub const MAGIC: [u8; 4] = *b"BSTA";

/// Current encoder version. Bump when adding fields outside the reserved
/// padding; readers reject unknown versions via
/// [`DecodeError::UnsupportedVersion`].
pub const VERSION: u8 = 1;

/// Fixed header length (magic + version + reserved + payload_len).
pub const HEADER_LEN: usize = 8;

/// Payload length (everything between header and CRC).
pub const PAYLOAD_LEN: usize = 52;

/// Total bytes of one record on flash. Power-of-two so 64 of them tile
/// a 4 KB sector exactly.
pub const RECORD_LEN: usize = HEADER_LEN + PAYLOAD_LEN + 4;

/// Sector size on every P4 SPI-flash part — 4 KB. The whole bootstat
/// partition is exactly one sector.
pub const SECTOR_SIZE: u32 = 4096;

/// Number of records that fit in one sector.
pub const RECORDS_PER_SECTOR: usize = SECTOR_SIZE as usize / RECORD_LEN;

const _: () = assert!(RECORD_LEN == 64);
const _: () = assert!(RECORDS_PER_SECTOR == 64);
const _: () = assert!(RECORD_LEN * RECORDS_PER_SECTOR == SECTOR_SIZE as usize);

// ── ResetReason ──────────────────────────────────────────────────────────────

/// Normalized reset reason. Stored as a single byte on flash; the raw
/// chip-specific register byte is also kept (in `last_reason_raw`) so a
/// downstream consumer can inspect platform-specific subtypes that this
/// enum collapses (e.g. WDT source: TG0 vs TG1 vs RTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ResetReason {
    /// Register read failed, returned a value we don't have a mapping
    /// for, or the partition was blank. Treated as "no information",
    /// **not** as a crash — bumping `crash_count` on every cold boot
    /// because the bootloader cannot read the reset-cause register
    /// would make the metric useless. Confirmed crash signals (a
    /// crashdump magic on flash, an explicit watchdog/brownout
    /// classification from the app) are what bumps `crash_count`.
    Unknown = 0,
    /// Power-on reset / cold boot. On P4, brown-out and BOD-driven
    /// resets also pulse the chip-reset line and surface as POR — the
    /// distinction is recovered from BOD-status bits, not the reset
    /// cause register.
    PowerOn = 1,
    /// Brown-out detector tripped (where reported distinctly).
    Brownout = 2,
    /// Chip reset pin asserted externally (RST line).
    ExternalReset = 3,
    /// `esp_restart()` / software-triggered reset from a clean shutdown
    /// path. Not a crash.
    SoftwareReset = 4,
    /// Wake from deep sleep. Not a crash.
    DeepSleepWake = 5,
    /// Any watchdog reset (TG0/TG1 MWDT, RTC WDT, CPU MWDT). Crash.
    WatchdogTimer = 6,
    /// App's panic handler explicitly recorded a panic before resetting.
    /// The bootloader normally cannot tell a panic from a software reset
    /// without LP_RTC retention or similar; this variant is for use by a
    /// panic handler that updates the previous record before triggering
    /// the reset itself. Crash.
    PanicReset = 7,
    /// Reset from JTAG. Not a crash — usually a developer pushing reset
    /// from a debugger.
    JtagReset = 8,
    /// Security-detected reset (intrusion / glitch). Crash.
    Intrusion = 9,
}

impl ResetReason {
    /// Stable u8 discriminant for the on-flash representation.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode an on-flash u8 back to a variant. Unknown discriminants
    /// fall back to [`ResetReason::Unknown`] rather than rejecting the
    /// record — diagnostic data is more useful than a hard error.
    pub const fn from_u8(v: u8) -> ResetReason {
        match v {
            1 => ResetReason::PowerOn,
            2 => ResetReason::Brownout,
            3 => ResetReason::ExternalReset,
            4 => ResetReason::SoftwareReset,
            5 => ResetReason::DeepSleepWake,
            6 => ResetReason::WatchdogTimer,
            7 => ResetReason::PanicReset,
            8 => ResetReason::JtagReset,
            9 => ResetReason::Intrusion,
            _ => ResetReason::Unknown,
        }
    }

    /// Should this reason count toward `crash_count`? `true` only for
    /// **confirmed** non-clean shutdowns: brown-out, watchdog, panic,
    /// intrusion. `Unknown` is intentionally excluded — see the variant
    /// doc on [`ResetReason::Unknown`]. Counting unknown as a crash
    /// would inflate the metric on every boot where the bootloader has
    /// no register access.
    pub const fn is_crash(self) -> bool {
        matches!(
            self,
            ResetReason::Brownout
                | ResetReason::WatchdogTimer
                | ResetReason::PanicReset
                | ResetReason::Intrusion
        )
    }

    /// Mapping from the raw 6-bit `LP_AONCLKRST_RESET_CAUSE.hpcore0`
    /// register field to the normalized [`ResetReason`]. Aligned with
    /// the `Cause` table in `esp-p4-bootloader`'s `reset_cause.rs`,
    /// which is the authoritative source — if the two ever drift, fix
    /// this side. The raw byte is also stored in `last_reason_raw` so
    /// downstream consumers can recover the chip-specific subtype
    /// (e.g. which watchdog) that this normalized enum collapses.
    ///
    /// Codes ≥ 0x20 (above the 6-bit field) and unassigned slots return
    /// [`ResetReason::Unknown`].
    pub const fn from_p4_register(v: u8) -> ResetReason {
        match v {
            0x01 => ResetReason::PowerOn,                  // PowerOn
            0x03 => ResetReason::SoftwareReset,            // DigitalSystemSoftware
            0x05 => ResetReason::DeepSleepWake,            // PmuHpSystemPowerDown
            0x07 => ResetReason::WatchdogTimer,            // HpWatchdogSystem
            0x09 => ResetReason::WatchdogTimer,            // LpWatchdogSystem
            0x0B => ResetReason::WatchdogTimer,            // HpWatchdogCore
            0x0C => ResetReason::SoftwareReset,            // HpCoreSoftware
            0x0D => ResetReason::WatchdogTimer,            // LpWatchdogCore
            0x0F => ResetReason::Brownout,                 // BrownOut
            0x10 => ResetReason::WatchdogTimer,            // LpWatchdogChip
            0x12 => ResetReason::WatchdogTimer,            // SuperWatchdog
            0x13 => ResetReason::Intrusion,                // Glitch (security)
            0x14 => ResetReason::Intrusion,                // EfuseCrc (integrity)
            0x16 => ResetReason::ExternalReset,            // UsbJtagChip (host)
            0x17 => ResetReason::ExternalReset,            // UsbUartChip (host)
            0x18 => ResetReason::JtagReset,                // HpJtag
            0x1A => ResetReason::WatchdogTimer,            // HpCoreLockup (HW wedge)
            _ => ResetReason::Unknown,
        }
    }
}

impl fmt::Display for ResetReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ResetReason::Unknown => "unknown",
            ResetReason::PowerOn => "power-on",
            ResetReason::Brownout => "brownout",
            ResetReason::ExternalReset => "external-reset",
            ResetReason::SoftwareReset => "sw-reset",
            ResetReason::DeepSleepWake => "deep-sleep-wake",
            ResetReason::WatchdogTimer => "watchdog",
            ResetReason::PanicReset => "panic",
            ResetReason::JtagReset => "jtag",
            ResetReason::Intrusion => "intrusion",
        })
    }
}

// ── BootStatus ───────────────────────────────────────────────────────────────

/// Decoded boot-status record. Construct with [`BootStatus::fresh`] for
/// blank flash, then transition with [`BootStatus::record_boot`] /
/// [`BootStatus::record_panic_pc`] / [`BootStatus::update_uptime`]. All
/// counters saturate; they never wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootStatus {
    /// Monotonic ordering value. Each [`record_boot`](Self::record_boot)
    /// or [`update_uptime`](Self::update_uptime) bumps this by 1; the
    /// scan-latest reader picks the record with the largest seq.
    pub seq: u32,
    pub boot_count: u32,
    pub crash_count: u32,
    pub uptime_hours: u32,
    pub last_uptime_seconds: u32,
    pub last_panic_pc: u32,
    pub last_reason: ResetReason,
    pub last_reason_raw: u8,
}

impl BootStatus {
    /// State to use when the partition is blank (`0xFF`-filled) or
    /// every slot fails CRC. All counters at zero, reason `Unknown`.
    pub const fn fresh() -> Self {
        Self {
            seq: 0,
            boot_count: 0,
            crash_count: 0,
            uptime_hours: 0,
            last_uptime_seconds: 0,
            last_panic_pc: 0,
            last_reason: ResetReason::Unknown,
            last_reason_raw: 0,
        }
    }

    /// Apply a fresh boot to the previous state. Bumps `boot_count`,
    /// records `reason` and the raw register byte, and bumps
    /// `crash_count` if `reason.is_crash()`. Snapshots the previous
    /// run's uptime into `last_uptime_seconds` from `prev_uptime_seconds`
    /// (pass 0 if the previous run never reached an uptime tick — e.g.
    /// reset-during-init).
    ///
    /// Counters saturate at `u32::MAX`.
    pub const fn record_boot(
        &self,
        reason: ResetReason,
        raw: u8,
        prev_uptime_seconds: u32,
    ) -> Self {
        let crash_inc = reason.is_crash() as u32;
        Self {
            seq: self.seq.saturating_add(1),
            boot_count: self.boot_count.saturating_add(1),
            crash_count: self.crash_count.saturating_add(crash_inc),
            uptime_hours: self.uptime_hours, // app updates this, not record_boot
            last_uptime_seconds: prev_uptime_seconds,
            last_panic_pc: self.last_panic_pc, // preserved across boots until app clears
            last_reason: reason,
            last_reason_raw: raw,
        }
    }

    /// Stamp the captured panic PC for the current run. Typical usage:
    /// the app's panic handler stores the PC (e.g. extracted from the
    /// trap frame) here and persists immediately before triggering the
    /// reset, so the *next* boot's record carries the PC as historical
    /// context. Calling with `pc = 0` clears the field — apps that have
    /// stabilized can do this so a stale panic PC doesn't haunt
    /// diagnostics forever.
    pub const fn record_panic_pc(&self, pc: u32) -> Self {
        let mut s = *self;
        s.seq = self.seq.saturating_add(1);
        s.last_panic_pc = pc;
        s
    }

    /// Update the uptime counters: snap `current_uptime_seconds` into
    /// the running-uptime slot, and accumulate `delta_hours` into
    /// `uptime_hours` (both saturating). Apps typically call this once
    /// an hour from a supervisor task with `delta_hours = 1`.
    pub const fn update_uptime(&self, current_uptime_seconds: u32, delta_hours: u32) -> Self {
        let mut s = *self;
        s.seq = self.seq.saturating_add(1);
        s.last_uptime_seconds = current_uptime_seconds;
        s.uptime_hours = self.uptime_hours.saturating_add(delta_hours);
        s
    }
}

impl Default for BootStatus {
    fn default() -> Self {
        Self::fresh()
    }
}

// ── Errors ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Buffer is shorter than [`RECORD_LEN`].
    TooShort,
    /// First 4 bytes are not [`MAGIC`]. Most common cause: slot is still
    /// blank (`0xFF`-filled) or the partition was never seeded.
    BadMagic,
    /// The version byte at offset 4 is not [`VERSION`].
    UnsupportedVersion(u8),
    /// The reserved byte at offset 5 is not 0.
    BadReserved(u8),
    /// `payload_len` field at offset 6 does not match [`PAYLOAD_LEN`].
    BadPayloadLen(u16),
    /// CRC32 over bytes \[0..RECORD_LEN-4\] does not match the trailing 4-byte CRC.
    BadCrc { expected: u32, computed: u32 },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("bootstat record shorter than RECORD_LEN"),
            Self::BadMagic => f.write_str("bootstat magic mismatch (slot blank or corrupt)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported bootstat version {}", v),
            Self::BadReserved(b) => write!(f, "reserved byte = 0x{:02X}, expected 0x00", b),
            Self::BadPayloadLen(n) => write!(f, "payload_len = {}, expected {}", n, PAYLOAD_LEN),
            Self::BadCrc { expected, computed } => write!(
                f,
                "crc mismatch: expected 0x{:08X}, computed 0x{:08X}",
                expected, computed
            ),
        }
    }
}

// ── Encode / decode ──────────────────────────────────────────────────────────

/// Encode one record into a fresh [`RECORD_LEN`]-byte buffer.
pub fn encode(state: &BootStatus) -> [u8; RECORD_LEN] {
    let mut blob = [0u8; RECORD_LEN];
    blob[..4].copy_from_slice(&MAGIC);
    blob[4] = VERSION;
    blob[5] = 0;
    blob[6..8].copy_from_slice(&(PAYLOAD_LEN as u16).to_le_bytes());

    blob[0x08..0x0C].copy_from_slice(&state.seq.to_le_bytes());
    blob[0x0C..0x10].copy_from_slice(&state.boot_count.to_le_bytes());
    blob[0x10..0x14].copy_from_slice(&state.crash_count.to_le_bytes());
    blob[0x14..0x18].copy_from_slice(&state.uptime_hours.to_le_bytes());
    blob[0x18..0x1C].copy_from_slice(&state.last_uptime_seconds.to_le_bytes());
    blob[0x1C..0x20].copy_from_slice(&state.last_panic_pc.to_le_bytes());
    blob[0x20] = state.last_reason.as_u8();
    blob[0x21] = state.last_reason_raw;
    // bytes 0x22..0x3C are reserved zeros (already zero).

    let crc = crc32(&blob[..RECORD_LEN - 4]);
    blob[RECORD_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
    blob
}

/// Decode one record from a byte slice.
pub fn decode(bytes: &[u8]) -> Result<BootStatus, DecodeError> {
    if bytes.len() < RECORD_LEN {
        return Err(DecodeError::TooShort);
    }
    let buf = &bytes[..RECORD_LEN];

    if buf[..4] != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    if buf[4] != VERSION {
        return Err(DecodeError::UnsupportedVersion(buf[4]));
    }
    if buf[5] != 0 {
        return Err(DecodeError::BadReserved(buf[5]));
    }
    let payload_len = u16::from_le_bytes([buf[6], buf[7]]);
    if usize::from(payload_len) != PAYLOAD_LEN {
        return Err(DecodeError::BadPayloadLen(payload_len));
    }

    let stored_crc = u32::from_le_bytes([
        buf[RECORD_LEN - 4],
        buf[RECORD_LEN - 3],
        buf[RECORD_LEN - 2],
        buf[RECORD_LEN - 1],
    ]);
    let computed = crc32(&buf[..RECORD_LEN - 4]);
    if stored_crc != computed {
        return Err(DecodeError::BadCrc {
            expected: stored_crc,
            computed,
        });
    }

    let seq = u32::from_le_bytes([buf[0x08], buf[0x09], buf[0x0A], buf[0x0B]]);
    let boot_count = u32::from_le_bytes([buf[0x0C], buf[0x0D], buf[0x0E], buf[0x0F]]);
    let crash_count = u32::from_le_bytes([buf[0x10], buf[0x11], buf[0x12], buf[0x13]]);
    let uptime_hours = u32::from_le_bytes([buf[0x14], buf[0x15], buf[0x16], buf[0x17]]);
    let last_uptime_seconds = u32::from_le_bytes([buf[0x18], buf[0x19], buf[0x1A], buf[0x1B]]);
    let last_panic_pc = u32::from_le_bytes([buf[0x1C], buf[0x1D], buf[0x1E], buf[0x1F]]);
    let last_reason = ResetReason::from_u8(buf[0x20]);
    let last_reason_raw = buf[0x21];

    Ok(BootStatus {
        seq,
        boot_count,
        crash_count,
        uptime_hours,
        last_uptime_seconds,
        last_panic_pc,
        last_reason,
        last_reason_raw,
    })
}

// ── Sector scanning ──────────────────────────────────────────────────────────

/// Scan a 4 KB sector buffer and return the newest valid record (the
/// one with the largest `seq`) along with its slot index, or `None`
/// if no slot decodes cleanly. Pass the full sector — not a single
/// record — for this to do anything useful.
pub fn scan_latest(sector: &[u8]) -> Option<(BootStatus, usize)> {
    let mut best: Option<(BootStatus, usize)> = None;
    for slot in 0..RECORDS_PER_SECTOR {
        let off = slot * RECORD_LEN;
        if off + RECORD_LEN > sector.len() {
            break;
        }
        let rec = &sector[off..off + RECORD_LEN];
        // Cheap pre-check: a fully-erased slot is all 0xFF, so don't
        // even pay the CRC cost.
        if is_blank_slot(rec) {
            continue;
        }
        if let Ok(state) = decode(rec) {
            match &best {
                Some((cur, _)) if cur.seq >= state.seq => {}
                _ => best = Some((state, slot)),
            }
        }
    }
    best
}

/// Index of the next free (unprogrammed, all-`0xFF`) slot in the
/// sector, or `None` if every slot has been written. The bootloader
/// uses this to decide whether to append in place or erase + restart.
pub fn next_free_slot(sector: &[u8]) -> Option<usize> {
    for slot in 0..RECORDS_PER_SECTOR {
        let off = slot * RECORD_LEN;
        if off + RECORD_LEN > sector.len() {
            break;
        }
        if is_blank_slot(&sector[off..off + RECORD_LEN]) {
            return Some(slot);
        }
    }
    None
}

/// A slot is "blank" if every byte reads back as `0xFF`. NOR flash
/// after erase is `0xFF`-filled; programming clears bits to 0. So a
/// blank slot is always programmable without a fresh erase.
fn is_blank_slot(rec: &[u8]) -> bool {
    rec.iter().all(|&b| b == 0xFF)
}

// ── CRC32 (IEEE 802.3 / zlib) ────────────────────────────────────────────────

/// Standard CRC32 (polynomial 0xEDB88320, reflected, init 0xFFFFFFFF,
/// final XOR 0xFFFFFFFF). Same byte-by-byte impl as the sister
/// persistence crates (`esp-p4-ota`, `esp-p4-boot-history`,
/// `esp-p4-crashdump`), so a single host CRC matches every blob type.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        let mut i = 0;
        while i < 8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
            i += 1;
        }
    }
    crc ^ 0xFFFF_FFFF
}

// ── On-target flash I/O ──────────────────────────────────────────────────────

/// Errors from [`load_latest_or_fresh`] and [`append_record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashError {
    /// A ROM SPI-flash op returned a non-zero status.
    Rom(i32),
    /// `partition_offset` is not 4 KB (sector) aligned.
    BadAlignment,
}

impl fmt::Display for FlashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rom(s) => write!(f, "rom spiflash op returned {}", s),
            Self::BadAlignment => f.write_str("partition offset is not 4096-aligned"),
        }
    }
}

#[cfg(target_arch = "riscv32")]
pub use riscv32::*;

#[cfg(target_arch = "riscv32")]
mod riscv32 {
    use super::*;

    // P4 ROM SPI-flash entrypoints — same symbols esp-p4-ota uses.
    const ROM_SPIFLASH_ERASE_SECTOR: usize = 0x4FC0_014C;
    const ROM_SPIFLASH_WRITE: usize = 0x4FC0_0154;
    const ROM_SPIFLASH_READ: usize = 0x4FC0_0158;

    type RomEraseSector = unsafe extern "C" fn(sector_idx: u32) -> i32;
    type RomWrite = unsafe extern "C" fn(target: u32, src: *const u32, len: i32) -> i32;
    type RomRead = unsafe extern "C" fn(target: u32, dest: *mut u32, len: i32) -> i32;

    /// Word-aligned, word-multiple buffer holding one full sector. The
    /// ROM read fills it directly; the scanner reinterprets it as bytes.
    /// 1 KB on the stack — fine for boot-time, where we own the whole
    /// stack and the bootloader has not yet handed off.
    type SectorBuf = [u32; SECTOR_SIZE as usize / 4];

    fn fresh_sector_buf() -> SectorBuf {
        [0u32; SECTOR_SIZE as usize / 4]
    }

    /// Load the entire bootstat sector and return the newest valid
    /// record, or [`BootStatus::fresh`] if the sector decodes to nothing
    /// (blank / all corrupt). Never fails: if the ROM read returns an
    /// error we still return `fresh()` — diagnostics is best-effort,
    /// not load-bearing for boot.
    ///
    /// # Safety
    ///
    /// - Single-hart at boot is required; flash MMIO is not synchronised.
    /// - `partition_offset` must point at a 4 KB-aligned bootstat partition.
    pub unsafe fn load_latest_or_fresh(partition_offset: u32) -> BootStatus {
        let mut buf = fresh_sector_buf();
        let status = unsafe {
            let f: RomRead = core::mem::transmute(ROM_SPIFLASH_READ);
            f(partition_offset, buf.as_mut_ptr(), SECTOR_SIZE as i32)
        };
        if status != 0 {
            return BootStatus::fresh();
        }
        // SAFETY: same buffer, reinterpret as bytes for the scanner.
        let bytes: &[u8] = unsafe {
            core::slice::from_raw_parts(buf.as_ptr() as *const u8, SECTOR_SIZE as usize)
        };
        scan_latest(bytes).map(|(s, _)| s).unwrap_or_else(BootStatus::fresh)
    }

    /// Append a new record to the bootstat partition.
    ///
    /// Strategy:
    /// 1. Read the current sector.
    /// 2. If at least one slot is `0xFF`-blank, program the lowest one
    ///    (no erase needed — NOR can clear bits without a fresh erase).
    /// 3. Otherwise erase the sector and program slot 0.
    ///
    /// # Safety
    ///
    /// - Single-hart at boot or holding any concurrent flash users at bay.
    /// - `partition_offset` must be sector-aligned (multiple of 4096).
    pub unsafe fn append_record(
        partition_offset: u32,
        state: &BootStatus,
    ) -> Result<(), FlashError> {
        if partition_offset % SECTOR_SIZE != 0 {
            return Err(FlashError::BadAlignment);
        }

        // 1. Read sector.
        let mut buf = fresh_sector_buf();
        let r = unsafe {
            let f: RomRead = core::mem::transmute(ROM_SPIFLASH_READ);
            f(partition_offset, buf.as_mut_ptr(), SECTOR_SIZE as i32)
        };
        if r != 0 {
            return Err(FlashError::Rom(r));
        }

        // SAFETY: same buffer reinterpreted as bytes for the scanner.
        let bytes: &[u8] = unsafe {
            core::slice::from_raw_parts(buf.as_ptr() as *const u8, SECTOR_SIZE as usize)
        };

        // 2. Pick a slot.
        let slot = match next_free_slot(bytes) {
            Some(s) => s,
            None => {
                // 3. No room: erase the sector. After erase, every slot
                // is 0xFF and we program slot 0.
                let sector_idx = partition_offset / SECTOR_SIZE;
                let r = unsafe {
                    let f: RomEraseSector = core::mem::transmute(ROM_SPIFLASH_ERASE_SECTOR);
                    f(sector_idx)
                };
                if r != 0 {
                    return Err(FlashError::Rom(r));
                }
                0
            }
        };

        // 4. Program the slot. Stage the encoded record in a
        // word-aligned buffer because the ROM write requires 4-byte
        // alignment + word-multiple length, and RECORD_LEN is already
        // a multiple of 4.
        let blob = encode(state);
        let mut padded = [0u32; RECORD_LEN / 4];
        // SAFETY: padded is RECORD_LEN bytes total, blob is exactly RECORD_LEN.
        unsafe {
            core::ptr::copy_nonoverlapping(
                blob.as_ptr(),
                padded.as_mut_ptr() as *mut u8,
                RECORD_LEN,
            );
        }
        let target = partition_offset + (slot as u32) * (RECORD_LEN as u32);
        let r = unsafe {
            let f: RomWrite = core::mem::transmute(ROM_SPIFLASH_WRITE);
            f(target, padded.as_ptr(), RECORD_LEN as i32)
        };
        if r != 0 {
            return Err(FlashError::Rom(r));
        }
        Ok(())
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // -- format / CRC ---------------------------------------------------------

    #[test]
    fn crc32_matches_zlib_check_value() {
        // Standard CRC-32 check vector: "123456789" → 0xCBF43926.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn record_length_constants() {
        assert_eq!(RECORD_LEN, 64);
        assert_eq!(PAYLOAD_LEN, 52);
        assert_eq!(HEADER_LEN, 8);
        assert_eq!(RECORDS_PER_SECTOR, 64);
        assert_eq!(RECORD_LEN * RECORDS_PER_SECTOR, SECTOR_SIZE as usize);
    }

    fn sample() -> BootStatus {
        BootStatus {
            seq: 12345,
            boot_count: 678,
            crash_count: 9,
            uptime_hours: 4321,
            last_uptime_seconds: 86400,
            last_panic_pc: 0x4080_1234,
            last_reason: ResetReason::WatchdogTimer,
            last_reason_raw: 0x07,
        }
    }

    #[test]
    fn round_trip_fresh() {
        let state = BootStatus::fresh();
        let blob = encode(&state);
        let decoded = decode(&blob).unwrap();
        assert_eq!(state, decoded);
    }

    #[test]
    fn round_trip_full_field_set() {
        let state = sample();
        let blob = encode(&state);
        let decoded = decode(&blob).unwrap();
        assert_eq!(state, decoded);
    }

    #[test]
    fn round_trip_max_counters() {
        let state = BootStatus {
            seq: u32::MAX,
            boot_count: u32::MAX,
            crash_count: u32::MAX,
            uptime_hours: u32::MAX,
            last_uptime_seconds: u32::MAX,
            last_panic_pc: u32::MAX,
            last_reason: ResetReason::PanicReset,
            last_reason_raw: 0xFF,
        };
        let decoded = decode(&encode(&state)).unwrap();
        assert_eq!(state, decoded);
    }

    // -- decode rejection paths ----------------------------------------------

    #[test]
    fn decode_rejects_too_short() {
        let short = [0u8; RECORD_LEN - 1];
        assert_eq!(decode(&short), Err(DecodeError::TooShort));
    }

    #[test]
    fn decode_rejects_blank_slot() {
        let blank = [0xFFu8; RECORD_LEN];
        assert_eq!(decode(&blank), Err(DecodeError::BadMagic));
    }

    #[test]
    fn decode_rejects_wrong_version() {
        let mut blob = encode(&sample());
        blob[4] = 99;
        // recompute CRC so we test the version branch, not CRC
        let crc = crc32(&blob[..RECORD_LEN - 4]);
        blob[RECORD_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode(&blob), Err(DecodeError::UnsupportedVersion(99)));
    }

    #[test]
    fn decode_rejects_bad_reserved() {
        let mut blob = encode(&sample());
        blob[5] = 0x42;
        let crc = crc32(&blob[..RECORD_LEN - 4]);
        blob[RECORD_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode(&blob), Err(DecodeError::BadReserved(0x42)));
    }

    #[test]
    fn decode_rejects_bad_payload_len_field() {
        let mut blob = encode(&sample());
        blob[6..8].copy_from_slice(&7u16.to_le_bytes());
        let crc = crc32(&blob[..RECORD_LEN - 4]);
        blob[RECORD_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode(&blob), Err(DecodeError::BadPayloadLen(7)));
    }

    #[test]
    fn decode_rejects_corrupt_crc() {
        let mut blob = encode(&sample());
        blob[0x10] ^= 0xFF; // flip a crash_count byte without updating CRC
        match decode(&blob) {
            Err(DecodeError::BadCrc { expected, computed }) => {
                assert_ne!(expected, computed);
            }
            other => panic!("expected BadCrc, got {:?}", other),
        }
    }

    // -- ResetReason ---------------------------------------------------------

    #[test]
    fn reset_reason_round_trip_via_u8() {
        for r in [
            ResetReason::Unknown,
            ResetReason::PowerOn,
            ResetReason::Brownout,
            ResetReason::ExternalReset,
            ResetReason::SoftwareReset,
            ResetReason::DeepSleepWake,
            ResetReason::WatchdogTimer,
            ResetReason::PanicReset,
            ResetReason::JtagReset,
            ResetReason::Intrusion,
        ] {
            assert_eq!(ResetReason::from_u8(r.as_u8()), r);
        }
    }

    #[test]
    fn reset_reason_unknown_byte_falls_back_to_unknown() {
        assert_eq!(ResetReason::from_u8(0xFF), ResetReason::Unknown);
        assert_eq!(ResetReason::from_u8(42), ResetReason::Unknown);
    }

    #[test]
    fn is_crash_predicate() {
        // Confirmed crashes:
        assert!(ResetReason::Brownout.is_crash());
        assert!(ResetReason::WatchdogTimer.is_crash());
        assert!(ResetReason::PanicReset.is_crash());
        assert!(ResetReason::Intrusion.is_crash());
        // "No info" — must NOT count, otherwise every cold boot from a
        // bootloader without register access bumps the metric.
        assert!(!ResetReason::Unknown.is_crash());
        // Clean:
        assert!(!ResetReason::PowerOn.is_crash());
        assert!(!ResetReason::ExternalReset.is_crash());
        assert!(!ResetReason::SoftwareReset.is_crash());
        assert!(!ResetReason::DeepSleepWake.is_crash());
        assert!(!ResetReason::JtagReset.is_crash());
    }

    #[test]
    fn from_p4_register_aligned_with_bootloader_table() {
        // The single source of truth for these raw values lives in
        // esp-p4-bootloader/src/reset_cause.rs::Cause::from_raw. If
        // either side moves, fix this test too.
        assert_eq!(ResetReason::from_p4_register(0x01), ResetReason::PowerOn);
        assert_eq!(ResetReason::from_p4_register(0x03), ResetReason::SoftwareReset);
        assert_eq!(ResetReason::from_p4_register(0x05), ResetReason::DeepSleepWake);
        // Every watchdog variant collapses to WatchdogTimer.
        for w in [0x07u8, 0x09, 0x0B, 0x0D, 0x10, 0x12, 0x1A] {
            assert_eq!(
                ResetReason::from_p4_register(w),
                ResetReason::WatchdogTimer,
                "raw 0x{:02X} should be WatchdogTimer",
                w
            );
        }
        // HpCoreSoftware is a deliberate, clean reset — not a watchdog.
        assert_eq!(ResetReason::from_p4_register(0x0C), ResetReason::SoftwareReset);
        assert_eq!(ResetReason::from_p4_register(0x0F), ResetReason::Brownout);
        // Glitch + EfuseCrc both indicate hardware-integrity events;
        // we collapse them onto the security-flavoured Intrusion variant
        // so a single boolean question ("did something attack/wedge us?")
        // covers both.
        assert_eq!(ResetReason::from_p4_register(0x13), ResetReason::Intrusion);
        assert_eq!(ResetReason::from_p4_register(0x14), ResetReason::Intrusion);
        // USB-JTAG and USB-UART chip resets are host-driven.
        assert_eq!(ResetReason::from_p4_register(0x16), ResetReason::ExternalReset);
        assert_eq!(ResetReason::from_p4_register(0x17), ResetReason::ExternalReset);
        assert_eq!(ResetReason::from_p4_register(0x18), ResetReason::JtagReset);
    }

    #[test]
    fn from_p4_register_unknown_byte_is_unknown() {
        // Codes outside the 6-bit field, and unassigned slots inside it.
        assert_eq!(ResetReason::from_p4_register(0x00), ResetReason::Unknown);
        assert_eq!(ResetReason::from_p4_register(0x02), ResetReason::Unknown);
        assert_eq!(ResetReason::from_p4_register(0x42), ResetReason::Unknown);
        assert_eq!(ResetReason::from_p4_register(0xFF), ResetReason::Unknown);
    }

    // -- BootStatus state transitions ----------------------------------------

    #[test]
    fn record_boot_clean_does_not_bump_crash() {
        let s = BootStatus::fresh();
        let after = s.record_boot(ResetReason::PowerOn, 0x01, 0);
        assert_eq!(after.seq, 1);
        assert_eq!(after.boot_count, 1);
        assert_eq!(after.crash_count, 0);
        assert_eq!(after.last_reason, ResetReason::PowerOn);
        assert_eq!(after.last_reason_raw, 0x01);
    }

    #[test]
    fn record_boot_crash_bumps_crash_count() {
        let s = BootStatus::fresh();
        let after = s.record_boot(ResetReason::WatchdogTimer, 0x07, 42);
        assert_eq!(after.boot_count, 1);
        assert_eq!(after.crash_count, 1);
        assert_eq!(after.last_uptime_seconds, 42);
        assert_eq!(after.last_reason, ResetReason::WatchdogTimer);
    }

    #[test]
    fn record_boot_saturates_counters() {
        let s = BootStatus {
            boot_count: u32::MAX,
            crash_count: u32::MAX,
            seq: u32::MAX,
            ..BootStatus::fresh()
        };
        let after = s.record_boot(ResetReason::Brownout, 0x0F, 0);
        assert_eq!(after.boot_count, u32::MAX);
        assert_eq!(after.crash_count, u32::MAX);
        assert_eq!(after.seq, u32::MAX);
    }

    #[test]
    fn record_boot_preserves_uptime_hours() {
        // record_boot is called from the bootloader, which doesn't know
        // total uptime; only the app's hourly tick advances uptime_hours.
        let s = BootStatus {
            uptime_hours: 1234,
            ..BootStatus::fresh()
        };
        let after = s.record_boot(ResetReason::PowerOn, 0x01, 0);
        assert_eq!(after.uptime_hours, 1234);
    }

    #[test]
    fn record_panic_pc_only_touches_pc_and_seq() {
        let s = sample();
        let after = s.record_panic_pc(0xDEAD_BEEF);
        assert_eq!(after.last_panic_pc, 0xDEAD_BEEF);
        assert_eq!(after.seq, s.seq + 1);
        // every other field unchanged
        assert_eq!(after.boot_count, s.boot_count);
        assert_eq!(after.crash_count, s.crash_count);
        assert_eq!(after.uptime_hours, s.uptime_hours);
        assert_eq!(after.last_uptime_seconds, s.last_uptime_seconds);
        assert_eq!(after.last_reason, s.last_reason);
        assert_eq!(after.last_reason_raw, s.last_reason_raw);
    }

    #[test]
    fn update_uptime_accumulates_and_snapshots() {
        let s = BootStatus::fresh();
        let s = s.update_uptime(3600, 1);
        assert_eq!(s.uptime_hours, 1);
        assert_eq!(s.last_uptime_seconds, 3600);
        let s = s.update_uptime(7200, 1);
        assert_eq!(s.uptime_hours, 2);
        assert_eq!(s.last_uptime_seconds, 7200);
    }

    #[test]
    fn update_uptime_saturates_hours() {
        let s = BootStatus {
            uptime_hours: u32::MAX - 1,
            ..BootStatus::fresh()
        };
        let s = s.update_uptime(0, 5);
        assert_eq!(s.uptime_hours, u32::MAX);
    }

    // -- sector scanning -----------------------------------------------------

    #[test]
    fn scan_latest_blank_sector_is_none() {
        let sector = [0xFFu8; SECTOR_SIZE as usize];
        assert!(scan_latest(&sector).is_none());
    }

    #[test]
    fn next_free_slot_blank_sector_is_zero() {
        let sector = [0xFFu8; SECTOR_SIZE as usize];
        assert_eq!(next_free_slot(&sector), Some(0));
    }

    /// Helper: build a sector with `n` records pre-written, increasing
    /// seq from `seq_start`.
    fn build_sector(records: &[(usize, BootStatus)]) -> [u8; SECTOR_SIZE as usize] {
        let mut sector = [0xFFu8; SECTOR_SIZE as usize];
        for (slot, state) in records {
            let off = slot * RECORD_LEN;
            let blob = encode(state);
            sector[off..off + RECORD_LEN].copy_from_slice(&blob);
        }
        sector
    }

    #[test]
    fn scan_latest_picks_max_seq() {
        let r0 = BootStatus { seq: 1, boot_count: 1, ..BootStatus::fresh() };
        let r1 = BootStatus { seq: 5, boot_count: 5, ..BootStatus::fresh() };
        let r2 = BootStatus { seq: 3, boot_count: 3, ..BootStatus::fresh() };
        // Out-of-order seqs to prove we don't just pick the last slot.
        let sector = build_sector(&[(0, r0), (1, r1), (2, r2)]);
        let (state, slot) = scan_latest(&sector).unwrap();
        assert_eq!(state.seq, 5);
        assert_eq!(state.boot_count, 5);
        assert_eq!(slot, 1);
    }

    #[test]
    fn scan_latest_skips_corrupt_slots() {
        let good = BootStatus { seq: 9, boot_count: 9, ..BootStatus::fresh() };
        let mut sector = build_sector(&[(0, good), (5, good)]);
        // Corrupt slot 5 by flipping a CRC byte; slot 0 still wins.
        sector[5 * RECORD_LEN + (RECORD_LEN - 1)] ^= 0xAA;
        let (state, slot) = scan_latest(&sector).unwrap();
        assert_eq!(state.seq, 9);
        assert_eq!(slot, 0);
    }

    #[test]
    fn scan_latest_skips_corrupt_higher_seq_record() {
        // Higher seq is corrupt; lower seq should still win.
        let good = BootStatus { seq: 3, ..BootStatus::fresh() };
        let high = BootStatus { seq: 10, ..BootStatus::fresh() };
        let mut sector = build_sector(&[(0, good), (1, high)]);
        // Corrupt the seq=10 record's payload but not its magic.
        sector[1 * RECORD_LEN + 0x0C] ^= 0xFF; // boot_count byte
        let (state, slot) = scan_latest(&sector).unwrap();
        assert_eq!(state.seq, 3);
        assert_eq!(slot, 0);
    }

    #[test]
    fn next_free_slot_finds_first_blank_after_writes() {
        let r = BootStatus::fresh();
        let sector = build_sector(&[(0, r), (1, r), (2, r)]);
        assert_eq!(next_free_slot(&sector), Some(3));
    }

    #[test]
    fn next_free_slot_full_sector_is_none() {
        let r = BootStatus::fresh();
        let pairs: alloc::vec::Vec<(usize, BootStatus)> =
            (0..RECORDS_PER_SECTOR).map(|i| (i, r)).collect();
        let sector = build_sector(&pairs);
        assert!(next_free_slot(&sector).is_none());
    }

    /// End-to-end simulation of the bootloader's append flow over a few
    /// boots, including a watchdog crash and a recovery, observed
    /// through scan_latest.
    #[test]
    fn full_append_log_lifecycle() {
        let mut sector = [0xFFu8; SECTOR_SIZE as usize];
        let mut prev = scan_latest(&sector).map(|(s, _)| s).unwrap_or_else(BootStatus::fresh);

        // Boot 1: cold power-on.
        let next = prev.record_boot(ResetReason::PowerOn, 0x01, 0);
        let slot = next_free_slot(&sector).unwrap();
        sector[slot * RECORD_LEN..slot * RECORD_LEN + RECORD_LEN]
            .copy_from_slice(&encode(&next));
        prev = next;
        assert_eq!(prev.boot_count, 1);
        assert_eq!(prev.crash_count, 0);

        // Boot 2: WDT reset after 800 s of running.
        let next = prev.record_boot(ResetReason::WatchdogTimer, 0x07, 800);
        let slot = next_free_slot(&sector).unwrap();
        sector[slot * RECORD_LEN..slot * RECORD_LEN + RECORD_LEN]
            .copy_from_slice(&encode(&next));
        prev = next;
        assert_eq!(prev.boot_count, 2);
        assert_eq!(prev.crash_count, 1);
        assert_eq!(prev.last_uptime_seconds, 800);
        assert_eq!(prev.last_reason, ResetReason::WatchdogTimer);

        // Boot 3: clean recovery, 3600 s uptime.
        let next = prev.record_boot(ResetReason::PowerOn, 0x01, 3600);
        let slot = next_free_slot(&sector).unwrap();
        sector[slot * RECORD_LEN..slot * RECORD_LEN + RECORD_LEN]
            .copy_from_slice(&encode(&next));
        prev = next;
        assert_eq!(prev.boot_count, 3);
        assert_eq!(prev.crash_count, 1);
        assert_eq!(prev.last_uptime_seconds, 3600);
        assert_eq!(prev.last_reason, ResetReason::PowerOn);

        // Re-scan: latest record wins.
        let (state, slot) = scan_latest(&sector).unwrap();
        assert_eq!(state, prev);
        assert_eq!(slot, 2);
    }

    extern crate alloc;

    /// Cross-language byte-equality vector. Rust `encode()` of this state
    /// must match `tools/bootstat-gen.py` byte-for-byte. If this test
    /// fails, the host script and the firmware decoder have diverged —
    /// fix one or the other before shipping.
    ///
    /// Source: `python tools/bootstat-gen.py --seq 50 --boot-count 50
    /// --crash-count 2 --uptime-hours 480 --last-uptime-seconds 3600
    /// --reason watchdog --reason-raw 0x07 --out -` (CRC 0xD1473D62).
    #[test]
    fn cross_language_byte_vector_python() {
        let state = BootStatus {
            seq: 50,
            boot_count: 50,
            crash_count: 2,
            uptime_hours: 480,
            last_uptime_seconds: 3600,
            last_panic_pc: 0,
            last_reason: ResetReason::WatchdogTimer,
            last_reason_raw: 0x07,
        };
        let blob = encode(&state);
        let expected: [u8; RECORD_LEN] = [
            // header: magic "BSTA", v1, reserved 0, payload_len = 0x0034
            0x42, 0x53, 0x54, 0x41, 0x01, 0x00, 0x34, 0x00,
            // seq=50
            0x32, 0x00, 0x00, 0x00,
            // boot_count=50
            0x32, 0x00, 0x00, 0x00,
            // crash_count=2
            0x02, 0x00, 0x00, 0x00,
            // uptime_hours=480
            0xE0, 0x01, 0x00, 0x00,
            // last_uptime_seconds=3600
            0x10, 0x0E, 0x00, 0x00,
            // last_panic_pc=0
            0x00, 0x00, 0x00, 0x00,
            // last_reason=6 (WatchdogTimer), reason_raw=0x07, then 26 reserved zero bytes
            0x06, 0x07, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // crc32 LE = 0xD1473D62
            0x62, 0x3D, 0x47, 0xD1,
        ];
        assert_eq!(blob, expected);
    }
}
