"""
bootstat-gen.py — produce a 64-byte boot-status record in the on-flash
format defined by `esp-p4-bootstat/src/lib.rs`. Useful for:

  * Seeding a known initial state on a brand-new board.
  * Reproducing a specific "this device has crashed N times" diagnostic
    state on bench so the service-token MQTT path can be tested.
  * Manually inspecting / re-creating one record after a partition
    salvage.

Usage:

    # A blank record (counters at 0, reason unknown).
    python tools/bootstat-gen.py --out bootstat.bin

    # Simulate "this board has booted 50 times, 2 of them were watchdog
    # resets, last run lasted 3600 s, 480 hours of accumulated uptime".
    python tools/bootstat-gen.py \\
        --seq 50 \\
        --boot-count 50 --crash-count 2 \\
        --uptime-hours 480 --last-uptime-seconds 3600 \\
        --reason watchdog --reason-raw 0x07 \\
        --out bootstat.bin

Then write to flash @ 0x10000 (the canonical bootstat partition offset
in the example partition CSV):

    espflash write-bin --chip esp32p4 -p COM5 0x10000 bootstat.bin

The blob is exactly RECORD_LEN (64) bytes — one record. The bootstat
partition is one 4 KB sector, so flashing 64 bytes to 0x10000 leaves
slots 1..63 still 0xFF (free) and the bootloader's next append lands
in slot 1 without touching this seed record.
"""
import argparse
import struct
import sys
import zlib

MAGIC: bytes = b"BSTA"
VERSION: int = 1
HEADER_LEN: int = 8
PAYLOAD_LEN: int = 52
RECORD_LEN: int = HEADER_LEN + PAYLOAD_LEN + 4  # 64

# Must match `ResetReason` discriminants in src/lib.rs.
REASON_NAMES: dict[str, int] = {
    "unknown": 0,
    "power-on": 1,
    "poweron": 1,
    "brownout": 2,
    "external-reset": 3,
    "external": 3,
    "sw-reset": 4,
    "software": 4,
    "deep-sleep-wake": 5,
    "deepsleep": 5,
    "watchdog": 6,
    "wdt": 6,
    "panic": 7,
    "jtag": 8,
    "intrusion": 9,
}


def parse_u32(s: str) -> int:
    v = int(s, 0)
    if not (0 <= v <= 0xFFFFFFFF):
        sys.exit(f"error: {s!r} does not fit in u32")
    return v


def parse_u8(s: str) -> int:
    v = int(s, 0)
    if not (0 <= v <= 0xFF):
        sys.exit(f"error: {s!r} does not fit in u8")
    return v


def main() -> None:
    ap = argparse.ArgumentParser(
        description="ESP32-P4 bootstat partition record generator"
    )
    ap.add_argument("--seq", type=parse_u32, default=0,
                    help="monotonic sequence value (u32). Bootloader picks max seq on scan.")
    ap.add_argument("--boot-count", type=parse_u32, default=0)
    ap.add_argument("--crash-count", type=parse_u32, default=0)
    ap.add_argument("--uptime-hours", type=parse_u32, default=0,
                    help="accumulated lifetime hours (u32 saturating).")
    ap.add_argument("--last-uptime-seconds", type=parse_u32, default=0,
                    help="uptime of the run that just ended.")
    ap.add_argument("--last-panic-pc", type=parse_u32, default=0,
                    help="captured PC at last panic; 0 if N/A.")
    ap.add_argument(
        "--reason",
        default="unknown",
        choices=sorted(set(REASON_NAMES.keys())),
        help="normalized reset-reason name. See REASON_NAMES in this script.",
    )
    ap.add_argument("--reason-raw", type=parse_u8, default=0,
                    help="raw chip-reset cause register byte (u8).")
    ap.add_argument("--out", required=True, help="output path for the binary record")
    args = ap.parse_args()

    reason = REASON_NAMES[args.reason]

    # Header
    header = MAGIC + bytes([VERSION, 0]) + struct.pack("<H", PAYLOAD_LEN)
    assert len(header) == HEADER_LEN

    # Payload — must mirror src/lib.rs `encode()` byte-for-byte.
    payload = struct.pack(
        "<IIIIIIBB",
        args.seq,
        args.boot_count,
        args.crash_count,
        args.uptime_hours,
        args.last_uptime_seconds,
        args.last_panic_pc,
        reason,
        args.reason_raw,
    )
    # Pad with reserved zeros up to PAYLOAD_LEN.
    payload += b"\x00" * (PAYLOAD_LEN - len(payload))
    assert len(payload) == PAYLOAD_LEN, f"payload {len(payload)} != {PAYLOAD_LEN}"

    body = header + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    blob = body + struct.pack("<I", crc)
    assert len(blob) == RECORD_LEN, f"record {len(blob)} != {RECORD_LEN}"

    with open(args.out, "wb") as f:
        f.write(blob)

    print(f"wrote {args.out} ({len(blob)} bytes, crc=0x{crc:08X})")
    print(f"  seq                 = {args.seq}")
    print(f"  boot_count          = {args.boot_count}")
    print(f"  crash_count         = {args.crash_count}")
    print(f"  uptime_hours        = {args.uptime_hours}")
    print(f"  last_uptime_seconds = {args.last_uptime_seconds}")
    print(f"  last_panic_pc       = 0x{args.last_panic_pc:08X}")
    print(f"  last_reason         = {args.reason} ({reason})")
    print(f"  last_reason_raw     = 0x{args.reason_raw:02X}")


if __name__ == "__main__":
    main()
