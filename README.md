# ps5-blu-point-esp32

A standalone **WT32-ETH01 (ESP32)** port of the PS5 DHCPv6 pre-auth RCE
exploit chain. The goal is a self-contained hardware dongle: plug it into the
PS5's LAN, and the ESP32 replaces the PC that normally runs the exploit —
serving the DHCPv6 conversation, the TCP pivot, the KASLR leak, the relapse
kernel exploit, and the on-console payload hosting.

> **Educational / archival.** The underlying vulnerability was patched by Sony
> in system software **14.42**. This exists to document and preserve the
> technique on an embedded target. Use only on hardware you own.

## Status

The exploit **core is a C reimplementation** of the original Python tooling,
verified **byte-for-byte** against it on the host:

| Stage                     | Host parity |
|---------------------------|-------------|
| Packet crafters, ROP, KASLR leak | 309 artifacts identical, 44 firmwares |
| Relapse ROP stage builders | 1292 artifacts identical, 34 firmwares |
| Orchestrator deterministic builders | 103 artifacts identical, 34 firmwares |

The ESP-IDF device layer (Ethernet/RMII bring-up, ICMPv6 Router Advertisement,
DHCPv6 server, TCP pivot) is written but **needs hardware to validate**. See
[`PORT.md`](PORT.md) for the full design, firmware coverage, and remaining
work.

## Layout

- `components/blupoint/` — the portable exploit core (C). Firmware offset
  tables are baked in (`bp_offsets_gen.c`), so the firmware build needs no
  Python at runtime.
- `main/` — ESP-IDF application: Ethernet + RA + DHCPv6 server + TCP pivot.
- `external/` — embedded payload binaries (kexp, elfldr, post-escalation
  shellcode) flashed into the image.
- `tools/` — regenerate and verify the baked offset tables from the source
  offset data (`offsets.py`, `chains/relapse_offsets.py`).
- `host_test/` — byte-for-byte parity harness. The C dumpers build standalone;
  the Python reference (`ref_*.py`) additionally needs the upstream
  `ps5-blu-point` Python modules on `PYTHONPATH` to run the full comparison.

## Build (firmware)

Requires ESP-IDF. From the project root:

```sh
idf.py set-target esp32
idf.py build flash monitor
```

## Verify offset tables (no compiler needed)

```sh
python tools/verify_c_offsets.py
```

## Credits

This port stands on others' work:

- **Gl0ttis** — the original [`ps5-blu-point`](https://github.com/Gl0ttis/ps5-blu-point)
  DHCPv6 pre-auth RCE and the firmware offset tables.
- **wobkot** — the kexp kernel-exploit stage and the elfldr loader
  (`external/wobkot-*.bin`, `external/post_esc.*`,
  `external/post_return_repair.*`).

The ESP32 port, the C reimplementation, and the parity harness are new work in
this repository.

## License

MIT for the port's own code; bundled third-party components keep their original
authors' rights. See [`LICENSE`](LICENSE) for the full terms and the
third-party breakdown.
