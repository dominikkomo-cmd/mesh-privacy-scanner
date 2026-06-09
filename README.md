# LoRa Mesh Scanner

Privacy-respecting live and recorded traffic scanner for Meshtastic-style LoRa meshes.

Built as the direct counterpart to the Bluetooth BLE privacy scanner.

## Features
- Continuous live traffic view of mesh packets (`--traffic`)
- Detailed acoustics (SNR/RSSI/hops) + full babbling brook (port, text, payload)
- Strong privacy mode (`--privacy`): node IDs → stable `DEV-XXXXXXXX` pseudonyms, text and payloads redacted
- Optional real node ID → pseudonym map export (`--map-file`) — only for environments you control
- Structured logging (`--log-file`) that is privacy-safe when `-p` is used
- Works on existing `mesh_packets.jsonl` recordings or live via meshtastic radio interface
- Rich tables when `rich` is installed
- Simple .bat launchers for Windows

## Installation

```powershell
cd lora-mesh-scanner
python -m pip install -r requirements.txt
```

For live radio support:
```powershell
pip install meshtastic
```

## Usage

Basic (on default ~/mesh_packets.jsonl):
```powershell
python mesh_scan.py
```

Continuous live traffic view (the main "scanner" mode):
```powershell
python mesh_scan.py --traffic
# or
python mesh_scan.py -T
```

Detailed + privacy (recommended for most situations):
```powershell
python mesh_scan.py --traffic --detailed --privacy
# short:
python mesh_scan.py -T -d -p
```

Privacy-safe logging + map for controlled correlation later:
```powershell
python mesh_scan.py -T -d -p --log-file mesh-traffic.jsonl --map-file mesh-map.json
```

Live from a radio (serial or WiFi):
```powershell
python mesh_scan.py --port COM5 --traffic --privacy
python mesh_scan.py --host 192.168.4.1 -T -p
```

Filter examples:
```powershell
python mesh_scan.py -T -f "CQ"
python mesh_scan.py -T -f "POSITION_APP" --privacy
```

## Privacy Mode (the important part)

Exactly like the Bluetooth scanner:

- Real node IDs (`!a1b2c3d4`, short names, etc.) become stable pseudonyms such as `DEV-0EDE222E`
- Text messages and sensitive fields in the "babbling brook" are replaced with `(redacted)`
- Raw payload hex is replaced with length info only
- JSONL logs (if any) contain only redacted data
- The `--map-file` exports the real ↔ pseudonym mapping **only** when you use `--privacy`

**When to use the map file:**
Only when you are scanning devices and nodes that **you own or fully control**. The map lets you correlate the privacy-safe logs back to real node IDs later.

The map is **never** produced unless `--privacy` is active.

This design lets you safely monitor, record, and analyze mesh traffic without permanently harvesting persistent identifiers from the air.

## Example Privacy-Mode Output

```
🔒 Privacy mode ENABLED — node IDs pseudonymized, names and raw payloads are redacted.

[16:24:26] DEV-72D68D18  ^all                      SNR=5.8 RSSI=-110 hops=1   TEXT_MESSAGE_APP
    text: (redacted)
```

The acoustics (signal quality) and high-level port information remain useful for analysis.

## Batch Launchers

- `mesh-scan.bat` — basic
- `mesh-traffic.bat` — continuous traffic
- `mesh-privacy-detailed.bat` — the recommended daily driver (traffic + detailed + privacy)

## Relationship to your other mesh tools

- `target-mesh-transponder.*` → the tool that actually talks to radios and produces the `mesh_packets.jsonl` this scanner consumes (via `listen --record`).
- `mesh-terminal/` → the interactive explorer / searcher for the same packet corpus.
- This scanner is the "live monitor + privacy redactor + map exporter" piece.

## Notes & Safety

- Running detailed traffic views (especially without `--privacy`) captures real node IDs and message content. Use `--privacy` by default.
- Position packets leak location. Privacy mode redacts the text/preview.
- The pseudonym mapping is deterministic within one run (same node always gets the same DEV- ID) so you can still do correlation across packets while the scan is live.

73 from the mesh.
