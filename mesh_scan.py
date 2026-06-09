#!/usr/bin/env python3
"""
LoRa Mesh Scanner

Privacy-respecting live / recorded traffic scanner for Meshtastic-style LoRa meshes.

Mirrors the design and privacy features of the Bluetooth BLE scanner:
- --traffic / -T : continuous live packet view
- --detailed / -d : full acoustics + babbling brook structure
- --privacy / -p : redacts node IDs (to DEV-XXXXXXXX pseudonyms), text, payloads
- --map-file : exports real node ID -> pseudonym mapping (for controlled environments you own)
- --log-file : structured logging (privacy-safe JSONL when -p used)

Usage examples:
  python mesh_scan.py
  python mesh_scan.py --traffic
  python mesh_scan.py -T -d -p --log-file mesh-traffic.jsonl --map-file mesh-map.json
  python mesh_scan.py --file mesh_packets.jsonl --traffic --privacy
  python mesh_scan.py --port COM5 --traffic   # live from radio (requires meshtastic lib + radio)

The tool works great on recorded JSONL (from target-mesh-transponder listen --record)
and can also subscribe live if a local node is reachable.
"""

import argparse
import asyncio
import datetime as dt
import hashlib
import json
import os
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Deque, Any

# --- Optional rich ---
RICH_AVAILABLE = False
try:
    from rich.console import Console
    from rich.table import Table
    from rich.live import Live
    from rich import box
    RICH_AVAILABLE = True
except Exception:
    RICH_AVAILABLE = False

# --- Optional meshtastic for live interface ---
MESHTASTIC_AVAILABLE = False
try:
    import meshtastic
    import meshtastic.serial_interface
    import meshtastic.tcp_interface
    from meshtastic import BROADCAST_ADDR
    from pubsub import pub
    MESHTASTIC_AVAILABLE = True
except Exception:
    MESHTASTIC_AVAILABLE = False

# --- Optional watchdog for robust file tailing ---
WATCHDOG_AVAILABLE = False
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    WATCHDOG_AVAILABLE = True
except Exception:
    WATCHDOG_AVAILABLE = False


@dataclass
class MeshPacket:
    """Normalized packet for display / logging."""
    ts: dt.datetime
    from_id: str
    to_id: str
    acoustics: Dict[str, Any]
    acoustics_str: str
    babbling_brook: Dict[str, Any]
    port: str
    text: Optional[str]
    payload_hex: Optional[str]
    raw: Dict[str, Any] = field(default_factory=dict)


def format_ts(t: dt.datetime, detailed: bool = False) -> str:
    if detailed:
        return t.strftime("%H:%M:%S.%f")[:-3]
    return t.strftime("%H:%M:%S")


def format_node(node_id: str) -> str:
    """Keep short and readable."""
    if not node_id:
        return "?"
    if node_id.startswith("!"):
        return node_id[:9]  # !a1b2c3d4 style
    return node_id[:12]


class MeshScanner:
    def __init__(self, privacy: bool = False, map_file: Optional[str] = None,
                 log_file: Optional[str] = None, detailed: bool = False,
                 filter_text: Optional[str] = None):
        self.privacy = privacy
        self.map_file = map_file
        self.log_file = log_file
        self.detailed = detailed
        self.filter_text = filter_text.lower() if filter_text else None

        self._log_handle = None
        self.pseudonyms: Dict[str, str] = {}  # real node id -> DEV-XXXX
        self.packets: Deque[MeshPacket] = deque(maxlen=100)
        self._stop_event = asyncio.Event()
        self.console = Console() if RICH_AVAILABLE else None
        self._packet_count = 0

    def _get_pseudonym(self, node_id: str) -> str:
        if not self.privacy or not node_id or node_id in ("^all", "?", "BROADCAST"):
            return node_id or "?"
        if node_id not in self.pseudonyms:
            digest = hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:8]
            self.pseudonyms[node_id] = f"DEV-{digest.upper()}"
            self._write_map()
        return self.pseudonyms[node_id]

    def _redact_text(self, text: Optional[str]) -> Optional[str]:
        if not self.privacy or not text:
            return text
        return "(redacted)"

    def _redact_hex(self, hexstr: Optional[str]) -> str:
        if not hexstr:
            return "(none)"
        if not self.privacy:
            return hexstr[:40] + ("..." if len(hexstr) > 40 else "")
        return f"(redacted, {len(hexstr)//2} bytes)"

    def _write_map(self):
        if not (self.privacy and self.map_file and self.pseudonyms):
            return
        try:
            data = {
                "generated": dt.datetime.now().isoformat(),
                "note": "Real LoRa mesh node IDs (fromId/toId, names, !hex) mapped to pseudonyms. Use only when you control the devices.",
                "pseudonym_format": "DEV-<8-hex>",
                "mappings": dict(self.pseudonyms),
            }
            with open(self.map_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, sort_keys=True)
        except Exception:
            pass

    def _should_include(self, pkt: MeshPacket) -> bool:
        if not self.filter_text:
            return True
        hay = " ".join([
            pkt.from_id or "",
            pkt.to_id or "",
            pkt.port or "",
            pkt.text or "",
            str(pkt.babbling_brook),
        ]).lower()
        return self.filter_text in hay

    def _normalize_packet(self, raw: Dict[str, Any]) -> Optional[MeshPacket]:
        """Normalize both live meshtastic packets and recorded JSONL records."""
        try:
            if "acoustics" in raw and "babbling_brook" in raw:
                # Recorded structured format
                ac = raw.get("acoustics", {})
                brook = raw.get("babbling_brook", {})
                frm = raw.get("from") or raw.get("fromId") or "?"
                to = raw.get("to") or raw.get("toId") or "?"
                ts = dt.datetime.fromisoformat(raw.get("ts", dt.datetime.now().isoformat()))
                port = brook.get("port", "UNKNOWN")
                text = brook.get("text")
                payload_hex = brook.get("payload_hex")
                ac_str = raw.get("acoustics_str", "")
            else:
                # Live meshtastic packet (or flat record)
                frm = raw.get("fromId") or raw.get("from") or str(raw.get("from", "?"))
                to = raw.get("toId") or raw.get("to") or str(raw.get("to", "?"))
                ts = dt.datetime.now()
                if isinstance(raw.get("rxTime"), (int, float)):
                    ts = dt.datetime.fromtimestamp(raw["rxTime"])

                port = str(raw.get("portnum", raw.get("decoded", {}).get("portnum", "UNKNOWN")))
                text = None
                payload_hex = None

                decoded = raw.get("decoded", {})
                if decoded.get("text"):
                    text = decoded["text"]
                if decoded.get("payload"):
                    try:
                        payload_hex = decoded["payload"].hex() if hasattr(decoded["payload"], "hex") else str(decoded["payload"])
                    except Exception:
                        payload_hex = str(decoded.get("payload"))

                ac = {
                    "snr": raw.get("rxSnr") or raw.get("snr"),
                    "rssi": raw.get("rxRssi") or raw.get("rssi"),
                    "hops": raw.get("hopLimit") or raw.get("hops"),
                }
                ac_str = f"SNR={ac.get('snr')} RSSI={ac.get('rssi')} hops={ac.get('hops')}"

                brook = {
                    "port": port,
                    "text": text,
                    "payload_hex": payload_hex,
                }

            pkt = MeshPacket(
                ts=ts,
                from_id=str(frm),
                to_id=str(to),
                acoustics=ac,
                acoustics_str=ac_str,
                babbling_brook=brook,
                port=port,
                text=text,
                payload_hex=payload_hex,
                raw=raw,
            )
            return pkt
        except Exception:
            return None

    def process_packet(self, raw: Dict[str, Any]):
        pkt = self._normalize_packet(raw)
        if not pkt:
            return
        if not self._should_include(pkt):
            return

        # Apply privacy redaction for display / logging
        red_from = self._get_pseudonym(pkt.from_id)
        red_to = self._get_pseudonym(pkt.to_id)
        red_text = self._redact_text(pkt.text)
        red_hex = self._redact_hex(pkt.payload_hex)

        # Create redacted view for logs when privacy on
        display_p = MeshPacket(
            ts=pkt.ts,
            from_id=red_from,
            to_id=red_to,
            acoustics=pkt.acoustics,
            acoustics_str=pkt.acoustics_str,
            babbling_brook={
                **pkt.babbling_brook,
                "text": red_text,
                "payload_hex": red_hex if not self.privacy else "(redacted)",
            },
            port=pkt.port,
            text=red_text,
            payload_hex=red_hex,
            raw=pkt.raw,
        )

        self.packets.append(display_p)
        self._packet_count += 1

        # Log
        if self._log_handle:
            log_rec = {
                "ts": pkt.ts.isoformat(),
                "from": red_from,
                "to": red_to,
                "acoustics": pkt.acoustics,
                "port": pkt.port,
                "text": red_text,
                "payload_hex": red_hex if self.privacy else pkt.payload_hex,
            }
            try:
                self._log_handle.write(json.dumps(log_rec, separators=(",", ":")) + "\n")
                self._log_handle.flush()
            except Exception:
                pass

    async def traffic_from_file(self, path: str):
        """Tail a JSONL file (recorded mesh packets)."""
        path = Path(path).expanduser()
        if not path.exists():
            print(f"No file at {path}. Falling back to demo mode if available.")
            # simple demo injection
            demo_packets = [
                {"from": "!11223344", "to": "^all", "acoustics": {"snr": 12, "rssi": -65, "hops": 1},
                 "babbling_brook": {"port": "TEXT_MESSAGE_APP", "text": "Hello from the mesh"}},
            ]
            for p in demo_packets:
                self.process_packet(p)
                await asyncio.sleep(0.3)
            return

        print(f"Tailing {path} for mesh traffic (Ctrl+C to stop)...")

        # Simple tail (good enough). For production would use watchdog.
        last_size = path.stat().st_size
        while not self._stop_event.is_set():
            try:
                current_size = path.stat().st_size
                if current_size > last_size:
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        f.seek(last_size)
                        for line in f:
                            line = line.strip()
                            if line:
                                try:
                                    rec = json.loads(line)
                                    self.process_packet(rec)
                                except Exception:
                                    pass
                    last_size = current_size
            except Exception:
                pass
            await asyncio.sleep(0.4)

    async def traffic_live(self, interface):
        """Live subscription via meshtastic (if available)."""
        if not MESHTASTIC_AVAILABLE:
            print("meshtastic library not available. Install with: pip install meshtastic")
            return

        print("Subscribing to live mesh packets (Ctrl+C to stop)...")

        def on_receive(packet, interface=None):
            try:
                self.process_packet(packet)
            except Exception:
                pass

        pub.subscribe(on_receive, "meshtastic.receive")

        # Keep alive
        while not self._stop_event.is_set():
            await asyncio.sleep(1)

    async def run_traffic(self, file_path: Optional[str] = None, port: Optional[str] = None, host: Optional[str] = None):
        """Main traffic loop."""
        if self.privacy:
            print("\U0001f512 Privacy mode ENABLED — node IDs pseudonymized, sensitive content redacted.\n")

        if self.log_file:
            try:
                self._log_handle = open(self.log_file, "a", encoding="utf-8")
                self._log_handle.write(f"# LoRa mesh traffic log started {dt.datetime.now().isoformat()}\n")
            except Exception as ex:
                print(f"Warning: could not open log {self.log_file}: {ex}")

        try:
            if port or host:
                if not MESHTASTIC_AVAILABLE:
                    print("Live radio mode requires 'meshtastic' package.")
                    return
                iface = None
                try:
                    if port:
                        iface = meshtastic.serial_interface.SerialInterface(port)
                    else:
                        iface = meshtastic.tcp_interface.TCPInterface(host)
                    await self.traffic_live(iface)
                finally:
                    if iface:
                        iface.close()
            else:
                # File / recorded mode (most common for "scanner" on existing corpus)
                target = file_path or str(Path.home() / "mesh_packets.jsonl")
                await self.traffic_from_file(target)
        finally:
            if self._log_handle:
                try:
                    self._log_handle.write(f"# Log ended {dt.datetime.now().isoformat()}\n")
                    self._log_handle.close()
                except Exception:
                    pass
            if self.privacy and self.map_file:
                print(f"Map file written to: {self.map_file}")

    def print_recent(self, count: int = 20):
        """Simple table dump of recent packets (used for non-live or summary)."""
        if not RICH_AVAILABLE:
            print("Install rich for nice tables: pip install rich")
            return
        table = Table(title="Recent LoRa Mesh Packets (privacy redacted where enabled)", box=box.SIMPLE_HEAVY)
        table.add_column("Time", style="dim")
        table.add_column("From", style="cyan")
        table.add_column("To", style="cyan")
        table.add_column("Acoustics", style="yellow")
        table.add_column("Port", style="magenta")
        table.add_column("Content", style="green")

        for p in list(self.packets)[-count:]:
            content = p.text or (p.babbling_brook.get("preview") if isinstance(p.babbling_brook, dict) else "") or ""
            if self.privacy and content and not content.startswith("(redacted)"):
                content = "(redacted)"
            table.add_row(
                format_ts(p.ts, self.detailed),
                p.from_id,
                p.to_id,
                p.acoustics_str,
                p.port,
                str(content)[:60],
            )
        self.console.print(table) if self.console else print("No console")


async def main():
    parser = argparse.ArgumentParser(description="LoRa Mesh Traffic Scanner (privacy focused)")
    parser.add_argument("--file", type=str, default=None, help="Path to mesh_packets.jsonl (default ~/mesh_packets.jsonl)")
    parser.add_argument("--port", type=str, default=None, help="Serial port for live radio (e.g. COM5 or /dev/ttyUSB0)")
    parser.add_argument("--host", type=str, default=None, help="TCP host for live node (e.g. 192.168.4.1)")
    parser.add_argument("--traffic", "-T", action="store_true", help="Continuous live traffic view (like BT --traffic)")
    parser.add_argument("--detailed", "-d", action="store_true", help="Show full packet structure")
    parser.add_argument("--privacy", "-p", action="store_true", help="Redact node IDs (to DEV- pseudonyms), text, and payloads")
    parser.add_argument("--log-file", type=str, default=None, help="Append structured packet records")
    parser.add_argument("--map-file", type=str, default=None, help="Write real node ID -> pseudonym map (use with --privacy)")
    parser.add_argument("--filter", "-f", type=str, default=None, help="Substring filter on node/port/text")
    parser.add_argument("--timeout", "-t", type=float, default=None, help="Run for N seconds then exit")
    parser.add_argument("--json", "-j", action="store_true", help="Output last packets as JSON")
    args = parser.parse_args()

    scanner = MeshScanner(
        privacy=args.privacy,
        map_file=args.map_file,
        log_file=args.log_file,
        detailed=args.detailed,
        filter_text=args.filter,
    )

    if args.traffic or args.port or args.host or not args.json:
        task = asyncio.create_task(scanner.run_traffic(
            file_path=args.file,
            port=args.port,
            host=args.host,
        ))
        if args.timeout:
            await asyncio.sleep(args.timeout)
            scanner._stop_event.set()
        try:
            await task
        except KeyboardInterrupt:
            scanner._stop_event.set()
            await asyncio.sleep(0.1)
    else:
        # One-shot / json mode on existing file
        target = args.file or str(Path.home() / "mesh_packets.jsonl")
        # simple load
        if Path(target).exists():
            with open(target, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    try:
                        rec = json.loads(line.strip())
                        scanner.process_packet(rec)
                    except Exception:
                        pass
        if args.json:
            out = []
            for p in list(scanner.packets)[-50:]:
                out.append({
                    "ts": p.ts.isoformat(),
                    "from": p.from_id,
                    "to": p.to_id,
                    "acoustics": p.acoustics,
                    "port": p.port,
                    "text": p.text,
                })
            print(json.dumps(out, indent=2))
        else:
            scanner.print_recent()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")
