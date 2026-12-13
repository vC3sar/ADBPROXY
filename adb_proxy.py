#!/usr/bin/env python3
"""Proxy transparente para el smart socket de ADB.

El proxy no interpreta ni modifica el tráfico: cada byte se reenvía al otro
extremo y se guarda en un fichero .raw. Además intenta identificar comandos
smart-socket y paquetes del protocolo de transporte de ADB para mostrarlos en
events.jsonl.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import socket
import struct
import threading
import uuid
from pathlib import Path


ADB_COMMANDS = {
    0x4E584E43: "CNXN",
    0x48545541: "AUTH",
    0x4E45504F: "OPEN",
    0x59414B4F: "OKAY",
    0x45534C43: "CLSE",
    0x45545257: "WRTE",
    0x434E5953: "SYNC",
}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="milliseconds")


def safe_text(data: bytes, limit: int = 256) -> str:
    return data[:limit].decode("utf-8", errors="replace")


class AdbDecoder:
    """Decodificador best-effort. El volcado RAW sigue siendo la fuente exacta."""

    def __init__(self, direction: str):
        self.direction = direction
        self.buffer = bytearray()
        self.mode = "smart"

    def feed(self, data: bytes) -> list[dict]:
        self.buffer.extend(data)
        frames: list[dict] = []

        while True:
            if self.mode == "smart":
                if len(self.buffer) < 4:
                    break
                prefix = bytes(self.buffer[:4])
                try:
                    size = int(prefix.decode("ascii"), 16)
                except ValueError:
                    self.mode = "transport"
                    continue
                if size > 64 * 1024 * 1024:
                    self.mode = "transport"
                    continue
                if len(self.buffer) < 4 + size:
                    break
                payload = bytes(self.buffer[4 : 4 + size])
                del self.buffer[: 4 + size]
                frames.append(
                    {
                        "protocol": "smart-socket",
                        "length": size,
                        "command": safe_text(payload, 1024),
                        "payload_sha256": hashlib.sha256(payload).hexdigest(),
                    }
                )
                # host:transport cambia el flujo siguiente a paquetes ADB.
                if payload.startswith(b"host:transport") or payload.startswith(
                    b"host:emulator"
                ):
                    self.mode = "transport"
                continue

            if len(self.buffer) < 24:
                break
            command, arg0, arg1, data_length, checksum, magic = struct.unpack(
                "<6I", self.buffer[:24]
            )
            name = ADB_COMMANDS.get(command)
            if name is None or magic != (command ^ 0xFFFFFFFF) or data_length > 64 * 1024 * 1024:
                # No podemos sincronizar con seguridad; conserva los bytes y
                # vuelve a buscar un smart-socket en una futura lectura.
                self.mode = "smart"
                continue
            if len(self.buffer) < 24 + data_length:
                break
            payload = bytes(self.buffer[24 : 24 + data_length])
            del self.buffer[: 24 + data_length]
            frames.append(
                {
                    "protocol": "transport",
                    "command": name,
                    "arg0": arg0,
                    "arg1": arg1,
                    "length": data_length,
                    "checksum": checksum,
                    "payload_sha256": hashlib.sha256(payload).hexdigest(),
                    "payload_preview": safe_text(payload),
                }
            )

        return frames


class Capture:
    def __init__(self, root: Path, peer: str):
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.directory = root / f"session-{stamp}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self.directory.mkdir(parents=True, exist_ok=False)
        self.events = (self.directory / "events.jsonl").open("w", encoding="utf-8")
        self.raw = {
            "client->adb": (self.directory / "client-to-adb.raw").open("wb"),
            "adb->client": (self.directory / "adb-to-client.raw").open("wb"),
        }
        self.lock = threading.RLock()
        self.decoders = {direction: AdbDecoder(direction) for direction in self.raw}
        self.event(
            "session",
            {
                "peer": peer,
                "raw_files": {
                    direction: str(file.name) for direction, file in self.raw.items()
                },
            },
        )

    def event(self, kind: str, data: dict):
        record = {"time": now_iso(), "kind": kind, **data}
        with self.lock:
            self.events.write(json.dumps(record, ensure_ascii=False) + "\n")
            self.events.flush()

    def write(self, direction: str, data: bytes):
        with self.lock:
            self.raw[direction].write(data)
            self.raw[direction].flush()
        self.event(
            "chunk",
            {
                "direction": direction,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "base64": base64.b64encode(data).decode("ascii"),
            },
        )
        for frame in self.decoders[direction].feed(data):
            self.event("frame", {"direction": direction, **frame})
            printable = frame.get("command", frame.get("protocol", "frame"))
            print(f"[{direction}] {printable} ({frame.get('length', 0)} bytes)", flush=True)

    def close(self):
        with self.lock:
            self.event("close", {})
            self.events.close()
            for file in self.raw.values():
                file.close()


def relay(source: socket.socket, target: socket.socket, direction: str, capture: Capture):
    try:
        while True:
            data = source.recv(64 * 1024)
            if not data:
                break
            capture.write(direction, data)
            target.sendall(data)
    except (ConnectionResetError, BrokenPipeError, OSError) as exc:
        capture.event("relay-error", {"direction": direction, "error": repr(exc)})
    finally:
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(client: socket.socket, address, upstream_host: str, upstream_port: int, root: Path):
    peer = f"{address[0]}:{address[1]}"
    try:
        capture = Capture(root, peer)
    except Exception as exc:
        print(f"No se pudo crear la captura para {peer}: {exc!r}", flush=True)
        client.close()
        return
    upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        upstream.connect((upstream_host, upstream_port))
        capture.event("connected", {"upstream": f"{upstream_host}:{upstream_port}"})
        threads = [
            threading.Thread(
                target=relay,
                args=(client, upstream, "client->adb", capture),
                daemon=True,
            ),
            threading.Thread(
                target=relay,
                args=(upstream, client, "adb->client", capture),
                daemon=True,
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    except OSError as exc:
        capture.event("connection-error", {"error": repr(exc)})
        print(f"No se pudo conectar con ADB en {upstream_host}:{upstream_port}: {exc}")
    finally:
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass
        capture.close()
        print(f"Captura guardada en: {capture.directory}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Proxy transparente y capturador de ADB")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=5038)
    parser.add_argument("--adb-host", default="127.0.0.1")
    parser.add_argument("--adb-port", type=int, default=5037)
    parser.add_argument("--log-dir", type=Path, default=Path("captures"))
    args = parser.parse_args()
    args.log_dir.mkdir(parents=True, exist_ok=True)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.listen_host, args.listen_port))
    server.listen(32)
    actual_listen_port = server.getsockname()[1]
    print(
        f"Proxy ADB escuchando en {args.listen_host}:{actual_listen_port} -> "
        f"{args.adb_host}:{args.adb_port}",
        flush=True,
    )
    print(f"Capturas: {args.log_dir.resolve()}", flush=True)
    try:
        while True:
            client, address = server.accept()
            threading.Thread(
                target=handle_client,
                args=(client, address, args.adb_host, args.adb_port, args.log_dir),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\nProxy detenido.")
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
