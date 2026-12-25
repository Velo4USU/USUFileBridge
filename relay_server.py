import os
import sys
import asyncio
import hashlib
import base64
import struct

WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ROOMS = {}


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    if not data or not mask:
        return data
    n = len(data)
    rep = (n // 4) + 2
    stream = (mask * rep)[:n]
    d_int = int.from_bytes(data, "little")
    s_int = int.from_bytes(stream, "little")
    return (d_int ^ s_int).to_bytes(n, "little")


def _build_server_frame(opcode: int, payload: bytes) -> bytes:
    length = len(payload)
    header = bytearray([0x80 | opcode])
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    return bytes(header) + payload


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    room = None
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
        lines = raw_head.decode("utf-8", errors="ignore").split("\r\n")
        if not lines:
            writer.close()
            return

        req_parts = lines[0].split()
        path = req_parts[1] if len(req_parts) >= 2 else "/"
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if headers.get("upgrade", "").lower() != "websocket":
            body = b"USUFileBridge WebSocket Relay OK"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            writer.write(resp)
            await writer.drain()
            writer.close()
            return

        ws_key = headers.get("sec-websocket-key", "")
        accept_src = (ws_key + WS_MAGIC).encode("utf-8")
        accept_key = base64.b64encode(hashlib.sha1(accept_src).digest()).decode("ascii")

        handshake = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_key}\r\n\r\n"
        ).encode("utf-8")
        writer.write(handshake)
        await writer.drain()

        room = path.strip("/") or "default"
        peers = ROOMS.setdefault(room, set())
        peers.add(writer)

        while True:
            hdr = await reader.readexactly(2)
            b1, b2 = hdr[0], hdr[1]
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F

            if length == 126:
                ext = await reader.readexactly(2)
                length = struct.unpack("!H", ext)[0]
            elif length == 127:
                ext = await reader.readexactly(8)
                length = struct.unpack("!Q", ext)[0]

            mask_key = await reader.readexactly(4) if masked else b""
            if length > 16 * 1024 * 1024:
                break

            payload = await reader.readexactly(length) if length > 0 else b""
            if masked and payload:
                payload = _xor_mask(payload, mask_key)

            if opcode == 0x08:
                break
            elif opcode == 0x09:
                writer.write(_build_server_frame(0x0A, payload))
                await writer.drain()
            elif opcode in (0x01, 0x02) and payload:
                out_frame = _build_server_frame(opcode, payload)
                dead = []
                for peer_writer in list(peers):
                    if peer_writer is writer:
                        continue
                    try:
                        peer_writer.write(out_frame)
                        await peer_writer.drain()
                    except Exception:
                        dead.append(peer_writer)
                for d in dead:
                    peers.discard(d)

    except Exception:
        pass
    finally:
        if room and room in ROOMS:
            ROOMS[room].discard(writer)
            if not ROOMS[room]:
                ROOMS.pop(room, None)
        try:
            writer.close()
        except Exception:
            pass


async def main():
    port = int(os.environ.get("PORT", "10000"))
    server = await asyncio.start_server(handle_client, "0.0.0.0", port)
    print(f"[RELAY] Listening on 0.0.0.0:{port}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
