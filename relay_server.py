import os
import asyncio
import hashlib
import base64
import struct
from collections import defaultdict

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ROOMS = defaultdict(set)


def make_accept_key(sec_key: str) -> str:
    sha1 = hashlib.sha1((sec_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(sha1).decode("ascii")


async def ws_read_frame(reader: asyncio.StreamReader):
    header = await reader.readexactly(2)
    b1, b2 = header[0], header[1]
    opcode = b1 & 0x0F
    masked = (b2 & 0x80) != 0
    length = b2 & 0x7F

    if length == 126:
        ext = await reader.readexactly(2)
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = await reader.readexactly(8)
        length = struct.unpack("!Q", ext)[0]

    if length > 8 * 1024 * 1024:
        raise ValueError("Frame too large")

    mask_key = await reader.readexactly(4) if masked else b""
    payload = await reader.readexactly(length) if length > 0 else b""

    if masked and payload:
        p_int = int.from_bytes(payload, "little")
        m_stream = (mask_key * ((length // 4) + 1))[:length]
        m_int = int.from_bytes(m_stream, "little")
        payload = (p_int ^ m_int).to_bytes(length, "little")

    return opcode, payload


def ws_build_frame(opcode: int, payload: bytes) -> bytes:
    length = len(payload)
    first = 0x80 | (opcode & 0x0F)
    if length < 126:
        header = struct.pack("!BB", first, length)
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", first, 126, length)
    else:
        header = struct.pack("!BBQ", first, 127, length)
    return header + payload


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    room_id = None
    try:
        raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        lines = raw_req.decode("utf-8", errors="ignore").split("\r\n")
        if not lines:
            return

        req_line = lines[0]
        parts = req_line.split(" ")
        path = parts[1] if len(parts) >= 2 else "/"

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if headers.get("upgrade", "").lower() != "websocket":
            body = b"DiscordShare WebSocket Relay OK\n"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            writer.write(resp)
            await writer.drain()
            return

        sec_key = headers.get("sec-websocket-key", "")
        if not sec_key:
            return

        accept_key = make_accept_key(sec_key)
        handshake = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept_key}\r\n\r\n"
        ).encode("ascii")
        writer.write(handshake)
        await writer.drain()

        room_id = path.strip("/") or "default"
        ROOMS[room_id].add(writer)

        while True:
            opcode, payload = await ws_read_frame(reader)
            if opcode == 8:  # Close
                try:
                    writer.write(ws_build_frame(8, b""))
                    await writer.drain()
                except Exception:
                    pass
                break
            elif opcode == 9:  # Ping
                writer.write(ws_build_frame(10, payload))
                await writer.drain()
            elif opcode in (1, 2):  # Text or Binary relay
                frame = ws_build_frame(opcode, payload)
                dead = []
                for peer in list(ROOMS[room_id]):
                    if peer is not writer:
                        try:
                            peer.write(frame)
                        except Exception:
                            dead.append(peer)
                for peer in dead:
                    ROOMS[room_id].discard(peer)

                for peer in list(ROOMS[room_id]):
                    if peer is not writer:
                        try:
                            await peer.drain()
                        except Exception:
                            ROOMS[room_id].discard(peer)
    except Exception:
        pass
    finally:
        if room_id and writer in ROOMS[room_id]:
            ROOMS[room_id].discard(writer)
            if not ROOMS[room_id]:
                ROOMS.pop(room_id, None)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    port = int(os.environ.get("PORT", "8000"))
    server = await asyncio.start_server(handle_client, "0.0.0.0", port)
    print(f"[RELAY] WebSocket Relay listening on 0.0.0.0:{port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
