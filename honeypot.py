#!/usr/bin/env python3
"""
No command is executed and no login ever succeeds. Events are written as JSON lines.
"""
import argparse
import asyncio
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

MAX_LINE = 1024      # bytes read per line
TIMEOUT = 20         # idle seconds before disconnect
MAX_CLIENTS = 100    # concurrent connections
PORTS = {"ssh": 2222, "ftp": 2121, "telnet": 2323, "http": 8080}


class Honeypot:
    def __init__(self, log_path):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.active = 0

    def log(self, session, event, **fields):
        record = {"timestamp": datetime.now(timezone.utc).isoformat(),
                  **session, "event": event, **fields}
        # json.dumps escapes control characters, which prevents log injection
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

    async def readline(self, reader):
        data = await asyncio.wait_for(reader.readline(), TIMEOUT)
        if not data:
            raise ConnectionError("client closed")
        return data[:MAX_LINE].decode("utf-8", errors="replace").strip()

    async def send(self, writer, text):
        writer.write(text.encode())
        await writer.drain()

    async def ssh(self, r, w, s):
        # Banner only: records the client version string, no SSH key exchange
        await self.send(w, "SSH-2.0-OpenSSH_8.9p1\r\n")
        self.log(s, "client_banner", data=await self.readline(r))

    async def ftp(self, r, w, s):
        await self.send(w, "220 FTP server ready\r\n")
        user = ""
        for _ in range(10):
            line = await self.readline(r)
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                await self.send(w, "331 Password required\r\n")
            elif cmd == "PASS":
                self.log(s, "login_attempt", username=user, password=arg)
                await self.send(w, "530 Login incorrect\r\n")
            elif cmd == "QUIT":
                await self.send(w, "221 Goodbye\r\n")
                return
            else:
                self.log(s, "command", data=line)
                await self.send(w, "530 Please log in\r\n")

    async def telnet(self, r, w, s):
        for _ in range(3):
            await self.send(w, "login: ")
            user = await self.readline(r)
            await self.send(w, "Password: ")
            password = await self.readline(r)
            self.log(s, "login_attempt", username=user, password=password)
            await self.send(w, "\r\nLogin incorrect\r\n")

    async def http(self, r, w, s):
        parts = (await self.readline(r)).split(" ")
        method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("INVALID", " ".join(parts))
        headers = {}
        for _ in range(50):
            line = await self.readline_allow_blank(r)
            if not line:
                break
            key, _, value = line.partition(":")
            headers[key.lower()] = value.strip()
        try:
            length = max(0, min(int(headers.get("content-length", 0)), MAX_LINE))
        except ValueError:
            length = 0
        body = ""
        if length:
            raw = await asyncio.wait_for(r.readexactly(length), TIMEOUT)
            body = raw.decode("utf-8", errors="replace")
        self.log(s, "http_request", method=method, path=path,
                 user_agent=headers.get("user-agent", ""), body=body)
        await self.send(w, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n"
                           "Connection: close\r\n\r\nNot Found")

    async def readline_allow_blank(self, reader):
        data = await asyncio.wait_for(reader.readline(), TIMEOUT)
        return data[:MAX_LINE].decode("utf-8", errors="replace").strip()

    def handler(self, service, port):
        async def handle(reader, writer):
            if self.active >= MAX_CLIENTS:
                writer.close()
                return
            self.active += 1
            peer = writer.get_extra_info("peername")
            s = {"session_id": uuid.uuid4().hex[:12], "service": service,
                 "src_ip": peer[0], "src_port": peer[1], "dest_port": port}
            try:
                self.log(s, "connection")
                await getattr(self, service)(reader, writer, s)
            except (asyncio.TimeoutError, ConnectionError,
                    asyncio.IncompleteReadError, ValueError):
                pass  # disconnects, timeouts and oversized lines are expected
            finally:
                self.active -= 1
                writer.close()
        return handle


async def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (use your Host-Only IP for the VM lab)")
    ap.add_argument("--log", default="logs/honeypot.jsonl")
    args = ap.parse_args()
    hp = Honeypot(args.log)
    servers = []
    for name, port in PORTS.items():
        servers.append(await asyncio.start_server(
            hp.handler(name, port), args.host, port, limit=MAX_LINE * 4))
        print(f"[+] {name:<6} listening on {args.host}:{port}")
    await asyncio.gather(*(srv.serve_forever() for srv in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[+] stopped")
