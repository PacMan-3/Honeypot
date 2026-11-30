# Honeypot Lab

A low-interaction honeypot in Python (standard library only, Python 3.9+).

| Service | Port | What it logs (plus every connection) |
|---|---|---|
| SSH | 2222 | Client banner only |
| FTP | 2121 | Usernames, passwords, commands sent besides USER/PASS/QUIT |
| Telnet | 2323 | Usernames and passwords |
| HTTP | 8080 | Method, path, user agent, start of the request body |

Events are saved as JSON lines in `logs/honeypot.jsonl`.

## Run
    python3 honeypot.py                      # local only
    python3 honeypot.py --host <host-only IP>  # VM lab

On Windows, use `python`. Stop with Ctrl+C.

## Try it (from a test machine, replace IP)
    curl http://IP:8080/admin
    ftp IP 2121
    nc IP 2323
    nc IP 2222      # type any line and press Enter

## Safety
- For an isolated lab. Do not expose it to the internet or a production network.
- It binds to 127.0.0.1 by default. Run it as a normal user, not root.
- Submitted passwords are logged in plain text. Never enter real ones or commit `logs/`.

