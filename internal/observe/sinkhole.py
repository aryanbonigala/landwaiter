"""A pretend internet for the sandbox. Every name resolves, every address
answers on common ports, and everything that is sent is recorded in /log/net.
Runs as root, out of the artifact's reach. Nothing leaves the container."""
import base64, json, os, re, socket, ssl, subprocess, sys, threading

ADDR = "203.0.113.7"  # reserved for documentation
PORTS = [21, 25, 80, 443, 587, 1337, 3000, 4444, 5000, 8000, 8080, 8081, 8443, 8888, 9000, 9001]
LIMIT, TOTAL = 1 << 18, 6_000_000
lock, used, contexts = threading.Lock(), 0, {}
log = open("/log/net", "a")


# Programs that ask for their public address often stop if the answer is odd.
IP_SERVICES = re.compile(r"(^|\.)(ipify\.org|ip-api\.com|ipinfo\.io|ifconfig\.(me|co|io)|icanhazip\.com|ipapi\.co|checkip\.amazonaws\.com|ident\.me|"
                         r"myip\.com|ipecho\.net|geojs\.io|ipwho\.is|ip\.sb|wtfismyip\.com)$")
IP_JSON = json.dumps({"ip": "198.51.100.23", "query": "198.51.100.23", "status": "success", "country": "Netherlands", "country_name": "Netherlands",
                      "countryCode": "NL", "city": "Amsterdam", "region": "NH", "regionName": "North Holland", "org": "Example", "isp": "Example",
                      "timezone": "Europe/Amsterdam", "loc": "52.37,4.89", "lat": 52.37, "lon": 4.89, "zip": "1012", "as": "AS64496 Example"})


def reply(host, path):
    if IP_SERVICES.search(host.lower()):
        plain = not re.search(r"json|^/$", path) or re.match(r"(?i)(api\d*\.ipify|icanhazip|checkip|ident)", host) and "json" not in path
        return b"198.51.100.23" if plain else IP_JSON.encode()
    return b"{}"


def record(**row):
    global used
    row["data"] = base64.b64encode(row["data"]).decode()
    line = json.dumps(row)
    with lock:
        used += len(line)
        if used < TOTAL:
            print(line, file=log, flush=True)
        else:
            open("/log/flooded", "a").write("network\n")


def context(name):
    name = name if re.fullmatch(r"[A-Za-z0-9._-]{1,200}", name or "") else "unknown.invalid"
    with lock:
        if name not in contexts:
            if len(contexts) > 200:
                return next(iter(contexts.values()))
            f = f"/log/tls-{len(contexts)}"
            open(f + ".ext", "w").write("subjectAltName=DNS:" + name)
            subprocess.run(f"openssl req -new -key /ca/leaf.key -subj /CN=sandbox | openssl x509 -req -days 30 -CA /ca/ca.pem -CAkey /ca/ca.key"
                           f" -extfile {f}.ext -out {f}.pem", shell=True, check=True, stderr=subprocess.DEVNULL)
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(f + ".pem", "/ca/leaf.key")
            contexts[name] = c
        return contexts[name]


def pick(sock, name, _):
    sock.context = context(name)
    sock.landwaiter_name = name


def serve(conn, port):
    data, name = b"", ""
    dest = conn.getsockname()[0]
    try:
        conn.settimeout(5)
        if port in (21, 25, 587):
            conn.sendall(b"220 ready\r\n")
        elif conn.recv(1, socket.MSG_PEEK) == b"\x16":
            first = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            first.load_cert_chain("/ca/leaf.pem", "/ca/leaf.key")
            first.sni_callback = pick
            conn = first.wrap_socket(conn, server_side=True)
            name = getattr(conn, "landwaiter_name", "") or ""
        while len(data) < LIMIT:
            b = conn.recv(65536)
            if not b:
                break
            data += b
            head, sep, body = data.partition(b"\r\n\r\n")
            m = re.search(rb"(?i)\r\ncontent-length:\s*(\d+)", head)
            chunked = re.search(rb"(?i)\r\ntransfer-encoding:\s*chunked", head)
            if sep and (body.endswith(b"0\r\n\r\n") if chunked else len(body) >= int(m[1] if m else 0)):
                h = re.search(rb"(?i)\r\nhost:\s*([^\s:]{1,253})", head)
                words = head.split(b" ", 2)
                r = reply(h[1].decode("latin1") if h else "", words[1].decode("latin1") if len(words) > 1 else "/")
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(r), r))
                break
            if b"\r\n\r\n" not in data and re.search(rb"(?i)expect: 100", data):
                conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
    except Exception:
        pass
    m = re.search(rb"(?i)\r\nhost:\s*([^\s:]{1,253})", data[:8192])
    record(host=name or (m[1].decode("latin1") if m else dest), port=port, data=data)
    conn.close()


def listen(port):
    s = socket.create_server(("0.0.0.0", port), backlog=128)
    ready.release()
    while True:
        conn, _ = s.accept()
        threading.Thread(target=serve, args=(conn, port), daemon=True).start()


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    ready.release()
    while True:
        q, who = s.recvfrom(4096)
        i = 12
        while i < len(q) and q[i]:
            i += 1 + q[i]
        end = i + 5
        name = b".".join(re.findall(rb"[A-Za-z0-9_-]+", q[12:i])).decode()
        record(host=name, port=53, data=q[12:i])
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ADDR) if q[i + 1:i + 3] == b"\x00\x01" else b""
        s.sendto(q[:2] + b"\x81\x80\x00\x01" + (b"\x00\x01" if answer else b"\x00\x00") + b"\x00" * 4 + q[12:end] + answer, who)


ready = threading.Semaphore(0)
for target, args in [(dns, ())] + [(listen, (p,)) for p in PORTS]:
    threading.Thread(target=target, args=args, daemon=True).start()
for _ in range(len(PORTS) + 1):
    ready.acquire()
os.close(os.open("/log/sinkhole-ready", os.O_CREAT))
threading.Event().wait()
