#!/usr/bin/env python3

# The stock Docker broker configs enable anonymous MQTT and also start the
# HTTP API with no bind address. Global allow_anonymous is then treated as
# permission to read the API. These checks describe the secure result: the
# HTTP listener is reachable only on loopback, and a request with no
# credentials is refused for every HTTP API operation.

from mosq_test_helper import *

import base64
import errno
import http.client
import shutil
import tempfile

mosq_test.require_features(["WITH_HTTP_API", "WITH_UNIX_SOCKETS"])

DOCKER_CONFIGS = [
    "docker/2.1-ubuntu/mosquitto.conf",
    "docker/2.1-alpine/mosquitto.conf",
    "docker/local/mosquitto.conf",
]

# Obvious placeholder, not an account configured on the broker.
UNTRUSTED_BASIC = base64.b64encode(b"untrusted:placeholder").decode("ascii")

API_PATHS = [
    "/api/v1/listeners",
    "/api/v1/systree",
    "/api/v1/version",
    "/",
    "/index.html",
    "/missing-file",
]

# /proc/net/tcp addresses are little-endian hex. Loopback only.
LOOPBACK_ADDRS = {
    "0100007F",  # 127.0.0.1
    "00000000000000000000000001000000",  # ::1
}

DENIED_BODY = b"Not authorised\n"
DASHBOARD_MARKER = "docker-http-dashboard-marker"


def repo_root():
    return Path(__file__).resolve().parents[2]


def adapt_docker_config(text, mqtt_port, http_port, http_dir, sock_path):
    """Keep the shipped config, and only retarget ports and the docroot.

    A bind address on the HTTP listener line is preserved. A Unix listener is
    appended so a successful listeners response would include a socket path.
    """
    lines = []
    saw_http = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            lines.append(line)
            continue
        bits = stripped.split()
        if bits[0] == "listener" and len(bits) >= 2 and bits[1] in ("1883", "9883"):
            if bits[1] == "9883":
                saw_http = True
            bits[1] = str(http_port if bits[1] == "9883" else mqtt_port)
            lines.append(" ".join(bits))
        elif bits[0] == "http_dir" and len(bits) >= 2:
            lines.append(f"http_dir {http_dir}")
        else:
            lines.append(line)
    if not saw_http:
        raise ValueError("Docker config has no listener 9883")
    lines.append(f"listener 0 {sock_path}")
    return "\n".join(lines) + "\n"


def non_loopback_ipv4():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No datagram is sent; this only selects the outbound local address.
        sock.connect(("192.0.2.1", 9))
        return sock.getsockname()[0]
    finally:
        sock.close()


def listening_addresses(port):
    port_hex = f"{port:04X}"
    found = []
    for proc_path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(proc_path).read_text().splitlines()
        except FileNotFoundError:
            continue
        for line in lines[1:]:
            cols = line.split()
            if len(cols) < 4:
                continue
            local, state = cols[1], cols[3]
            if ":" not in local or state != "0A":
                continue
            ip_hex, local_port = local.split(":")
            if local_port.upper() == port_hex:
                found.append(ip_hex.upper())
    return found


def assert_loopback_only(http_port, remote_ip):
    addrs = listening_addresses(http_port)
    if not addrs:
        raise ValueError(f"HTTP API port {http_port} is not listening")
    exposed = [addr for addr in addrs if addr not in LOOPBACK_ADDRS]
    if exposed:
        raise ValueError(
            f"HTTP API port {http_port} is listening beyond loopback: {exposed}"
        )

    if remote_ip and remote_ip != "127.0.0.1":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            try:
                sock.connect((remote_ip, http_port))
            except OSError as err:
                if err.errno != errno.ECONNREFUSED:
                    raise
            else:
                raise ValueError(
                    f"HTTP API accepted a connection on {remote_ip}:{http_port}"
                )
        finally:
            sock.close()


def assert_denied(host, port, path, headers, forbidden_bits):
    conn = http.client.HTTPConnection(host, port, timeout=3)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read()
    finally:
        conn.close()
    if response.status != 401 or body != DENIED_BODY:
        raise ValueError(
            f"{host} {path} headers={bool(headers)} status={response.status} body={body!r}"
        )
    for bit in forbidden_bits:
        if bit in body:
            raise ValueError(f"{path} disclosed {bit!r} in an unauthenticated response")


def assert_anonymous_mqtt(mqtt_port):
    packet = mqtt_packets.gen_connect("docker-anon-mqtt", proto_ver=4)
    connack = mqtt_packets.gen_connack(rc=0, proto_ver=4)
    sock = mosq_test.do_client_connect(packet, connack, port=mqtt_port, timeout=5)
    sock.close()


def check_config(rel_path, mqtt_port, http_port, remote_ip):
    source = repo_root() / rel_path
    work = Path(tempfile.mkdtemp(prefix="mq-http-api-"))
    try:
        dashboard = work / "dashboard"
        dashboard.mkdir()
        (dashboard / "index.html").write_text(DASHBOARD_MARKER)
        sock_path = work / "broker.sock"
        adapted = adapt_docker_config(
            source.read_text(),
            mqtt_port,
            http_port,
            dashboard,
            sock_path,
        )
        conf_path = work / "mosquitto.conf"
        broker = MosquittoBroker(
            port=mqtt_port,
            config=adapted,
            config_file_name=str(conf_path),
            add_port_to_config=False,
            remove_files=True,
        )
        with broker:
            assert_loopback_only(http_port, remote_ip)
            forbidden = [
                DASHBOARD_MARKER.encode(),
                str(sock_path).encode(),
                b"$SYS/broker",
                b'"listeners"',
            ]
            header_sets = [{}, {"Authorization": f"Basic {UNTRUSTED_BASIC}"}]
            for headers in header_sets:
                for path in API_PATHS:
                    assert_denied("127.0.0.1", http_port, path, headers, forbidden)
            assert_anonymous_mqtt(mqtt_port)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    mqtt_port, http_port = mosq_test.get_port(2)
    remote_ip = non_loopback_ipv4()
    for rel_path in DOCKER_CONFIGS:
        check_config(rel_path, mqtt_port, http_port, remote_ip)


main()
