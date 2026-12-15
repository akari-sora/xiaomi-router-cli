"""Test helper: connect stdin/stdout to HOST PORT (what a ProxyCommand does) and log which target it was given."""
import os
import socket
import sys
import threading

host, port = sys.argv[1], int(sys.argv[2])
with open(os.environ["XR_RELAY_LOG"], "a") as f:
    f.write("%s:%d%s\n" % (host, port, "".join(" " + a for a in sys.argv[3:])))  # extra words: the target asked for
s = socket.create_connection((host, port))


def up():
    while True:
        data = os.read(0, 65536)
        if not data:
            break
        s.sendall(data)
    s.shutdown(socket.SHUT_WR)


threading.Thread(target=up, daemon=True).start()
while True:
    data = s.recv(65536)
    if not data:
        break
    os.write(1, data)
