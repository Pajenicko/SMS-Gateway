#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""M0 bench helper for the AT bridge (needs pyserial).

The daemon holds the bridge's serial port (opening it resets the ESP32, which
also cuts the modem supply without AT+CPOF), logs every received line with a
timestamp and accepts raw writes on a unix socket (mode 0600):

  atd.py serve PORT LOG SOCK
  atd.py send SOCK LOG TEXT [--timeout S] [--raw] [--until REGEX]

`send` appends CR (with --raw nothing is appended and \\xNN, \\r and \\n
escapes are expanded, e.g. '<pdu>\\x1a' or '\\x1b') and prints the log lines
that arrive until a final result (OK, ERROR, +CMS/+CME ERROR), the '> '
prompt, a '#BRIDGE' reply (a local '#' command waits for that reply only), or
the timeout. A late reply of
an earlier timed-out command or an unrelated URC can end a send early.
"""
import argparse
import os
import re
import socket
import sys
import threading
import time

MAX_LINE = 8192
DEFAULT_END = r'<< (OK|ERROR|\+CM[ES] ERROR.*|> ?|#BRIDGE .*)$'


def serve(port, log, sock):
    import serial
    s = serial.Serial()
    s.port, s.baudrate, s.timeout = port, 115200, 0.05
    s.dtr = False
    s.rts = False
    s.open()
    if os.path.exists(sock):
        os.unlink(sock)
    old = os.umask(0o077)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    os.umask(old)
    srv.listen(4)
    lf = open(log, 'a', buffering=1, encoding='latin-1', newline='\n')
    lock = threading.Lock()

    def logline(direction, text):
        with lock:
            lf.write('%.3f %s %s\n' % (time.time(), direction, text))

    def writer():
        while True:
            c, _ = srv.accept()
            c.settimeout(2)
            data = b''
            try:
                while True:
                    b = c.recv(4096)
                    if not b:
                        break
                    data += b
            except OSError as e:
                logline('!!', 'socket client error: %s' % e)
                data = b''
            finally:
                c.close()
            if not data:
                continue
            try:
                with lock:
                    lf.write('%.3f >> %r\n' % (time.time(), data))
                    s.write(data)
            except Exception as e:  # keep serving; the reader notices a dead port
                logline('!!', 'serial write failed: %s' % e)

    threading.Thread(target=writer, daemon=True).start()
    buf = b''
    try:
        while True:
            b = s.read(4096)
            if b:
                buf += b
                while b'\n' in buf:
                    ln, buf = buf.split(b'\n', 1)
                    ln = ln.rstrip(b'\r')
                    if ln:
                        logline('<<', ln.decode('latin-1'))
                if len(buf) > MAX_LINE:
                    logline('<<', buf.decode('latin-1'))
                    buf = b''
            # The SMS prompt has no line end: log it once the line is idle
            if buf.strip(b'\r\n') in (b'>', b'> ') and not b:
                logline('<<', '> ')
                buf = b''
    except Exception as e:
        logline('!!', 'serial port lost: %s' % e)
    finally:
        try:
            os.unlink(sock)
        except OSError:
            pass


def expand(text):
    def hexrep(m):
        return chr(int(m.group(1), 16))
    text = re.sub(r'\\x([0-9a-fA-F]{2})', hexrep, text)
    return text.replace('\\r', '\r').replace('\\n', '\n')


def send(sock, log, text, timeout, raw, until):
    start = os.path.getsize(log)
    data = (expand(text) if raw else text + '\r').encode('latin-1')
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(sock)
    c.sendall(data)
    c.close()
    if not until and not raw and text.startswith('#'):
        until = r'<< #BRIDGE .*$'  # local command: wait for the bridge's own reply
    pat = re.compile(until or DEFAULT_END)
    end = time.time() + timeout
    pos = start
    while time.time() < end:
        with open(log, 'rb') as f:
            f.seek(pos)
            chunk = f.read()
        complete = chunk[:chunk.rfind(b'\n') + 1]  # whole lines only
        pos += len(complete)
        for ln in complete.decode('latin-1').splitlines():
            if '<<' in ln:
                print(ln)
            if pat.search(ln):
                return 0
        time.sleep(0.1)
    print('-- timeout')
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sv = sub.add_parser('serve')
    sv.add_argument('port')
    sv.add_argument('log')
    sv.add_argument('sock')
    sd = sub.add_parser('send')
    sd.add_argument('sock')
    sd.add_argument('log')
    sd.add_argument('text')
    sd.add_argument('--timeout', type=float, default=5.0)
    sd.add_argument('--raw', action='store_true')
    sd.add_argument('--until')
    a = ap.parse_args()
    if a.cmd == 'serve':
        serve(a.port, a.log, a.sock)
        return 0
    return send(a.sock, a.log, a.text, a.timeout, a.raw, a.until)


if __name__ == '__main__':
    sys.exit(main())
