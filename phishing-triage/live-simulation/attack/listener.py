#!/usr/bin/env python3
"""
listener.py - a minimal HTTP listener for the lab phishing simulation.

Stands in for the attacker's command-and-control endpoint. It logs every
request (time, client IP, path) to the console and to a file, and answers
200 OK. It is used only to confirm that the detonated lure made its labelled
callback, and to give Sysmon Event 3 a destination on the lab network.

Run it on the attacker box (TEST01) or the lab host, on the lab network only:

    python3 listener.py --host 0.0.0.0 --port 8080

It serves nothing and runs no code from requests. Standard library only.
Stop it with Ctrl-C when the run is done.
"""
import argparse
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_FILE = 'listener.log'


class Handler(BaseHTTPRequestHandler):
    def _log(self):
        stamp = datetime.datetime.now().isoformat(timespec='seconds')
        line = '%s  %s  %s' % (stamp, self.client_address[0], self.path)
        print(line, flush=True)
        try:
            with open(LOG_FILE, 'a') as handle:
                handle.write(line + '\n')
        except OSError:
            pass

    def do_GET(self):
        self._log()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'ok\n')

    # keep the console clean; we do our own logging
    def log_message(self, *args):
        return


def main():
    parser = argparse.ArgumentParser(description='Lab phishing-simulation listener')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=8080)
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print('listening on %s:%d  (logging to %s)' % (args.host, args.port, LOG_FILE))
    print('lab use only; stop with Ctrl-C')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nstopped')
        server.server_close()


if __name__ == '__main__':
    main()
