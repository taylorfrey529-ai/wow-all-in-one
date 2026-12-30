import http.client
import threading

from http.server import ThreadingHTTPServer

from chromie_backend.api import ApiHandler


def start_api_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), ApiHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def request(server, method, path):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    connection.request(method, path)
    response = connection.getresponse()
    body = response.read()
    connection.close()
    return response.status, body


def test_health_route_returns_ready():
    server, thread = start_api_server()
    try:
        status, body = request(server, "GET", "/api/v1/health")

        assert status == 200
        assert b'"chromie": "ready"' in body
        assert b'"bind": "127.0.0.1:5290"' in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unknown_route_returns_not_found():
    server, thread = start_api_server()
    try:
        status, body = request(server, "GET", "/api/v1/missing")

        assert status == 404
        assert b'"code": "NOT_FOUND"' in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
