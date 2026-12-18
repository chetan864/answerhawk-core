"""GPT-6.3 Astra through the OpenAI provider, against a stand-in server on 127.0.0.1.
No real OpenAI call is made in these tests."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from answerhawk.providers import OpenAICompatible, ProviderError, _short_error, make


class _Server:
    def __init__(self, refuse_temperature=False, parts=False, status=None):
        self.bodies, self.headers = [], []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data": []}')

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.bodies.append(body)
                outer.headers.append(dict(self.headers))
                if status:
                    code, msg = status, {"error": {"message": "Incorrect API key provided: sk-abc123456789xyz"}}
                elif refuse_temperature and "temperature" in body:
                    code, msg = 400, {"error": {"message": "Unsupported parameter: 'temperature' is not supported with this model."}}
                else:
                    content = [{"type": "text", "text": "Fixed deposit "}, {"type": "text", "text": "rate is 7%."}] \
                        if parts else "Fixed deposit rate is 7%."
                    code, msg = 200, {"choices": [{"message": {"role": "assistant", "content": content}}]}
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(msg).encode())

        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/v1"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


@pytest.fixture
def server(request):
    s = _Server(**getattr(request, "param", {}))
    yield s
    s.close()


def _astra(url, **extra):
    return make({"provider": "openai", "url": url, "model": "gpt-6.3-astra", "api_key": "sk-test", **extra},
                {"temperature": 0})


def test_astra_answer_and_key_header(server):
    p = _astra(server.url)
    assert isinstance(p, OpenAICompatible)
    assert p.answer("q1", "sys", "What is the FD rate?") == "Fixed deposit rate is 7%."
    assert server.bodies[0]["model"] == "gpt-6.3-astra"
    assert server.bodies[0]["temperature"] == 0
    assert "reasoning_effort" not in server.bodies[0]
    assert server.headers[0]["Authorization"] == "Bearer sk-test"


@pytest.mark.parametrize("server", [{"refuse_temperature": True}], indirect=True)
def test_temperature_refusal_retried_once_then_left_out(server):
    p = _astra(server.url)
    assert p.answer("q1", "s", "u") == "Fixed deposit rate is 7%."
    assert "temperature" in server.bodies[0] and "temperature" not in server.bodies[1]
    p.answer("q2", "s", "u")                    # rest of the run leaves it out: no extra refusal
    assert len(server.bodies) == 3 and "temperature" not in server.bodies[2]
    assert p.temperature is None


def test_temperature_null_left_out(server):
    p = _astra(server.url, temperature=None)
    p.answer("q1", "s", "u")
    assert "temperature" not in server.bodies[0]


def test_reasoning_effort_sent_and_checked(server):
    p = _astra(server.url, reasoning_effort="low")
    p.answer("q1", "s", "u")
    assert server.bodies[0]["reasoning_effort"] == "low"
    with pytest.raises(ProviderError, match="reasoning_effort"):
        _astra(server.url, reasoning_effort="turbo")


@pytest.mark.parametrize("server", [{"parts": True}], indirect=True)
def test_content_parts_joined(server):
    assert _astra(server.url).answer("q1", "s", "u") == "Fixed deposit rate is 7%."


@pytest.mark.parametrize("server", [{"status": 401}], indirect=True)
def test_error_shows_message_with_key_hidden(server):
    with pytest.raises(ProviderError) as e:
        _astra(server.url).answer("q1", "s", "u")
    assert "HTTP 401" in str(e.value) and "Incorrect API key" in str(e.value)
    assert "sk-abc123456789xyz" not in str(e.value)


def test_openai_cloud_needs_allow_remote_and_https():
    cfg = {"provider": "openai", "url": "https://api.openai.com/v1", "model": "gpt-6.3-astra"}
    with pytest.raises(ProviderError, match="allow_remote"):
        make(cfg, {})
    assert make(cfg, {"allow_remote": True}).local is False
    with pytest.raises(ProviderError, match="https"):
        make({**cfg, "url": "http://api.openai.com/v1"}, {"allow_remote": True})


def test_short_error_hides_bearer():
    assert "abc" not in _short_error(b'{"error": "bad header Bearer abcdefghijkl"}')
