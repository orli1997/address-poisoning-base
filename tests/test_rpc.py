"""Rpc.call retries transient network failures and gives up on permanent ones."""
import http.client
import io
import json
import urllib.error

import pytest

from poison import rpc as rpc_mod
from poison.rpc import Rpc, RpcError


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _ok(result="0x10"):
    return _Resp(json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode())


def _http_error(code):
    return urllib.error.HTTPError("https://x", code, "err", {}, None)


@pytest.fixture
def scripted(monkeypatch):
    """Make urlopen raise/return items from a script, in order; no real sleeping."""
    monkeypatch.setattr(rpc_mod.time, "sleep", lambda s: None)
    calls = []

    def install(*script):
        it = iter(script)

        def fake_urlopen(req, timeout=None):
            calls.append(req)
            item = next(it)
            if isinstance(item, BaseException):
                raise item
            return item

        monkeypatch.setattr(rpc_mod.urllib.request, "urlopen", fake_urlopen)
        return calls

    return install


@pytest.mark.parametrize("failure", [
    http.client.IncompleteRead(b"partial", 100),       # the crash seen in live.log
    http.client.RemoteDisconnected("closed"),
    _http_error(520),                                   # Cloudflare 5xx, seen 2026-11
    _http_error(503),
    _http_error(429),
    urllib.error.URLError("dns"),
    TimeoutError(),
])
def test_transient_failure_is_retried(scripted, failure):
    calls = scripted(failure, _ok("0x10"))
    assert Rpc().head() == 16
    assert len(calls) == 2


def test_truncated_json_body_is_retried(scripted):
    calls = scripted(_Resp(b'{"jsonrpc": "2.0", "res'), _ok("0x2"))
    assert Rpc().head() == 2
    assert len(calls) == 2


def test_permanent_http_error_is_not_retried(scripted):
    calls = scripted(_http_error(404))
    with pytest.raises(urllib.error.HTTPError):
        Rpc().head()
    assert len(calls) == 1


def test_gives_up_after_retries(scripted):
    calls = scripted(*[http.client.IncompleteRead(b"", 1)] * 3)
    with pytest.raises(RpcError, match="gave up after 3"):
        Rpc().call("eth_blockNumber", [], retries=3)
    assert len(calls) == 3


def test_rpc_error_payload_is_raised_not_retried(scripted):
    body = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "max results"}}
    calls = scripted(_Resp(json.dumps(body).encode()))
    with pytest.raises(RpcError, match="max results"):
        Rpc().head()
    assert len(calls) == 1
