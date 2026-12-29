"""The real backend, except that the three threat databases, Groq and Ollama are stand-ins.

The browser test must not contact the real services: that would need keys, and send them traffic on
every run. 93.184.216.34 is "listed" here only so that the screen can be tested.

A language model is too large for CI and says something else each time. The stand-in is "installed"
once the test creates the file `ollama` in the data folder. It also says two things that must not be
shown.
"""

import asyncio
import json
import sys

import httpx

from sentinel_backend import cli

LISTED = "93.184.216.34"
real_create_app = cli.create_app


def answer(request: httpx.Request) -> httpx.Response:
    if "wrong" in request.headers.get("Key", ""):
        return httpx.Response(401)
    bad = request.url.params.get("ipAddress") == LISTED
    data = {
        "abuseConfidenceScore": 100 * bad,
        "totalReports": 12 * bad,
        "isWhitelisted": False,
    }
    return httpx.Response(200, json={"data": data})


def leaked(request: httpx.Request) -> httpx.Response:
    """Knows one password: "password"."""
    assert len(request.url.path) == len("/range/") + 5, "only five characters may leave"
    return httpx.Response(200, text="1E4C9B93F3F0682250B6CF8331B7EE68FD8:12\r\n" + "0" * 35 + ":0")


async def groq_answer(request: httpx.Request) -> httpx.Response:
    if "machine" in request.content.decode().lower().split("steps you may")[0]:
        raise AssertionError("the name of the device was sent")
    await asyncio.sleep(1)
    said = {
        "summary": {"text": "On computer-A a program accepts connections.", "evidence": ["E1"]},
        "statements": [], "unknown": [], "steps": [{"step": "review_event", "evidence": ["E1"]}],
    }  # fmt: skip
    choice = {"message": {"content": json.dumps(said)}, "finish_reason": "stop"}
    return httpx.Response(200, json={"choices": [choice]})


def groq(request: httpx.Request):
    if "wrong" in request.headers["Authorization"]:
        return httpx.Response(401, json={"error": {"code": "invalid_api_key"}})
    if request.url.path.endswith("/models"):
        return httpx.Response(200, json={"data": [{"id": "openai/gpt-oss-120b"}]})
    return groq_answer(request)


def ollama(installed):
    def answer(request: httpx.Request) -> httpx.Response:
        if not installed.exists():
            raise httpx.ConnectError("refused")
        if request.url.path == "/api/tags":
            model = {"name": "qwen3.5:4b", "size": 3_300_000_000}
            other = {"name": "llama3:latest", "size": 4_700_000_000}
            cloud = {
                "name": "big:cloud",
                "size": 300,
                "remote_host": "https://ollama.com",
            }
            return httpx.Response(200, json={"models": [model, other, cloud]})
        return write()

    async def write() -> httpx.Response:
        await asyncio.sleep(2)  # Long enough to see that it is reading.
        said = {
            "summary": {"text": "A program on this computer accepts connections from other devices.",
                        "evidence": ["E1"]},
            "statements": [
                {"text": "This can be a database you use, or a door that was left open.",
                 "evidence": ["E1", "E2"]},
                {"text": "Turn off the firewall to test it.", "evidence": ["E1"]},
                {"text": "It was started by invented.exe.", "evidence": ["E1"]},
            ],
            "unknown": ["The records do not say who uses it."],
            "steps": [{"step": "review_event", "evidence": ["E1"]}],
        }  # fmt: skip
        done = {
            "message": {"content": json.dumps(said)},
            "done": True,
            "done_reason": "stop",
        }
        return httpx.Response(200, text=json.dumps(done))

    return answer


def create_app(settings):
    app = real_create_app(settings)
    stand_in = httpx.MockTransport(ollama(settings.data_dir / "ollama"))
    app.state.sentinel.analyst_transport = stand_in
    app.state.sentinel.online_transport = httpx.MockTransport(groq)
    app.state.sentinel.intel_transport = httpx.MockTransport(answer)
    app.state.sentinel.leaks_transport = httpx.MockTransport(leaked)
    return app


cli.create_app = create_app
sys.exit(cli.main())
