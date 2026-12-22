"""The real backend, except that the three threat databases are stand-ins.

The browser test must not contact the real services: that would need keys, and send them traffic on
every run. 93.184.216.34 is "listed" here only so that the screen can be tested.
"""

import sys

import httpx

from sentinel_backend import cli

LISTED = "93.184.216.34"
real_create_app = cli.create_app


def answer(request: httpx.Request) -> httpx.Response:
    if "wrong" in request.headers.get("Key", ""):
        return httpx.Response(401)
    bad = request.url.params.get("ipAddress") == LISTED
    data = {"abuseConfidenceScore": 100 * bad, "totalReports": 12 * bad, "isWhitelisted": False}
    return httpx.Response(200, json={"data": data})


def create_app(settings):
    app = real_create_app(settings)
    app.state.sentinel.intel_transport = httpx.MockTransport(answer)
    return app


cli.create_app = create_app
sys.exit(cli.main())
