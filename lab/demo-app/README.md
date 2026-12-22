# Demo app
Source: `backend/sentinelforge/demoapp.py`. Run it as a loopback service with `python3 -m sentinelforge.demoapp` (127.0.0.1:8081), then set `SF_DEMO_APP_URL=http://127.0.0.1:8081` so the APP-* controls probe it over TCP. By default the probe runs it in-process. Its security events go to the `var/spool/demo-app-events.jsonl` spool, which the collector ingests.
