# X9 Python SDK

Zero-dependency Python 3.9+ SDK for the SXP9 binary wire protocol, hybrid URIs, and `x9d --http-bridge` (with built-in BLAKE3 `ETag` / `304 Not Modified` caching).

## Quickstart

```python
from x9 import X9BridgeClient

client = X9BridgeClient("http://127.0.0.1:7980")
resp = client.get("/telemetry/summary")  # 200 OK; subsequent calls hit 304 cache
```
