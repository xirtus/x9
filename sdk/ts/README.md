# `@x9/client` — X9 TypeScript / JavaScript SDK

Zero-dependency ESM + TypeScript SDK for the SXP9 binary wire protocol, hybrid URIs, and pipelined binary WebSocket gateway (`Node`, `Deno`, `Bun`, and Browsers — zero build step).

## Quickstart

```ts
import { X9WsClient } from "@x9/client";

const client = await new X9WsClient("ws://127.0.0.1:7979").connect();
const stat = await client.statPath("/telemetry/summary");
const body = await client.readText("/telemetry/summary"); // 1-RTT Walk + Read + Clunk
console.log(stat.etagHex, body);
```
