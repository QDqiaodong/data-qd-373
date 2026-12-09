# Live station threshold gateway

An instrument keeps a TCP session scoped to a station and asks whether each sample reaches that station's alert limit. Send newline-delimited JSON. `{"watch":"bench"}` sets the station, `{"sample":47}` returns the decision, session sequence and rule revision, and `{"status":true}` reports the legacy reload state. `{"reload_status":true}` reports the accepted reload attempt. Each request uses one immutable rule revision. A station that disappears from an effective rule revision invalidates every existing binding to it; when the same name returns later the session must `watch` it again before samples are accepted (the per-connection sequence keeps counting). The service binds loopback, accepts up to 16 sessions and limits line size to 1,024 bytes.

On POSIX, run `python3 -B thresholds.py RULES.json` with an initial profile such as `{"version":1,"limits":{"bench":50}}`. Replace the path's contents (ordinary file or FIFO) and send `SIGHUP` to the same PID. Python 3.11 standard library.

## Reload handover

Every `SIGHUP` accepts a new, monotonically numbered reload **attempt** (startup is attempt `0`). The signal handler never blocks, so the TCP accept loop and existing sessions keep serving while a candidate is read. Each attempt has its own reader thread; only the newest accepted attempt may reach a terminal state. Accepting a later attempt immediately makes every earlier pending candidate ineligible — even if the newer attempt is rejected, an older candidate can never be applied. Failures keep the current rules and all session bindings.

The rule path may be a regular file or a FIFO. A FIFO reader waits until the transfer ends (EOF); a complete JSON document that has arrived while the exclusive publisher still holds its write end is parsed and applied only after EOF and successful validation. While an attempt is pending, `status` answers `{"revision": <active>, "reload": "loading"}`; after completion `reload` is `"ready"` or the same error string as before. `reload_status` answers

```json
{"attempt": 2, "revision": 1, "state": "loading"}
```

where `revision` is always the currently effective revision and `state` is `loading`, `ready` or `rejected` for the most recently accepted attempt (the startup configuration reports attempt `0`, state `ready`).

When a newer attempt reaches a terminal state, the read end of every superseded unfinished FIFO input is closed before that terminal state becomes observable. If that FIFO has exactly one external writer and this service as its reader, the publisher's next write receives `EPIPE`/`BrokenPipeError` immediately, so the publisher can finish its delivery without first closing its write end.

Rules remain subject to the original constraints on every load: exact `{"version","limits"}` shape, versions are positive integers and must strictly increase on hot reload, 1–64 stations matching `[a-z0-9_-]{1,32}`, integer limits with `|v| <= 1000000`, and at most 8,192 raw bytes.

## Persistent retryable delivery (`--state-dir DIR`)

Run `python3 -B thresholds.py RULES.json --state-dir DIR` to add a durable delivery protocol on the same newline JSON stream. The directory belongs to one gateway process and is reused across restarts; the legacy `watch`/`sample`/`status`/`reload_status` contracts and SIGHUP handover are unchanged, and legacy `sample` replies never enter the alert queue.

All state lives in one atomically replaced `DIR/state.json` (temp file + fsync + rename); a forced termination leaves only a complete document, and every request can be retried with its original bytes. After any reply the sum of regular-file sizes in `DIR` stays far below 512 KiB: the state is bounded by 16 devices, 64 queued alerts and one frozen audit view of at most 64 events.

- `{"submit":{"instrument":"meter","id":1,"station":"bench","value":50}}` — device names use the station name format; at most 16 devices per directory (the 17th gets `device_limit`). `value` uses the original sample range and `id` is an integer in `1..2^63-1`; each device's ids are consecutive from 1. The first acceptance judges with the currently effective revision and replies with the four request fields plus `alert`, `revision` and `offset`; alerts receive a global dense `offset` from 1, non-alerts get `null`. Retrying the latest accepted id with the same station and value (even from another connection or after restart, threshold change or ack) returns the stored answer. Same id with changed payload is `conflict`; an id below the latest is `expired`; a skipped id is `gap`; a new id for a station absent from the current rules is `unknown_station`.
- The queue holds at most 64 unacknowledged alerts. A new alert at capacity returns `{"error":"full"}` without advancing the id or queue; non-alert submits still succeed; concurrent devices racing the last slot have exactly one winner.
- `{"next":true}` returns `{"event": <original submit reply>}` for the queue head or `{"event":null}`; reads never consume. `{"ack":n}` (positive integer) acknowledges the head whose `offset` is `n` and returns `{"acked":n}`; repeating the most recent successful ack (lost-reply retry, including after restart) returns the same receipt; every other number is `out_of_order`. Error replies are exactly `{"error": code}` and change no state.
- `{"audit":"open"}` freezes the current pending alerts and returns `{"audit":"open"}`; a repeat while open returns the same view. `{"audit_after":n}` returns the first frozen event with `offset > n` in the same `{"event": ...}` shape as `next`, or `{"event":null}` at the end. Acks, queue recycling and new enqueues never alter the view, and the snapshot survives process restart. `{"audit":"close"}` returns `{"audit":"closed"}` and is retryable; reading with `audit_after` after close returns `{"error":"audit_closed"}`. The reviewer sends these requests serially.

## Checks

Run `python3 -B -m unittest -v` and `python3 -B demo.py`. The fixtures are synthetic. The demo sends value 47 twice over one TCP connection, with sequence 1 below the old limit and sequence 2 at or above the new limit. A rejected intermediate file leaves revision 1 active. `test_handover.py` additionally exercises FIFO half-deliveries, the 1-second loopback latency budget during waiting, publisher disconnect, rejected overlap, and remove/restore re-binding. `test_delivery.py` covers the persistent submit/queue/ack/audit contract, the 16-device and 64-alert limits, the last-slot race, kill-and-restart recovery with an unread ack, and a 256-alert churn with the 512 KiB directory budget. The out-of-tree `acceptance.py`/`edge_cases.py` scripts reproduce the field acceptance procedure.
