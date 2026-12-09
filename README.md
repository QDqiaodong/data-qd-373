# Live station threshold gateway

An instrument keeps a TCP session scoped to a station and asks whether each sample reaches that station's alert limit. Send newline-delimited JSON. `{"watch":"bench"}` sets the station, `{"sample":47}` returns the decision, session sequence and rule revision, and `{"status":true}` reports reload state. Each request uses one immutable rule revision. A station that disappears from the rule list must be selected again before evaluating samples. The service binds loopback, accepts up to 16 sessions and limits line size to 1,024 bytes.

On POSIX, run `python3 -B thresholds.py RULES.json` with an initial profile such as `{"version":1,"limits":{"bench":50}}`. Atomically replace the file and send `SIGHUP` to the same PID. Invalid or stale candidates keep the previous rules. Python 3.11 standard library.

Run `python3 -B -m unittest -v` and `python3 -B demo.py`. The fixtures are synthetic. The demo sends value 47 twice over one TCP connection, with sequence 1 below the old limit and sequence 2 at or above the new limit. A rejected intermediate file leaves revision 1 active.
