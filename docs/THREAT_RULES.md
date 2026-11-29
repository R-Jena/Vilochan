# Vilochan Threat Detection Rules & Mathematics

All four detectors run in pure C11 inside `engine/src/` with zero hardcoded/mock alerts and zero external math libraries (`libm` is not linked in bare-metal `wasm32`).

---

## Rule 1: SYN Port Scan (`detect_scan.c`)
- **ABI ID:** `VLC_RULE_SYN_SCAN = 1`
- **Packet Filter:** IPv4 (`proto == 6` TCP), TCP flags satisfy `(flags & 0x12) == 0x02` (`SYN == 1` and `ACK == 0`).
- **State Structure:** Open-addressing hash table keyed by `(src_ip, dst_ip)` (or aggregate `src_ip` sweep) paired with an arena-allocated `65536`-bit bitset (`8192` bytes) per active scanner pair to track distinct destination ports in $O(1)$.
- **Trigger Condition:**
  - Unique destination ports probed by `(src_ip, dst_ip)` reaches **`>= 15`** (`VLC_SCAN_PORT_THRESHOLD = 15`), emitting one consolidated alert per `(src_ip, dst_ip)` updated with the final unique port count.
- **Severity Mapping:**
  - `15..49` unique ports $\rightarrow$ `MEDIUM (2)`
  - `50..199` unique ports $\rightarrow$ `HIGH (3)`
  - `>= 200` unique ports $\rightarrow$ `CRITICAL (4)`
- **ABI Metrics:**
  - `metric_u32`: unique destination ports probed
  - `metric_f64`: total SYN-only probe packets observed on that pair
  - `evidence`: e.g. `"SYN scan: 42 unique dst ports (45 probes)"`

---

## Rule 2: DNS Tunneling / Exfiltration (`detect_dns.c`)
- **ABI ID:** `VLC_RULE_DNS_TUNNEL = 2`
- **Packet Filter:** IPv4 UDP (`proto == 17`, `src_port == 53` or `dst_port == 53`) or TCP port `53` with valid DNS header (`qdcount >= 1`) and safely decoded QNAME (`len <= 255`).
- **Math (Freestanding Shannon Entropy):**
  Over the subdomain prefix (or longest label of length $L$, stripping standard TLD/root suffix when multiple labels exist), count byte frequencies $c_b$ and compute:
  $$H(X) = -\sum_{b:\, c_b > 0} \frac{c_b}{L} \log_2\left(\frac{c_b}{L}\right)$$
  Implemented in freestanding C11 using a fast deterministic `log2` (`frexp`-equivalent bit-normalization + polynomial approximation accurate to $< 10^{-6}$, requiring zero `libm`).
- **Trigger Conditions (to minimize false positives on normal domains):**
  - **High-Entropy Encoded Subdomain:** Longest label length `>= 20` bytes **and** $H(X) \ge 3.50$ bits/char; **OR**
  - **Oversized QNAME Tunnel:** Total decoded QNAME length `>= 60` bytes **and** QNAME entropy $H(X) \ge 3.30$ bits/char.
- **Severity Mapping:**
  - $H \ge 4.20$ or QNAME length `>= 100` $\rightarrow$ `CRITICAL (4)`
  - $H \ge 3.80$ or QNAME length `>= 75` $\rightarrow$ `HIGH (3)`
  - Otherwise $\rightarrow$ `MEDIUM (2)`
- **ABI Metrics:**
  - `metric_u32`: decoded QNAME length (bytes)
  - `metric_f64`: Shannon entropy $H(X)$ in bits/char
  - `evidence`: truncated suspicious QNAME (max 63 chars)

---

## Rule 3: Cleartext Credential Sniffing (`detect_creds.c`)
- **ABI ID:** `VLC_RULE_CLEARTEXT_CREDS = 3`
- **Packet Filter:** IPv4 TCP (`proto == 6`) with non-empty L7 payload.
- **Patterns Inspected (case-insensitive ASCII scan in $O(\text{payload\_len})$):**
  1. **HTTP Basic Auth (`subtype = 1`):** Header line `Authorization: Basic <base64>` (freestanding Base64 decoder decodes `user:pass` when valid, or logs raw token prefix safely).
  2. **HTTP Cookies (`subtype = 2`):** Header lines `Cookie: <k=v; ...>` or `Set-Cookie: <k=v; ...>`.
  3. **FTP Cleartext Commands (`subtype = 3`):** Line prefix `USER <username>` or `PASS <password>` on FTP control port `21` (or standard FTP command framing ending in `\r\n`).
- **Severity Mapping:**
  - HTTP `Authorization: Basic` or FTP `PASS` $\rightarrow$ `CRITICAL (4)`
  - FTP `USER` $\rightarrow$ `HIGH (3)`
  - HTTP `Cookie` / `Set-Cookie` $\rightarrow$ `MEDIUM (2)`
- **ABI Metrics:**
  - `metric_u32`: credential subtype (`1`=HTTP Basic, `2`=HTTP Cookie, `3`=FTP USER/PASS)
  - `metric_f64`: payload byte offset / length
  - `evidence`: printable ASCII summary (e.g., `"HTTP Basic user:pass"`, `"FTP PASS s3cr3t"`, `"Cookie: sid=..."`)

---

## Rule 4: C2 Beaconing (`detect_beacon.c`)
- **ABI ID:** `VLC_RULE_C2_BEACON = 4`
- **Packet Filter:** IPv4 TCP (`SYN` connection initiations or non-empty data packets) / UDP flows keyed by `(src_ip, dst_ip, dst_port, proto)`.
- **Math (Online Welford Algorithm over Inter-Arrival Deltas):**
  For consecutive timestamps $t_0, t_1, \dots, t_n$ (in microseconds, converted to milliseconds $\Delta t_i = (t_i - t_{i-1}) / 1000.0$, ignoring duplicate same-millisecond bursts $\Delta t_i < 100\text{ ms}$):
  - Sample count $k$ of valid intervals (`k = n` deltas)
  - Running mean $\mu_k = \mu_{k-1} + (\Delta t_k - \mu_{k-1}) / k$
  - Running sum of squares $M_{2,k} = M_{2,k-1} + (\Delta t_k - \mu_{k-1})(\Delta t_k - \mu_k)$
  - Standard deviation $\sigma = \sqrt{M_{2,k} / (k - 1)}$ (freestanding Newton-Raphson `sqrt`)
  - Coefficient of Variation (jitter): $CV = \sigma / \mu_k$
- **Trigger Condition:**
  - At least **`>= 4`** inter-arrival deltas (`>= 5` timed events)
  - Mean interval $\mu \ge 500.0\text{ ms}$ (filters tight bulk transfers)
  - Low jitter: $CV \le 0.15$ ($\le 15\%$ timing variance)
- **Severity Mapping:**
  - $CV \le 0.03$ and $k \ge 8$ $\rightarrow$ `CRITICAL (4)`
  - $CV \le 0.08$ $\rightarrow$ `HIGH (3)`
  - $CV \le 0.15$ $\rightarrow$ `MEDIUM (2)`
- **ABI Metrics:**
  - `metric_u32`: inter-arrival interval count $k$
  - `metric_f64`: mean interval $\mu$ in milliseconds
  - `evidence`: e.g. `"Beacon: mean=5000ms cv=0.012 (n=8)"`
