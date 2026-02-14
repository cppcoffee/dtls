## 2025-01-25 - Resource Exhaustion in Fragment Buffer
**Vulnerability:** The fragment buffer for reassembling handshake messages had a hard size limit but no eviction policy. An attacker could flood the buffer with future fragments (high sequence numbers), filling the buffer and causing legitimate current fragments to be rejected due to overflow, preventing handshake completion.
**Learning:** Buffers that store out-of-order data must have an eviction strategy when full. Simply rejecting new data based on size/count limits allows a DoS if an attacker can control the "future" data.
**Prevention:** Implement an eviction policy that prioritizes data needed for the current state (e.g., lowest sequence number) and evicts data that is furthest in the future when the buffer is under pressure.
