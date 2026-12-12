# TLSDiagnostics

Use avgx/SSLPinning for Trust diagnostics.

`TLSProbe.inspect` accepts `https://` and `rtsps://` URLs. An `rtsps://` URL is probed as TLS to the same host and port (port 322 when omitted), so the certificate chain, system trust and pinning result can be inspected with the same `ServerTrustPolicy` used by the RTSPS client. Only the TLS handshake is used; the HTTP request made by `URLSession` is expected to be rejected by an RTSP server.

```swift
let result = try await TLSProbe.inspect(
    for: URL(string: "rtsps://camera.local:8322/stream")!,
    policy: .system
)
```
