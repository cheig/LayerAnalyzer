# TLS-217 boundary fixtures

`clienthello-vectors.json` contains synthetic ECH-extension and GREASE vectors
from `generate_clienthello_vectors.py`. These classifier inputs prove extension
presence only. `boundary-matrix.json` records independent host/device evidence
for each compatibility boundary; unavailable fixtures must retain a gate impact.

`protocol_fixture.py` and `ech_peer.go` provide real protocol peers for
`TlsProtocolBoundaryTest`. They are test-only and are not linked into the app.

- KeyUpdate: the public OpenSSL `SSL_key_update` API sends `request_update=1`
  from both endpoints. The message callback observes actual handshake messages,
  including the proxy's `request_update=0` replies. Two 32 KiB payloads must match
  in both directions. Peers exchange both close_notify messages before closing.
- ECH: Go `crypto/tls` uses a fresh X25519 ECH key, HKDF-SHA256 and AES-128-GCM.
  Both endpoints must report `ECHAccepted=true` and `inner.boundary.test` for
  the bypass positive control. A second case includes `outer.boundary.test`:
  the client must report `ECHRejectionError`, the engine must end FAILED, and
  the origin must receive zero application bytes with no replay or bypass.
- The Android test copies opaque TLS bytes between the host client and the real
  production gateway. Physical network binding, Android chain/name verification
  with an in-memory fixture root, JNI, Go, CA leasing and encrypted secret storage
  are real. The peers are host processes; this test does not create a VPN or TUN,
  and does not prove Wireshark decryption of a KeyUpdate capture.

Only public certificates and counters use the bounded HTTP control transport.
No CA private key, proxy token or capture secret leaves Android. Fixture server
keys exist only in temporary directories under the ignored work directory;
DELETE or the 40-second watchdog closes peers and removes those files. The
device test deletes only its own UUID capture secrets. No system CA is installed.

## Run

Use the repository's Go 1.27.2, Python 3.12 and a public OpenSSL 3 library. On
Windows the script loads Python's `DLLs/libssl-3.dll`; it uses public C APIs,
never private CPython SSL object offsets. This run used OpenSSL 3.0.13 and
cryptography 50.0.2 in an isolated ignored venv.

```powershell
$tlsGo = (Resolve-Path build/tls-003/tools/go/bin/go.exe).Path
python -m venv build/tls-217/venv
& build/tls-217/venv/Scripts/python.exe -m pip install cryptography==50.0.2
New-Item -ItemType Directory -Force build/tls-217/protocol-fixture | Out-Null
& $tlsGo build -o build/tls-217/protocol-fixture/ech-peer.exe native_build/verification/tls/fixtures/boundary/ech_peer.go
& build/tls-217/venv/Scripts/python.exe native_build/verification/tls/fixtures/boundary/protocol_fixture.py --ech-peer build/tls-217/protocol-fixture/ech-peer.exe --self-test

# Keep this fixture in a separate terminal. Use the actual controlled LAN IP.
& build/tls-217/venv/Scripts/python.exe native_build/verification/tls/fixtures/boundary/protocol_fixture.py --bind 192.168.0.238 --port 18087 --ech-peer build/tls-217/protocol-fixture/ech-peer.exe

# On the host, with the fixture running and the device's VPN stopped:
$env:ANDROID_SERIAL = '<device-serial>'
.\gradlew.bat :app:connectedDebugAndroidTest --offline `
  -PlayanalyzerEnableTls=true -PlayanalyzerTlsProbe=false "-PlayanalyzerTlsGo=$tlsGo" `
  '-Pandroid.testInstrumentationRunnerArguments.class=com.example.layanalyzer.TlsProtocolBoundaryTest' `
  '-Pandroid.testInstrumentationRunnerArguments.hostGateway=192.168.0.238' `
  '-Pandroid.testInstrumentationRunnerArguments.boundaryControlPort=18087' `
  '-Pandroid.injected.androidTest.leaveApksInstalledAfterRun=true'
```

Missing tools, unreachable peers, absent protocol messages and TLS OFF fail the
test; there are no skipped-success branches. The host `--self-test` replaces the
device with a raw byte bridge and proves fixture readiness only.

## Evidence and hashes

2026-10-16: MI 9 / Android 11 / ARM64, TLS ON / probe OFF. Three new boundary
cases plus the two existing `TlsProxyFailureTest` cases passed, **5/0/0/0**.
See [current evidence](../../../../../docs/vpn_tls_decryption_tasks/evidence/TLS-217.md)
for initial failures, fixes, exact commands and limits. Device-only matrix entries
reference the exact method and archived passing XML; the Go matrix check verifies
that the method exists in that XML without failures or skips.

| File | SHA-256 |
|---|---|
| `clienthello-vectors.json` | `c7745b14b6f0b7afc377b2b2390da34f1efc1ac29d17f8a03d823f64e13be40f` |
| `boundary-matrix.json` | `f69ddb93fa403e6698141b085bce18b31027f91cc4d0f84043805e11a3388dcf` |
| `generate_clienthello_vectors.py` | `71f28303bd5348f1af5f26d690d68442f99faf85e4d7d1ec66ed35b111af5765` |
| `ech_peer.go` | `6dfc677ff39750809136de4c22f120d5af94845b52a8f067e8c00d40ee5319a8` |
| `protocol_fixture.py` | `200d80758ff11beafc2d67218150d1fefe9d8659a5a0f518a3e77564916034cd` |
