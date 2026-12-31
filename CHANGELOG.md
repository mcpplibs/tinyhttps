# Changelog

## 0.3.11

The addresses of a host are tried beside each other, within one `connectTimeoutMs`.

* Through 0.3.10 they were tried one after the other, and each had the whole bound: a host whose first
  address leads nowhere (IPv6 on a network that only announces it, one of four addresses that is down)
  took ten seconds longer to reach, and one that answers at none of four took forty. Now the next address
  is begun when one fails or has had 250 ms, the others go on, and the first that stands is taken (RFC 8305).
  The families alternate, from the one the resolver puts first.
* `connectTimeoutMs` is one bound until the connection stands: the lookup, the addresses together, and the TLS
  handshake with what they left. Each had it for itself. The system's own lookup cannot be stopped; what it took
  is taken from the rest. Each wait for a proxy's reply still has the bound for itself.
* The addresses a lookup by hand finds (Termux and Android) are tried in the same way.
* `Socket::connect_any` is that for addresses the caller has.

## 0.3.10

TLS is Mbed TLS 3.6.8, taken as the range `^3.6.8`. Through 0.3.9 it was 3.6.1,
stated exactly.

* 3.6.2 to 3.6.8 are releases of the same long-term branch. They fix 51 published
  vulnerabilities, among them ones a TLS client meets: the authentication of the
  handshake's end, memory read past a message's end, and side channels of the
  private operations. A handshake message a server sends in several records is
  put together, where 3.6.1 ended the handshake.
* The range is what lets one build hold this package and another that uses Mbed
  TLS (`compat.libgit2` asks for `^3.6.8`); two exact versions could not share it.
* Nothing changes for a caller. The new session tickets of TLS 1.3 are ignored by
  the library by default, as this package ignored them, and the name of the server
  is set before every handshake, which 3.6.3 requires.

## 0.3.9

`connectTimeoutMs` bounds the TCP connect above openkal too, and an address that
does not answer is waited for once.

* The C library above openkal has no `connect` that begins a connection and
  reports later: on a non-blocking socket as well it returns once the connection
  stands or has failed. At an address nobody answers at, `connectTimeoutMs =
  10000` was therefore two minutes on Linux, and a stop token was seen after
  that. Where the C library may do so (`platform::connect_may_block`) the call is
  made on a thread of its own, and the bound and the token end the wait for it.
  The socket of a call that was given up is closed by that thread when the call
  returns.
* `Socket::connect` queried the name servers by hand whenever the first attempt
  had failed, also where the system's resolver had named an address and it was
  the address that did not answer. The same address was then waited for a second
  time. The query by hand is made where the resolver names none.
* `examples/openkal` measures the bound at an address of RFC 5737, and CI
  requires its line.

## 0.3.8

The trusted roots of openSUSE and SLE are found. They are in
`/etc/ssl/ca-bundle.pem`, which `load_ca_certs` did not try, so every HTTPS
request on those systems failed unless `SSL_CERT_FILE` was set. The file Fedora
and RHEL keep them in, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, is
tried as well, for a system without the older name that links to it.

`ca_bundle_paths(prefix)` answers the files that are tried, in their order.

## 0.3.7

A connection that stops moving no longer holds a request, wherever it stops, and
a request body can be streamed from a file or any other source of known length.
It is a patch release, so a dependency written as a caret range,
`tinyhttps = "^0.3.1"`, resolves to it. Everything is added; the one change in
behaviour, a stall inside a TLS record now failing after `readTimeoutMs`, is the
end of a hang rather than a new failure mode.

### `readTimeoutMs` bounds every `recv` and `send`

[#28](https://github.com/mcpplibs/tinyhttps/issues/28). The wait before a read
was bounded; the read mbedtls makes to complete a TLS record once its first
bytes have arrived was not. A peer that stopped inside a record, with the
connection open, held `send`, `send_stream` and `download_to_file` for good: with
`readTimeoutMs = 5000` a request was still waiting after 40 s. A write to a peer
that stopped reading did the same.

* `Socket::set_idle_timeout` bounds each wait before a `recv` or `send` of the
  connection; `bio_recv` and `bio_send` wait against it. The client sets it to
  `readTimeoutMs` for every exchange, after the connection is open, so inside an
  `https://` proxy's tunnel it is the socket at the bottom that carries it.
  `TlsSocket` gains `set_idle_timeout` and `idle_timeout_hit`; `Socket` gains
  `wait_before_send`, `idle_timeout_hit` and `set_send_timeout`.
* The kernel's send timeout (`SO_SNDTIMEO`) is set to the same value, for the
  send that the poll found room for and that then wants more room than was free.
* `write_all` bounds the time without progress instead of the whole write, so a
  large body on a slow link is not cut while it is moving.
* A stop token now also ends a write blocked on a peer that is not reading.
* The errors are the existing ones: `Read timed out before the declared length`,
  `No response`, `Write failed`.
* `tests/test_idle_timeout.cpp`: a peer that stops inside a record (the head,
  the body, a stream, a download), a peer that stops reading, and an upload and
  a download that keep moving for several times the bound. Without the bound
  the first five wait the full 20 s the peer holds on for.

### Streaming a request body

A body had to be a `std::string`, so uploading a file meant holding it in
memory.

* `BodySource` is a size and a function that reads the bytes at an offset;
  `HttpRequest::bodySource` sends it with `Content-Length`, in 64 KiB slices.
  `BodySource::file(path)` reads a file.
* The source is read again from offset 0 when the request is sent once more, on
  a stale pooled connection or a 307/308 redirect; a 301, 302 or 303 drops it
  with the method.
* A source that fails ends the request with `statusCode` 0 and
  `Request body source failed at byte N of M`; the server, still owed bytes, has
  not acted on it. A request with both `body` and `bodySource` is refused before
  anything is sent.
* `tests/test_body_source.cpp` compares the bytes the server received.

### CI

* The Windows job runs `test_idle_timeout` and `test_body_source` with the other
  hermetic tests.

## 0.3.6

On Windows every request works again. It is a patch release, so a dependency
written as a caret range, `tinyhttps = "^0.3.1"`, resolves to it.

### Winsock is started at the first socket

[#26](https://github.com/mcpplibs/tinyhttps/pull/26). `Socket::platform_init()`
(WSAStartup) existed and was never called. On Windows the first `connect` then
ran `socket()` and `getaddrinfo()` with Winsock unstarted, and every request
ended in `statusCode = 0`, `statusText = "Connection failed"`, with nothing
saying why.

* `Socket::ensure_platform_started()` runs once per process at the top of
  `Socket::connect`, before the first `socket()` or `getaddrinfo()`;
  `Socket::platform_started()` says whether it ran.
* `platform_init()` is unchanged and still public.
* `tests/test_winsock_start.cpp` is the first socket of its process and checks
  both.

## 0.3.5

A handshake that never completes no longer holds a request for good, and a
private CA can be trusted alongside the default store. It is a patch release, so
a dependency written as a caret range, `tinyhttps = "^0.3.1"`, resolves to it;
the one change in behaviour, a handshake slower than `connectTimeoutMs` now
failing, is the end of a hang rather than a new failure mode, and is described
below.

### TLS handshake time limit

[#25](https://github.com/mcpplibs/tinyhttps/pull/25). The TLS handshake is
bounded by `connectTimeoutMs`. It had no limit: after the
TCP connection was up, a server (or an https:// proxy) that accepted it and never
sent its ServerHello held `send`, `send_stream` and `download_to_file` for good
unless the caller passed a stop token.

* The handshake gives up once `connectTimeoutMs` has passed since it began, and
  `statusText` is `TLS handshake timed out`. This covers the handshake with the
  target, with an https:// proxy, and with the target inside an https:// proxy's
  tunnel. The limit is on the handshake as a whole, so a peer that sends a byte
  at a time does not hold it open.
* Behaviour change: a handshake slower than `connectTimeoutMs` (10 s by default)
  now fails where it used to complete. Each step of setting up a connection (the
  TCP connect, a proxy's reply, a handshake) has `connectTimeoutMs` to itself, so
  the whole can take several times that.
* `TlsSocket::connect` bounds the handshake with the `timeoutMs` it already
  took for the TCP connect, so a caller of it directly sees the change too.
* `TlsSocket::connect_over` takes a trailing `handshakeTimeoutMs`, `-1` (the
  default) for no limit; a call by name compiles unchanged, a pointer to it needs
  the new parameter in its type. `Socket` gains `set_deadline`, `deadline_hit`
  and `wait_before_recv`.

### Extra CA certificates

[#24](https://github.com/mcpplibs/tinyhttps/pull/24). `HttpClientConfig::extraCaFile` is a path to a PEM file whose certificates are
trusted in addition to the default store, which `SSL_CERT_FILE` can only replace.
It is for a private CA or a proxy that re-signs TLS.

* It applies wherever a trust store is built: the target, and the connection to
  an `https://` proxy.
* A file that cannot be read or holds no certificate fails the connection, and
  `statusText` names the file.
* `proxy_tunnel` takes the path as a trailing default argument, and `TlsSocket`
  gains `set_extra_ca_file`. Nothing changes while the field is empty.

### CI

* The openkal job on Windows asks Git for Windows where its CA bundle is; 2.56
  moved it from `mingw64/` to `ucrt64/`, and the job failed before it ran.
* The Windows job runs `test_handshake_timeout` and `test_extra_ca` with the
  other hermetic tests.

## 0.3.4

A request in flight can be abandoned from another thread. Everything is added
and nothing changes without a token, so it is a patch release: a dependency
written as a caret range, `tinyhttps = "^0.3.0"`, resolves to it. A bare version
such as `"0.3.3"` is exact in mcpp and stays where it is.

### Cancellation

`send`, `send_stream` and `download_to_file` take an optional `std::stop_token`
as their last argument ([#23](https://github.com/mcpplibs/tinyhttps/pull/23)).

* When the token is stopped the call returns within about 50 ms, and the
  connection is closed instead of being returned to the pool. It covers the
  connect, the exchange with an HTTP, https or SOCKS5 proxy, the TLS handshake,
  waiting for the response head, reading the body and the gaps between
  streaming callbacks.
* `HttpResponse::cancelled` says so. Before the status line arrives the response
  is `statusCode` 0 with `statusText` and `bodyError` `Cancelled`; after it,
  `statusCode` is the server's and `bodyError` is `cancelled`. `ok()` does not
  look at `cancelled`, as it does not look at `bodyComplete`.
* `DownloadToFileResult::cancelled` is the same for a download, set by the token
  or by `isCancelled`, with `error` `Cancelled` or `cancelled` as above. A
  destination that failed first is reported as `writeFailed` instead.
* A cancelled request is not retried on a new connection, and its redirect is
  not followed.
* A token belongs to its call. It is set on the socket at the bottom of the
  connection (through an https:// proxy, the one beneath the tunnel) and taken
  off when the connection goes back to the pool, so a token stopped after its
  call returned — `std::jthread` stops its own in its destructor — does not
  reach the next call on that connection.
* Not covered: name resolution (`getaddrinfo`, and the lookup `socks5://` does
  for the target), and a write that is blocked because the server is not
  reading.
* `proxy_tunnel` takes the token as a trailing default argument. `Socket` and
  `TlsSocket` gain `set_stop`, and `Socket` gains `stop_possible`.
* A call through a pointer to `HttpClient::send`, `send_stream` or
  `download_to_file` needs the new parameter in the pointer's type; a call by
  name compiles unchanged.
* libc++ 20 and 22 fail to link `std::stop_source::request_stop()` in a file
  that includes a standard header such as `<thread>` before `import std;`.
  Import first in such a file; libc++ 23 and libstdc++ are not affected.

### openkal

* Where the C library is musl, the TLS random generator is seeded from musl's
  `getentropy` rather than from mbedTLS's reading of `/dev/urandom`. Above
  openkal on x86_64-windows-musl that file does not exist, and every handshake
  failed with "CTR_DRBG - The entropy source failed".
* `examples/openkal` follows mcpp-index's openkal measurement: runtime 0.15.2,
  and a cancellation check against a local listener that needs no network. CI
  runs it on x86_64-linux-gnu, x86_64-linux-musl, aarch64-linux-musl (qemu) and
  x86_64-windows-musl, which is built on Linux and run on Windows itself.

### CI

* Linux runs every test under gcc 16 and under llvm 22 with libc++.
* macOS (arm64, llvm 22) runs every test. Nothing ran on macOS before.
* Windows (msvc and llvm 20) runs the hermetic tests as well as `test_ca_store`.

## 0.3.3

**Behaviour change, and the reason for this release:** `verifySsl = true` (the
default) now verifies the server certificate, and with no CA bundle to verify
against a connection fails instead of going ahead unverified
([#20](https://github.com/mcpplibs/tinyhttps/issues/20)). It is a patch release
so that every dependency written `tinyhttps = "0.3.x"` receives it.

### Certificate verification

`verifySsl = true` now verifies the server certificate. The handshake used to
complete with any certificate (a self-signed one, one for another host, an
expired one) because `MBEDTLS_SSL_VERIFY_OPTIONAL` was set and nothing read the
result afterwards.

* The handshake fails when the chain is not trusted, the certificate has expired
  or its name is not the host being connected to. The reason is in `statusText`,
  for example `certificate verification failed: The certificate validity has
  expired`; other handshake failures carry the mbedTLS error text. A refused TCP
  connection still reads `Connection failed`.
* Behaviour change: with `verifySsl = true` and no CA bundle found
  (`SSL_CERT_FILE` unset or unreadable, none of the system locations present),
  the connection fails with a message saying so, where it used to go ahead
  unverified. Point `SSL_CERT_FILE` at a PEM bundle, or set `verifySsl = false`.
* On Windows, when `SSL_CERT_FILE` is not set, the roots in the system `ROOT`
  certificate store that are usable for TLS servers are read. That code is built
  only for Windows Sockets targets, not for the musl one. MinGW builds need
  `-lcrypt32`, as they already need `-lws2_32`.
* `examples/openkal` exits 1 when the certificate is refused; it used to read
  every failure as an absence of network. CI builds and runs the Windows store
  reader on windows-2022 under msvc and llvm (`tests/test_ca_store.cpp`).
* MSVC builds link `bcrypt`, from which mbedTLS draws entropy; its package asks
  for it as `-lbcrypt`, which link.exe does not read.

### Proxies

Proxy URLs carry credentials, and a proxy that refuses the tunnel says why.

`parse_proxy_url` split a URL at the first colon, so `user:pass@host:3128` came
out as host `user` and a port made of the digits of `pass@host:3128`. It also
dropped the scheme, which meant `https://proxy:8443` was spoken to as plain
HTTP. And every refusal, whatever the proxy said, reached the caller as
`Connection failed`.

* `user:password@` in the proxy URL is percent-decoded and sent as a Basic
  `Proxy-Authorization` header on the `CONNECT`. Brackets around an IPv6 host
  are understood, and a port that is not 1..65535 is 0 rather than a truncation.
* `ProxyConfig` gains `scheme`, `hasCredentials`, `user` and `password`.
  `parse_proxy_url` still returns the same type, and `host` and `port` keep
  their meaning.
* A refused tunnel is reported in `statusText`: `proxy rejected the credentials:
  407 Proxy Authentication Required` when credentials were sent,
  `proxy requires credentials: ...` when none were, `proxy refused CONNECT: ...`
  for any other status. Any 2xx answer opens the tunnel; before, only 200 did.
* A scheme this library does not speak is an error (`proxy: unsupported scheme
  'socks4'`) where it used to be read as HTTP.
* New `proxy_tunnel` returns the tunnel together with the reason it could not
  be made. `proxy_connect` keeps its signature and calls it, so it also accepts
  any 2xx answer now.
* An `https://` proxy URL is spoken to over TLS: the session to the proxy
  carries the `CONNECT`, and the session to the target runs inside the tunnel.
  `TlsSocket` can now run over another `TlsSocket` (`connect_over` takes the
  lower session), and its `wait_readable` asks that session rather than the
  descriptor, because the bytes may already be decrypted there. The proxy
  connection is set up like the one to the target, `verifySsl` included. The
  default port for `https` is 443.
* SOCKS5 proxies: `socks5://` resolves the target's name here and sends the
  proxy an address, `socks5h://` sends the name. An address literal is sent as
  an address in both. The client offers no authentication, plus the
  username/password method when the URL has credentials. Failures are reported
  in `statusText` the same way as for an HTTP proxy. The default port is 1080.
  SOCKS4 is not supported and, like any unknown scheme, is an error.
* `Socket::resolve_address` returns the address a name resolves to as raw bytes.
* The connection to an `https://` proxy is verified like the connection to the
  target, and a refusal names both the hop and the reason, for example
  `proxy: could not open a TLS connection to proxy:443: certificate
  verification failed: ...`. The CONNECT, and any credentials, are sent only
  after the proxy's certificate has verified.
* A failed handshake inside a tunnel closes the tunnel's session as well.

## 0.3.2

`download_to_file` no longer reports success for a file the disk did not keep.

It called `ofs.write` for each body chunk without looking at the stream, added
each chunk's size to `bytesWritten` from what the network delivered, and set
`bytesWritten` after `ofs.close()` without looking at that either. On a full disk
(`ENOSPC`) the transfer therefore succeeded: a 420,831,054 byte download left
220,979,200 bytes on disk while `bytesWritten` said 420,831,054 and `ok()` was
true, and the caller blamed the source (a checksum mismatch) for what was the
local disk.

* Each chunk is flushed and the stream checked. On the first failure the
  transfer stops reading, `error` becomes `write <path>: <reason>` (the reason
  is `errno` as `std::generic_category` words it, for example `No space left on
  device`), and the connection is dropped rather than returned to the pool with
  the rest of the body still on it. Closing the file is checked the same way.
* `DownloadToFileResult::writeFailed` is new and is true when the fault is the
  destination rather than the source: the write failed, the close failed, or the
  file could not be opened (`error` is still `Cannot open file: <path>` for the
  last).
* `DownloadToFileResult::bytesReceived` is new: the bytes of body the
  connection delivered.
* `DownloadToFileResult::bytesWritten` changes meaning, and this is the one
  behaviour change: it now counts bytes the file accepted, where it used to
  count bytes the network delivered. The two are equal for every transfer that
  did not fail to write. When a write fails, the chunk that failed is not
  counted, though the file may hold part of it, so the value is a floor on the
  file's size.

## 0.3.1

The socket interface is selected by the C library rather than by the operating
system ([mcpp-index#435](https://github.com/mcpplibs/mcpp-index/issues/435)).
Above openkal on Windows the C library is musl and `winsock2.h` is not in the
dependency graph; the POSIX interface is used there, selected in `mcpp.toml` by
`cfg(c-abi = "musl")`. A Windows build with the platform's C runtime is
unchanged. `platform::is_windows` is renamed `platform::uses_winsock`.

## 0.3.0

Closes [#15](https://github.com/mcpplibs/tinyhttps/issues/15) (a socket returned
to the pool with bytes still owed on it) and
[#16](https://github.com/mcpplibs/tinyhttps/issues/16) (a write to a departed
peer killing the host process).

**#15 named two of the eleven paths that could leak a connection.** All eleven
are fixed here. Four of the other nine turned up while verifying the report — a
redirect, a non-2xx and a failed file open, none of which involve a timeout or a
truncation at all, plus a `Content-Length` past 32 bits — and two more (the
streaming reader's `Content-Length` exits) were regressions 0.2.10 had
introduced.

### Read this first

**If you are on 0.2.10 and use `send_stream`, upgrade.** 0.2.10 added a
`Content-Length` branch to the streaming reader whose two exits — a read timeout
and an end of stream — left the connection marked reusable where the branch they
replaced never did. A stream cut short therefore poisoned the next request on
that client.

**Malformed responses that used to be accepted in silence now report an error.**
A status line that is not one, a chunk header that does not parse, a header
block cut short by a timeout: each of these used to produce a plausible-looking
result. They are not new failures — they are failures that were previously
invisible. `HttpResponse::bodyError` says which.

**Nothing in the API was removed or changed shape.** Existing code compiles
unchanged, and `ok()` means exactly what it did.

### Fixed

- **A write to a socket whose peer has gone away no longer raises `SIGPIPE`**
  (#16). `Socket::write` sends with `MSG_NOSIGNAL` where the platform has it and
  sets `SO_NOSIGPIPE` on the descriptor where it does not. Previously a program
  that had not disarmed the signal itself — the default — was killed with exit
  status 141, most often from inside the pool's own clean-up. The library no
  longer changes its host's signal disposition either, which is what mbedtls's
  own network layer does and what replacing that layer had silently dropped.
- **A connection is returned to the pool only when the body was read to the end
  its framing declared** (#15). Ten early-return paths each had to remember to
  mark the connection unusable and several did not; the invariant is now carried
  by a guard whose default is to drop, so a path that does nothing is safe.
  The paths that were leaking: a stream that timed out or ended mid-body, a
  chunk that was cut short, a chunked download that failed, a download whose
  declared body was cut short, **a redirect whose body was never read**, **a
  non-2xx whose error body was never read**, and **a download whose output file
  could not be opened**. The last three are ordinary paths with no timeout and
  no truncation involved.
- **A status line that is not a status line is rejected** rather than mined for
  digits. `BBBB 999 XHTTP/1.1 200 OK` — leftover body bytes read as a status
  line — used to be reported as an ordinary `999`.
- **A `Content-Length` past 32 bits is no longer truncated.** `send()` held it in
  an `int`, so `4294967296` became `0`, the body was taken for empty, and the
  socket went back into the pool with four gigabytes owed on it. This was the
  only pool defect a server could trigger with a single header.
- **A chunk header that does not parse is not a terminal chunk.** `send()` still
  used the salvaging hex parser, which returned `0` — the value that means "body
  ends here" — for an empty line, and an empty line is what a timed-out read
  produced.
- **A header block cut short by a timeout is an error**, not the end of the
  headers. The reader went on to the body with half the headers and no framing.
- **The CRLF after chunk data is verified** in `send()` and `send_stream`, as it
  already was in `download_to_file`.
- **`download_to_file` parses `Content-Length` strictly**, as the other two
  readers already did.
- **A response with no body is not read for one.** 204 and 304 carry a
  `Content-Length` describing what a `GET` would have returned; reading that many
  bytes consumed the next response instead. Only `HEAD` was handled.
- **An interim 1xx response is read past rather than returned as the answer**
  (RFC 9112 §2.1). A `103 Early Hints` — sent proactively by several CDNs — or a
  `100 Continue` — sent for any request carrying `Expect: 100-continue` — was
  reported to the caller as the result, and the real response was then read as
  its body. Found by review, along with the fact that skipping the body of a 1xx
  without also reading past it would have marked the connection clean with the
  real response still on it: issue #15 arriving by another door.
- **An end of stream is no longer reported as a transport error.** The BIO under
  mbedtls answered a peer's FIN with `MBEDTLS_ERR_NET_CONN_RESET`; mbedtls's own
  BIO passes the zero through, and `ssl_fetch_input` tests for exactly that zero
  to produce `SSL_CONN_EOF` (`ssl_msg.c:2251`). Since most servers close without
  a TLS `close_notify`, a body whose framing *is* the close — legal per RFC 9112
  §6.3 — read as truncated: `download_to_file` set `error` and `ok()` returned
  false for a file that had arrived complete and correct.
- **TLS back-pressure is waited on rather than retried once and abandoned.** A
  slow peer used to reach the caller as an unexplained `"Write failed"`.

### Added

- `HttpResponse::bodyComplete` and `HttpResponse::bodyError` — whether the body
  arrived in full, and why not. A truncated 200 and a complete 200 were
  previously indistinguishable. `ok()` does not consult them, so no existing
  behaviour changes.
- `HttpClientConfig::maxResponseBodyBytes` (default 64 MiB) — bounds what
  `send()` will hold in memory. A server could previously induce an allocation of
  any size by writing a header, and reach an undocumented `std::length_error`.
  Does not bound `download_to_file` or `send_stream`, which stream.
- `HttpClientConfig::retryOnStaleConnection` (default true) — resend once when a
  connection taken from the pool turns out to have been closed while idle, which
  is routine server behaviour the client cannot see until it writes. Without it
  such a request returned `statusCode = 0, "No response"` for a request the
  server never saw. The window is one attempt, on a pooled connection, before a
  single response byte has arrived.
- `parse_status_line`, exported and unit-testable without a server, alongside
  `parse_content_length` and `parse_chunk_size_line`.
- `TlsSocket::read_some`, returning `Data`/`WouldBlock`/`Eof`/`Error`. `read()`
  collapsed an end of stream and a transport that was not ready into the same
  `0`, which is why callers could not tell a finished body from a stalled one.
  `read()` is unchanged and still exported.
- `examples/openkal` — the library built above
  [openkal](https://github.com/mcpplibs/openkal), making a real HTTPS request
  through `kal_net_connect`. Run in CI.
- **Project templates**, scaffolded with `mcpp new --template tinyhttps[:name]`:
  `fetch` (default), `download` and `stream`, one per entry point.
  `tools/template_smoke.sh` renders and builds each of them against the working
  tree — a template can only be checked before the release that ships it, not
  after — and CI runs it.

### Changed

- `send`, `send_stream` and `download_to_file` share one status-line parser, one
  header reader and one body reader. They previously carried three near-copies,
  and every past hardening had landed on one or two of them — which is the whole
  of why #15 had eight instances rather than one.
- A short 3xx or error body is drained (up to 64 KiB) so the connection survives
  a redirect, instead of being dropped with it.
- `send_stream` no longer overwrites the server's reason phrase with a transfer
  error; the reason goes to `bodyError`.

### Tests

`tests/` had no keep-alive coverage at all, which is why the 0.2.10 regression
was merged green. It now has a scripted in-process TLS server, and every pool
test asserts **how many TCP connections the server saw** as well as what came
back — the report for #15 contains a case whose output is byte-for-byte correct
and whose only symptom is the connection count.

Each fix was checked by mutation: reverting it in the source makes specific tests
fail, and restoring it makes them pass.
