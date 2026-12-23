module;

// The socket interface is chosen by the C library, not by the operating
// system. On Windows with the platform's own C runtime it is Windows Sockets;
// where the C library is POSIX-shaped (openkal-musl, selected in mcpp.toml by
// `cfg(c-abi = "musl")`) it is the POSIX interface on every system, Windows
// included.
#if defined(_WIN32) && !defined(TINYHTTPS_POSIX_SOCKETS)
#define TINYHTTPS_WINSOCK 1
#endif

#ifdef TINYHTTPS_WINSOCK
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cerrno>
#endif

export module mcpplibs.tinyhttps:socket;

import std;
import :platform;

namespace mcpplibs::tinyhttps {

inline std::atomic<bool> platform_started_{ false };

#ifdef TINYHTTPS_WINSOCK
using SocketHandle = SOCKET;
constexpr SocketHandle INVALID_SOCKET_FD = INVALID_SOCKET;
#else
using SocketHandle = int;
constexpr SocketHandle INVALID_SOCKET_FD = -1;
#endif

export class Socket {
public:
    Socket() = default;

    ~Socket() {
        close();
    }

    // Non-copyable
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    // Move constructor
    Socket(Socket&& other) noexcept
        : fd_(other.fd_), stop_(std::move(other.stop_)), deadline_(other.deadline_)
        , deadline_hit_(other.deadline_hit_), idleTimeoutMs_(other.idleTimeoutMs_)
        , idle_hit_(other.idle_hit_) {
        other.fd_ = INVALID_SOCKET_FD;
    }

    // Move assignment
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = other.fd_;
            stop_ = std::move(other.stop_);
            deadline_ = other.deadline_;
            deadline_hit_ = other.deadline_hit_;
            idleTimeoutMs_ = other.idleTimeoutMs_;
            idle_hit_ = other.idle_hit_;
            other.fd_ = INVALID_SOCKET_FD;
        }
        return *this;
    }

    [[nodiscard]] bool is_valid() const {
        return fd_ != INVALID_SOCKET_FD;
    }

    // Once the token is stopped, every wait on this socket (connect included)
    // ends within 50 ms and reports "not ready".
    void set_stop(std::stop_token stop) { stop_ = std::move(stop); }

    [[nodiscard]] bool stop_possible() const { return stop_.stop_possible(); }

    // Bounds the TLS handshake: until it is cleared, `wait_before_recv` and
    // `wait_before_send` give up once this time has passed. Cleared once the
    // handshake is over.
    void set_deadline(std::optional<std::chrono::steady_clock::time_point> deadline) {
        deadline_ = deadline;
        deadline_hit_ = false;
    }

    // True once a wait gave up because of the deadline.
    [[nodiscard]] bool deadline_hit() const { return deadline_hit_; }

    // Bounds every `recv` and `send` of the connection: each waits at most
    // `timeoutMs` for the socket to become ready, and gives up after that. A
    // negative value waits without limit, as before 0.3.7.
    //
    // WHY EVERY CALL AND NOT ONLY THE WAIT BEFORE A READ. The HTTP reader waits
    // with `readTimeoutMs` before it reads, but once the first bytes of a TLS
    // record have arrived that wait answers true, and mbedtls completes the
    // record through `bio_recv`. A peer that stopped inside the record held that
    // `recv` for good (issue #28): with `readTimeoutMs = 5000` a request was still
    // waiting after 40 s. A write to a peer that stopped reading held `send` the
    // same way. The bound is on each call, so a transfer that keeps moving is
    // never cut, however long it takes in total.
    void set_idle_timeout(int timeoutMs) {
        idleTimeoutMs_ = timeoutMs;
        idle_hit_ = false;
        set_send_timeout(timeoutMs);
    }

    // True once a wait gave up because the idle bound passed.
    [[nodiscard]] bool idle_timeout_hit() const { return idle_hit_; }

    // What `bio_recv` and `bio_send` call ahead of a `recv` or `send` that would
    // otherwise block. True when the call now will not block. With no token, no
    // deadline and no idle bound they answer true without waiting, so the plain
    // call is as it was.
    //
    // A wait that ends before its end is waited again for what is left: a
    // signal ends `poll` with EINTR even under SA_RESTART, which the blocking
    // call this wait stands in front of would have restarted. A bound is hit
    // only when the clock says so.
    bool wait_before_recv() { return wait_before_io(true); }
    bool wait_before_send() { return wait_before_io(false); }

    bool connect(const char* host, int port, int timeoutMs) {
        // Winsock first: a socket or getaddrinfo before WSAStartup fails with
        // WSANOTINITIALISED, which reaches the caller as a bare "Connection failed".
        ensure_platform_started();
        // Close existing connection if any
        if (is_valid()) {
            close();
        }

        auto portStr = std::to_string(port);

        // Resolve via the system resolver (getaddrinfo). On Termux/Android a
        // musl-static build can't — its nameservers live in $PREFIX/etc/resolv.conf
        // which libc never reads — so fall back to a manual DNS query there.
        // `resolved` says that the resolver named an address: when that address does
        // not answer, a query by hand would find the same one and wait for it again.
        bool resolved = false;
        auto try_resolved = [&](const char* node, bool numeric) -> bool {
            if (stop_.stop_requested()) return false;
            struct addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;
            if (numeric) hints.ai_flags = AI_NUMERICHOST;

            struct addrinfo* result = nullptr;
            if (::getaddrinfo(node, portStr.c_str(), &hints, &result) != 0 || result == nullptr) {
                return false;
            }
            resolved = true;
            bool ok = connect_addrinfo(result, timeoutMs);
            ::freeaddrinfo(result);
            return ok;
        };

        if constexpr (platform::uses_winsock) {
            return try_resolved(host, /*numeric=*/false);
        } else {
            // Fall back to a manual DNS query when libc can't resolve (Termux:
            // nameservers live in $PREFIX/etc/resolv.conf, which libc ignores).
            auto try_manual = [&]() -> bool {
                if (stop_.stop_requested()) return false;
                // DNS must be snappy: a UDP query to a working resolver answers
                // in well under a second. Cap it hard (independent of the much
                // larger connect timeout) so an intermittently-dropped packet to
                // 8.8.8.8 can't stall a connect for tens of seconds per host.
                // Plain ternary, not std::min: <winsock2.h> defines a `min`
                // macro that would mangle std::min on the (compiled-but-discarded)
                // Windows branch of this if constexpr.
                constexpr int kDnsTimeoutMs = 2500;
                int dnsTimeout = (timeoutMs > 0 && timeoutMs < kDnsTimeoutMs)
                                     ? timeoutMs : kDnsTimeoutMs;
                for (const auto& ip : platform::resolve_fallback(host, dnsTimeout)) {
                    if (try_resolved(ip.c_str(), /*numeric=*/true)) return true;
                }
                return false;
            };

            // No libc resolver config but a relocatable one exists → resolve
            // manually first to avoid a multi-second stall on a dead 127.0.0.1:53.
            if (!platform::system_resolver_configured()) {
                return try_manual() || try_resolved(host, /*numeric=*/false);
            }
            return try_resolved(host, /*numeric=*/false) || (!resolved && try_manual());
        }
    }

    // The first address `host` resolves to, as network-order bytes: four for
    // IPv4, sixteen for IPv6, none when it does not resolve. IPv4 wins when both
    // exist, which is what a SOCKS5 proxy of any age can be asked for.
    // `numericOnly` accepts an address literal and nothing else, with no lookup.
    static std::vector<unsigned char> resolve_address(const char* host, bool numericOnly = false) {
        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (numericOnly) hints.ai_flags = AI_NUMERICHOST;

        std::vector<unsigned char> bytes;
        struct addrinfo* result = nullptr;
        if (::getaddrinfo(host, nullptr, &hints, &result) == 0 && result != nullptr) {
            for (auto* rp = result; rp != nullptr; rp = rp->ai_next) {
                if (rp->ai_family == AF_INET) {
                    auto* in = reinterpret_cast<unsigned char*>(
                        &reinterpret_cast<struct sockaddr_in*>(rp->ai_addr)->sin_addr);
                    bytes.assign(in, in + 4);
                    break;
                }
                if (rp->ai_family == AF_INET6 && bytes.empty()) {
                    auto* in = reinterpret_cast<unsigned char*>(
                        &reinterpret_cast<struct sockaddr_in6*>(rp->ai_addr)->sin6_addr);
                    bytes.assign(in, in + 16);
                }
            }
            ::freeaddrinfo(result);
        }

        // As in `connect`: where libc has no resolver configuration (Termux),
        // fall back to a manual query.
        if constexpr (!platform::uses_winsock) {
            if (bytes.empty() && !numericOnly) {
                for (const auto& ip : platform::resolve_fallback(host, 2500)) {
                    bytes = resolve_address(ip.c_str(), true);
                    if (!bytes.empty()) break;
                }
            }
        }
        return bytes;
    }

    // Connect to the first reachable address in a resolved list.
    bool connect_addrinfo(struct addrinfo* result, int timeoutMs) {
        for (auto* rp = result; rp != nullptr; rp = rp->ai_next) {
            if (stop_.stop_requested()) return false;
            SocketHandle fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
            if (fd == INVALID_SOCKET_FD) {
                continue;
            }

            // macOS and the BSDs spell "do not raise a signal" as a socket
            // option rather than as a send flag; `write` below carries the flag
            // for the platforms that have one.
            //
            // NOTHING SELECTS THIS AND NOTHING MAY. It is not a feature, not
            // a config field and not a runtime probe: the preprocessor reads the
            // target's own <sys/socket.h> and the answer is already complete.
            // Measured on this machine — glibc: SO_NOSIGPIPE absent,
            // MSG_NOSIGNAL 0x4000; musl (Termux, Alpine, openkal-musl):
            // SO_NOSIGPIPE absent, MSG_NOSIGNAL 0x4000; Darwin/BSD: the reverse;
            // Windows: neither, and no SIGPIPE to raise.
            //
            // Making it selectable would be actively wrong. A consumer who left
            // it off on macOS would get exactly issue #16 — the process killed
            // by a signal it never armed — and would get it silently, on a
            // platform they may not build for themselves. A property that only
            // prevents harm and costs one setsockopt is not a choice worth
            // offering; there is no target where the name exists and setting it
            // is undesirable.
            //
            // This does NOT touch the process's signal disposition, so a program
            // that wants SIGPIPE on its own stdout still gets it. That is the
            // whole reason to prefer this over mbedtls's `signal(SIGPIPE,
            // SIG_IGN)`, which changes it for everything the host does.
            //
            // Best-effort: a failure leaves the socket with the disposition it
            // had before this line.
            //
            // #ifdef, not `if constexpr`: the name does not exist on Linux or
            // Windows, and both arms of an `if constexpr` must compile.
#ifdef SO_NOSIGPIPE
            int nosigpipe = 1;
            ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE,
                         reinterpret_cast<const char*>(&nosigpipe), sizeof(nosigpipe));
#endif

            // Set non-blocking
            if (!set_non_blocking(fd, true)) {
                close_handle(fd);
                continue;
            }

            const auto begun = std::chrono::steady_clock::now();
            const Connect connect = begin_connect(fd, rp->ai_addr, static_cast<int>(rp->ai_addrlen), timeoutMs);
            if (connect == Connect::abandoned) continue;   // the socket is the thread's to close

            bool connected = connect == Connect::done;
            if (connect == Connect::pending && wait_fd(fd, left_of(timeoutMs, begun), false)) {
                int err = 0;
                socklen_t len = sizeof(err);
                connected = ::getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0;
            }

            if (connected) {
                // Restore blocking mode
                set_non_blocking(fd, false);
                fd_ = fd;
                return true;
            }

            close_handle(fd);
        }

        return false;
    }

    int read(char* buf, int len) {
        if (!is_valid()) return -1;
        return static_cast<int>(::recv(fd_, buf, len, 0));
    }

    // A WRITE TO A SOCKET WHOSE PEER HAS GONE AWAY RAISES SIGPIPE, AND A
    // PROGRAM THAT HAS NOT DISARMED IT — THE DEFAULT — IS KILLED RATHER THAN
    // TOLD. That is issue #16, and it is this library's defect rather than its
    // caller's: the fd is one this class created, and the write that meets a
    // dead peer is most often the `close_notify` the pool's own clean-up sends.
    //
    // mbedtls guards against this in `net_prepare` (net_sockets.c:114) with a
    // process-wide `signal(SIGPIPE, SIG_IGN)`. This library replaces mbedtls's
    // network layer with its own BIO and never calls `mbedtls_net_init`, so it
    // dropped that guard without putting anything in its place. MSG_NOSIGNAL is
    // the better replacement in any case: a library has no business changing
    // its host's signal disposition.
    //
    // The failure travels along paths that already exist — `bio_send` maps a
    // non-positive return to MBEDTLS_ERR_NET_SEND_FAILED, and `TlsSocket::close`
    // already ignores what close_notify returns — so the successful path is
    // unchanged byte for byte.
    //
    // #ifdef, not `if constexpr`: the macro does not exist on Windows (which has
    // no SIGPIPE either) or on the BSDs (which use SO_NOSIGPIPE, set in
    // `connect_addrinfo`), and both arms of an `if constexpr` must compile. That
    // is the trap 5e7d66f fixed in the resolver stubs.
    //
    // Above openkal the flag is accepted and ignored — openkal has no signals at
    // all (openkal-musl `port/src/okm_net.c:546-550`) — so this compiles and is
    // correct there without a branch of its own.
    int write(const char* buf, int len) {
        if (!is_valid()) return -1;
#ifdef MSG_NOSIGNAL
        return static_cast<int>(::send(fd_, buf, len, MSG_NOSIGNAL));
#else
        return static_cast<int>(::send(fd_, buf, len, 0));
#endif
    }

    bool wait_readable(int timeoutMs) {
        if (!is_valid()) return false;
        return wait_fd(fd_, timeoutMs, true);
    }

    bool wait_writable(int timeoutMs) {
        if (!is_valid()) return false;
        return wait_fd(fd_, timeoutMs, false);
    }

    [[nodiscard]] SocketHandle native_handle() const {
        return fd_;
    }

    void close() {
        if (is_valid()) {
            close_handle(fd_);
            fd_ = INVALID_SOCKET_FD;
        }
    }

    static void platform_init() {
#ifdef TINYHTTPS_WINSOCK
        WSADATA wsaData;
        WSAStartup(MAKEWORD(2, 2), &wsaData);
#endif
    }

    // Winsock must be started before the first socket or getaddrinfo, and a
    // library cannot assume its user did it: 0.3.5 never called platform_init
    // itself, and on Windows every request then ended in "Connection failed"
    // (status 0, nothing saying why). Every path that opens a socket calls
    // this first; it runs once per process, and platform_started says whether.
    static void ensure_platform_started() {
        static const bool once = [] {
            platform_init();
            platform_started_.store(true);
            return true;
        }();
        (void)once;
    }

    static bool platform_started() { return platform_started_.load(); }

    static void platform_cleanup() {
#ifdef TINYHTTPS_WINSOCK
        WSACleanup();
#endif
    }

private:
    // What `::connect` came to. `pending`: the caller waits for the socket. `abandoned`: the call had not
    // returned when the bound passed or a stop was requested; the thread it runs on closes the socket.
    enum class Connect { done, pending, failed, abandoned };

    static Connect connect_now(SocketHandle fd, const struct sockaddr* address, int length) {
        if (::connect(fd, address, length) == 0) return Connect::done;
#ifdef TINYHTTPS_WINSOCK
        return WSAGetLastError() == WSAEWOULDBLOCK ? Connect::pending : Connect::failed;
#else
        return errno == EINPROGRESS ? Connect::pending : Connect::failed;
#endif
    }

    // `::connect`, for at most `timeoutMs` (negative: without a bound) and until a stop is requested, also
    // where the call returns only once its outcome is known (`platform::connect_may_block`).
    Connect begin_connect(SocketHandle fd, const struct sockaddr* address, int length, int timeoutMs) const {
        if constexpr (!platform::connect_may_block) {
            return connect_now(fd, address, length);
        } else {
            struct Attempt {
                std::mutex lock;
                std::condition_variable ended;
                std::optional<Connect> outcome;
                bool abandoned = false;
                struct sockaddr_storage address{};
            };
            auto attempt = std::make_shared<Attempt>();
            if (length < 0 || static_cast<std::size_t>(length) > sizeof attempt->address) return Connect::failed;
            std::memcpy(&attempt->address, address, static_cast<std::size_t>(length));
            try {
                std::thread([attempt, fd, length] {
                    const auto outcome = connect_now(fd, reinterpret_cast<const struct sockaddr*>(&attempt->address), length);
                    std::unique_lock held(attempt->lock);
                    attempt->outcome = outcome;
                    const bool mine = attempt->abandoned;
                    held.unlock();
                    if (mine) close_handle(fd); else attempt->ended.notify_one();
                }).detach();
            } catch (const std::system_error&) {
                return connect_now(fd, address, length);   // no thread to be had: the outcome, without the bound
            }
            const auto begun = std::chrono::steady_clock::now();
            std::unique_lock held(attempt->lock);
            while (!attempt->outcome && !stop_.stop_requested() && left_of(timeoutMs, begun) != 0) {
                const int left = left_of(timeoutMs, begun);
                attempt->ended.wait_for(held, std::chrono::milliseconds(left < 0 || left > 50 ? 50 : left));
            }
            if (attempt->outcome) return *attempt->outcome;
            attempt->abandoned = true;
            return Connect::abandoned;
        }
    }

    // What is left of a bound that began at `begun`; a negative bound is none.
    static int left_of(int timeoutMs, std::chrono::steady_clock::time_point begun) {
        if (timeoutMs < 0) return timeoutMs;
        const auto spent = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begun).count();
        return spent >= timeoutMs ? 0 : timeoutMs - static_cast<int>(spent);
    }

    SocketHandle fd_ = INVALID_SOCKET_FD;
    std::stop_token stop_;
    std::optional<std::chrono::steady_clock::time_point> deadline_;
    bool deadline_hit_ = false;
    int idleTimeoutMs_ = -1;
    bool idle_hit_ = false;

    // A send the poll found room for can still block, when the peer stops
    // reading part-way through it and the call wants more room than was free:
    // poll reports a socket writable once some room is free, not all that a
    // record needs. The kernel's own send timeout bounds that one call. A
    // runtime that ignores the option leaves the poll as the only bound.
    void set_send_timeout(int timeoutMs) {
        if (!is_valid()) return;
#ifdef TINYHTTPS_WINSOCK
        DWORD ms = timeoutMs > 0 ? static_cast<DWORD>(timeoutMs) : 0;
        ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof ms);
#else
        struct timeval tv {};
        if (timeoutMs > 0) {
            tv.tv_sec = timeoutMs / 1000;
            tv.tv_usec = (timeoutMs % 1000) * 1000;
        }
        ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
    }

    // The wait behind `wait_before_recv` and `wait_before_send`: until the
    // socket is ready, a stop is requested, or the nearer of the deadline and
    // the idle bound passes. The idle bound starts at the call.
    bool wait_before_io(bool forRead) {
        using Clock = std::chrono::steady_clock;
        if (!stop_.stop_possible() && !deadline_ && idleTimeoutMs_ < 0) return true;
        std::optional<Clock::time_point> idleEnd;
        if (idleTimeoutMs_ >= 0) idleEnd = Clock::now() + std::chrono::milliseconds(idleTimeoutMs_);
        for (;;) {
            std::optional<Clock::time_point> end = deadline_;
            bool idleIsNearer = false;
            if (idleEnd && (!end || *idleEnd < *end)) {
                end = idleEnd;
                idleIsNearer = true;
            }
            int wait = -1;
            if (end) {
                const auto left = std::chrono::ceil<std::chrono::milliseconds>(
                    *end - Clock::now()).count();
                wait = left > 0 ? static_cast<int>(left) : 0;
            }
            if (wait_fd(fd_, wait, forRead)) return true;
            if (stop_.stop_requested() || !end) return false;
            if (Clock::now() >= *end) {
                if (idleIsNearer) idle_hit_ = true;
                else deadline_hit_ = true;
                return false;
            }
        }
    }

    // poll_fd in slices while a token is attached. A negative timeout waits
    // without limit. Not std::min: <winsock2.h> defines a `min` macro.
    bool wait_fd(SocketHandle fd, int timeoutMs, bool forRead) const {
        if (!stop_.stop_possible()) return poll_fd(fd, timeoutMs, forRead);
        constexpr int slice = 50;
        const auto deadline = std::chrono::steady_clock::now()
                            + std::chrono::milliseconds(timeoutMs);
        while (!stop_.stop_requested()) {
            int wait = slice;
            if (timeoutMs >= 0) {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()).count();
                if (left < slice) wait = left > 0 ? static_cast<int>(left) : 0;
            }
            if (poll_fd(fd, wait, forRead)) return true;
            if (timeoutMs >= 0 && std::chrono::steady_clock::now() >= deadline) return false;
        }
        return false;
    }

    static bool set_non_blocking(SocketHandle fd, bool nonBlocking) {
#ifdef TINYHTTPS_WINSOCK
        u_long mode = nonBlocking ? 1 : 0;
        return ioctlsocket(fd, FIONBIO, &mode) == 0;
#else
        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags == -1) return false;
        if (nonBlocking) {
            flags |= O_NONBLOCK;
        } else {
            flags &= ~O_NONBLOCK;
        }
        return ::fcntl(fd, F_SETFL, flags) == 0;
#endif
    }

    static bool poll_fd(SocketHandle fd, int timeoutMs, bool forRead) {
#ifdef TINYHTTPS_WINSOCK
        WSAPOLLFD pfd{};
        pfd.fd = fd;
        pfd.events = forRead ? POLLIN : POLLOUT;
        int ret = WSAPoll(&pfd, 1, timeoutMs);
        return ret > 0 && (pfd.revents & (pfd.events | POLLERR | POLLHUP));
#else
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = forRead ? POLLIN : POLLOUT;
        int ret = ::poll(&pfd, 1, timeoutMs);
        return ret > 0 && (pfd.revents & (pfd.events | POLLERR | POLLHUP));
#endif
    }

    static void close_handle(SocketHandle fd) {
#ifdef TINYHTTPS_WINSOCK
        ::closesocket(fd);
#else
        ::close(fd);
#endif
    }
};

} // namespace mcpplibs::tinyhttps
