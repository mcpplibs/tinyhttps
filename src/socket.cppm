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

        // One bound for the whole: what the name took is taken from what the addresses have.
        const auto begun = std::chrono::steady_clock::now();
        const auto connect_to = [&](const std::vector<Address>& addresses) {
            return !addresses.empty() && connect_any(addresses, left_of(timeoutMs, begun));
        };

        // Resolve via the system resolver (getaddrinfo). On Termux/Android a
        // musl-static build can't — its nameservers live in $PREFIX/etc/resolv.conf
        // which libc never reads — so fall back to a manual DNS query there.
        if (stop_.stop_requested()) return false;
        if constexpr (platform::uses_winsock) {
            return connect_to(resolve(host, port, /*numeric=*/false));
        } else {
            // Fall back to a manual DNS query when libc can't resolve (Termux:
            // nameservers live in $PREFIX/etc/resolv.conf, which libc ignores).
            auto resolve_by_hand = [&] {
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
                std::vector<Address> addresses;
                for (const auto& ip : platform::resolve_fallback(host, dnsTimeout))
                    for (const auto& address : resolve(ip.c_str(), port, /*numeric=*/true)) addresses.push_back(address);
                return addresses;
            };

            // No libc resolver config but a relocatable one exists → resolve
            // manually first to avoid a multi-second stall on a dead 127.0.0.1:53.
            if (!platform::system_resolver_configured() && connect_to(resolve_by_hand())) return true;
            if (stop_.stop_requested()) return false;
            const auto addresses = resolve(host, port, /*numeric=*/false);
            // When an address the resolver named does not answer, a query by hand
            // would find the same one and wait for it again.
            if (!addresses.empty() || !platform::system_resolver_configured()) return connect_to(addresses);
            return !stop_.stop_requested() && connect_to(resolve_by_hand());
        }
    }

    // What is left of a bound that began at `begun`; a negative bound is none.
    static int left_of(int timeoutMs, std::chrono::steady_clock::time_point begun) {
        if (timeoutMs < 0) return timeoutMs;
        const auto spent = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begun).count();
        return spent >= timeoutMs ? 0 : timeoutMs - static_cast<int>(spent);
    }

    // An address a name resolved to.
    struct Address {
        struct sockaddr_storage at{};
        int length = 0, family = 0, type = 0, protocol = 0;
    };

    // Connects to the first of `addresses` that answers, all of them together within `timeoutMs` (negative: no
    // bound). The next is begun when one fails, or has had 250 ms, while the others go on (RFC 8305): a host whose
    // first address leads nowhere, as IPv6 on a network that only announces it, is reached by another at once. One
    // after the other, each took the whole bound. The families alternate, from the one the resolver put first.
    bool connect_any(const std::vector<Address>& addresses, int timeoutMs) {
        using Clock = std::chrono::steady_clock;
        constexpr auto kBesideTheLast = std::chrono::milliseconds(250);
        ensure_platform_started();
        if (is_valid()) close();
        const auto order = alternating(addresses);
        const auto calls = std::make_shared<Calls>();
        std::vector<Attempt> under_way;
        std::size_t next = 0;
        const auto begun = Clock::now();
        auto due = begun;
        while (!is_valid() && !stop_.stop_requested() && left_of(timeoutMs, begun) != 0) {
            const auto now = Clock::now();
            if (next < order.size() && (under_way.empty() || now >= due)) {
                auto attempt = begin(*order[next++], calls);
                due = attempt ? Clock::now() + kBesideTheLast : Clock::now();
                if (attempt) under_way.push_back(std::move(*attempt));
            } else if (under_way.empty()) {
                return false;
            } else {
                int wait = left_of(timeoutMs, begun);
                if (next < order.size()) {
                    const auto rest = static_cast<int>(std::chrono::ceil<std::chrono::milliseconds>(due - now).count());
                    if (wait < 0 || rest < wait) wait = rest;
                }
                wait_for_one(under_way, *calls, wait);
            }
            for (std::size_t i = 0; i < under_way.size() && !is_valid();) {
                const auto outcome = outcome_of(under_way[i], *calls);
                if (outcome == Connect::pending) { ++i; continue; }
                if (outcome == Connect::done) {
                    set_non_blocking(under_way[i].fd, false);
                    fd_ = under_way[i].fd;
                } else {
                    close_handle(under_way[i].fd);
                    due = Clock::now();
                }
                under_way.erase(under_way.begin() + static_cast<std::ptrdiff_t>(i));
            }
        }
        for (const auto& attempt : under_way) give_up(attempt, *calls);
        return is_valid();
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
    enum class Connect { pending, done, failed };

    // Where `::connect` returns only once its outcome is known (`platform::connect_may_block`), it is made on a
    // thread of its own, one for each address, and this is what the thread leaves.
    struct Call {
        Address address;
        std::optional<Connect> outcome;
        bool given_up = false;           // nobody waits any more: the thread closes the socket
    };
    struct Calls {
        std::mutex lock;
        std::condition_variable ended;
    };
    struct Attempt {
        SocketHandle fd = INVALID_SOCKET_FD;
        std::shared_ptr<Call> call;      // none: the call has returned, and the socket says when it stands
        bool stands = false;
    };

    // The addresses `node` has for `port`, in the resolver's order.
    static std::vector<Address> resolve(const char* node, int port, bool numeric) {
        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        if (numeric) hints.ai_flags = AI_NUMERICHOST;

        std::vector<Address> addresses;
        struct addrinfo* result = nullptr;
        if (::getaddrinfo(node, std::to_string(port).c_str(), &hints, &result) != 0) return addresses;
        for (auto* rp = result; rp != nullptr; rp = rp->ai_next) {
            Address address;
            if (static_cast<std::size_t>(rp->ai_addrlen) > sizeof address.at) continue;
            std::memcpy(&address.at, rp->ai_addr, static_cast<std::size_t>(rp->ai_addrlen));
            address.length = static_cast<int>(rp->ai_addrlen);
            address.family = rp->ai_family;
            address.type = rp->ai_socktype;
            address.protocol = rp->ai_protocol;
            addresses.push_back(address);
        }
        if (result != nullptr) ::freeaddrinfo(result);
        return addresses;
    }

    static std::vector<const Address*> alternating(const std::vector<Address>& addresses) {
        std::vector<const Address*> first, other, order;
        for (const auto& a : addresses) (a.family == addresses.front().family ? first : other).push_back(&a);
        for (std::size_t i = 0; i < first.size() || i < other.size(); ++i) {
            if (i < first.size()) order.push_back(first[i]);
            if (i < other.size()) order.push_back(other[i]);
        }
        return order;
    }

    static Connect connect_now(SocketHandle fd, const Address& address) {
        if (::connect(fd, reinterpret_cast<const struct sockaddr*>(&address.at), static_cast<socklen_t>(address.length)) == 0)
            return Connect::done;
#ifdef TINYHTTPS_WINSOCK
        return WSAGetLastError() == WSAEWOULDBLOCK ? Connect::pending : Connect::failed;
#else
        return errno == EINPROGRESS ? Connect::pending : Connect::failed;
#endif
    }

    // A connection to `address`, under way or standing; nothing where none could be begun.
    static std::optional<Attempt> begin(const Address& address, const std::shared_ptr<Calls>& calls) {
        const SocketHandle fd = ::socket(address.family, address.type, address.protocol);
        if (fd == INVALID_SOCKET_FD) return std::nullopt;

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

        if (!set_non_blocking(fd, true)) {
            close_handle(fd);
            return std::nullopt;
        }
        if constexpr (platform::connect_may_block) {
            auto call = std::make_shared<Call>();
            call->address = address;
            try {
                std::thread([call, calls, fd] {
                    const auto outcome = connect_now(fd, call->address);
                    std::unique_lock held(calls->lock);
                    call->outcome = outcome;
                    const bool mine = call->given_up;
                    held.unlock();
                    if (mine) close_handle(fd); else calls->ended.notify_all();
                }).detach();
                return Attempt{fd, std::move(call)};
            } catch (const std::system_error&) {
                // No thread to be had: the outcome, without the bound.
            }
        }
        switch (connect_now(fd, address)) {
            case Connect::done:    return Attempt{fd, nullptr, true};
            case Connect::pending: return Attempt{fd};
            case Connect::failed:  break;
        }
        close_handle(fd);
        return std::nullopt;
    }

    // What came of it by now.
    static Connect outcome_of(Attempt& attempt, Calls& calls) {
        if (attempt.stands) return Connect::done;
        if (attempt.call) {
            const std::lock_guard held(calls.lock);
            if (!attempt.call->outcome) return Connect::pending;
            if (*attempt.call->outcome != Connect::pending) return *attempt.call->outcome;
        }
        attempt.call.reset();            // it has returned, and the socket is waited for
        if (!poll_fd(attempt.fd, 0, false)) return Connect::pending;
        int err = 0;
        socklen_t len = sizeof(err);
        const bool stands = ::getsockopt(attempt.fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0;
        return stands ? Connect::done : Connect::failed;
    }

    // Returns when one of them may have come to something, after `timeoutMs` (negative: no bound), or, where a stop
    // can be requested or a call is on its thread, after 50 ms at most.
    void wait_for_one(const std::vector<Attempt>& attempts, Calls& calls, int timeoutMs) const {
        std::vector<SocketHandle> sockets;
        bool on_a_thread = false;
        for (const auto& a : attempts) {
            if (a.stands) return;
            if (a.call) on_a_thread = true; else sockets.push_back(a.fd);
        }
        if ((on_a_thread || stop_.stop_possible()) && (timeoutMs < 0 || timeoutMs > 50)) timeoutMs = 50;
        if (!sockets.empty()) {
            // Both kinds at once: the sockets are looked at, and the threads soon again.
            poll_writable(sockets, on_a_thread && timeoutMs > 10 ? 10 : timeoutMs);
            return;
        }
        std::unique_lock held(calls.lock);
        const auto ended = [&] { return std::ranges::any_of(attempts, [](const Attempt& a) { return a.call->outcome.has_value(); }); };
        calls.ended.wait_for(held, std::chrono::milliseconds(timeoutMs), ended);
    }

    static void give_up(const Attempt& attempt, Calls& calls) {
        if (attempt.call) {
            const std::lock_guard held(calls.lock);
            attempt.call->given_up = true;
            if (!attempt.call->outcome) return;
        }
        close_handle(attempt.fd);
    }

    static void poll_writable(const std::vector<SocketHandle>& sockets, int timeoutMs) {
#ifdef TINYHTTPS_WINSOCK
        std::vector<WSAPOLLFD> all;
        for (const auto fd : sockets) all.push_back({ fd, POLLOUT, 0 });
        (void)WSAPoll(all.data(), static_cast<ULONG>(all.size()), timeoutMs);
#else
        std::vector<struct pollfd> all;
        for (const auto fd : sockets) all.push_back({ fd, POLLOUT, 0 });
        (void)::poll(all.data(), static_cast<nfds_t>(all.size()), timeoutMs);
#endif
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
