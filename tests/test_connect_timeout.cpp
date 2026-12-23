// The TCP connect is bounded by connectTimeoutMs, and ended by a stop token.
//
// The peer is a listener whose queue is full: on Linux and macOS a further connect is not answered, as one
// to an address nobody answers at, and needs no network. Windows refuses it at once, which is within the
// bound as well; the lower limits below are stated for the systems that leave it unanswered.

// As in test_cancel.cpp, `import std` goes first with libc++ because of the stop token.
#include <version>
#ifdef _LIBCPP_VERSION
import std;
#endif
#include <gtest/gtest.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

import mcpplibs.tinyhttps;
#ifndef _LIBCPP_VERSION
import std;
#endif

namespace https = mcpplibs::tinyhttps;

namespace {

using Clock = std::chrono::steady_clock;

#ifdef _WIN32
using Handle = SOCKET;
void shut(Handle h) { ::closesocket(h); }
void non_blocking(Handle h) { u_long on = 1; ::ioctlsocket(h, FIONBIO, &on); }
constexpr bool leaves_unanswered = false;
#else
using Handle = int;
void shut(Handle h) { ::close(h); }
void non_blocking(Handle h) { ::fcntl(h, F_SETFL, ::fcntl(h, F_GETFL, 0) | O_NONBLOCK); }
constexpr bool leaves_unanswered = true;
#endif

class FullListener {
public:
    FullListener() {
        https::Socket::platform_init();
        listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof at;
        ::bind(listener_, reinterpret_cast<sockaddr*>(&at), sizeof at);
        ::listen(listener_, 1);
        ::getsockname(listener_, reinterpret_cast<sockaddr*>(&at), &length);
        port_ = ntohs(at.sin_port);
        for (int i = 0; i < 16; ++i) {
            const auto waiting = ::socket(AF_INET, SOCK_STREAM, 0);
            non_blocking(waiting);
            (void)::connect(waiting, reinterpret_cast<sockaddr*>(&at), sizeof at);
            queued_.push_back(waiting);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    ~FullListener() {
        for (const auto h : queued_) shut(h);
        shut(listener_);
    }
    [[nodiscard]] int port() const { return port_; }

private:
    Handle listener_{};
    int port_ = 0;
    std::vector<Handle> queued_;
};

long long since_ms(Clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
}

} // namespace

TEST(ConnectTimeout, AnUnansweredConnectEndsAtTheBound) {
    FullListener peer;
    https::HttpClientConfig config;
    config.connectTimeoutMs = 1000;
    https::HttpClient client(config);
    https::HttpRequest request;
    request.method = https::Method::GET;
    request.url = "https://127.0.0.1:" + std::to_string(peer.port()) + "/";
    const auto start = Clock::now();
    const auto response = client.send(request);
    const auto took = since_ms(start);
    EXPECT_EQ(response.statusCode, 0);
    EXPECT_EQ(response.statusText, "Connection failed");
    if (leaves_unanswered) EXPECT_GE(took, 900);
    // Once: the resolver named the address, so it is not looked up by hand and waited for again.
    EXPECT_LT(took, 1900);
}

TEST(ConnectTimeout, AStopEndsAnUnansweredConnect) {
    FullListener peer;
    https::Socket socket;
    std::stop_source source;
    socket.set_stop(source.get_token());
    std::thread stopper([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        source.request_stop();
    });
    const auto start = Clock::now();
    EXPECT_FALSE(socket.connect("127.0.0.1", peer.port(), 30000));
    const auto took = since_ms(start);
    stopper.join();
    EXPECT_LT(took, 3000);
}
