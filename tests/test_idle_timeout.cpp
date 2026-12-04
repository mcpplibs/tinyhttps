// `readTimeoutMs` bounds every recv and send of a connection (#28).
//
// The wait before a read was always bounded. What was not is the read mbedtls
// makes to complete a TLS record once its first bytes have arrived, and the
// write to a peer that stopped reading: both went straight to a blocking call.
// Each case below gives the client such a peer, with no stop token, and a
// `readTimeoutMs` of 500 ms; the peer holds the connection open for up to 20 s,
// so a call that is not bounded fails the case by the time it took instead of
// hanging the suite. Before 0.3.7 the first case was still waiting after 40 s
// with a 5 s timeout.
//
// The last two cases are the other half: the bound is on the time without
// progress, so a transfer that keeps moving for longer than `readTimeoutMs` in
// total is not cut.
#include <gtest/gtest.h>
#include "tls_test_server.hpp"

import mcpplibs.tinyhttps;
import std;

namespace https = mcpplibs::tinyhttps;

namespace {

using Clock = std::chrono::steady_clock;

constexpr int kReadTimeoutMs = 500;
// Far above the 500 ms bound, far below the 20 s the peers hold on for.
constexpr long long kPromptMs = 3000;

https::HttpClientConfig test_config(int readTimeoutMs = kReadTimeoutMs) {
    https::HttpClientConfig cfg;
    cfg.verifySsl = false;          // the test certificate authenticates nothing
    cfg.connectTimeoutMs = 4000;
    cfg.readTimeoutMs = readTimeoutMs;
    return cfg;
}

https::HttpRequest get(const std::string& url) {
    https::HttpRequest req;
    req.method = https::Method::GET;
    req.url = url;
    return req;
}

long long since_ms(Clock::time_point start) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
}

// The head and the first 4 KiB of a 64 KiB body in whole records, then 100
// bytes of the next record, and nothing more: the client is inside a record.
bool answer_then_stop_inside_a_record(tls_test::Conn& conn, std::string_view extraHeaders = {}) {
    const std::string body(64 * 1024, 'x');
    std::string head = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    head += extraHeaders;
    head += "\r\n";
    if (!conn.write(head + body.substr(0, 4096))) return false;
    if (!conn.write_cut(body.substr(4096, 8192), 100)) return false;
    conn.park();
    return false;
}

// A body read in 64 KiB slices from nowhere: no memory held, any size.
https::BodySource generated(std::int64_t size) {
    https::BodySource source;
    source.size = size;
    source.read = [](std::int64_t offset, std::span<char> out) -> std::int64_t {
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<char>((offset + static_cast<std::int64_t>(i)) % 251);
        return static_cast<std::int64_t>(out.size());
    };
    return source;
}

class IdleTimeoutTest : public ::testing::Test {
protected:
    void SetUp() override { https::Socket::platform_init(); }
};

} // namespace

TEST_F(IdleTimeoutTest, SendGivesUpOnAPeerThatStopsInsideABodyRecord) {
    tls_test::Server server([](tls_test::Conn& conn, int) { return answer_then_stop_inside_a_record(conn); });
    ASSERT_FALSE(server.failed());

    https::HttpClient client(test_config());
    const auto start = Clock::now();
    auto res = client.send(get(server.url("/")));

    EXPECT_EQ(res.statusCode, 200);
    EXPECT_FALSE(res.bodyComplete);
    EXPECT_EQ(res.bodyError, "Read timed out before the declared length");
    EXPECT_EQ(res.body.size(), 4096u);
    EXPECT_LT(since_ms(start), kPromptMs);
}

TEST_F(IdleTimeoutTest, SendGivesUpOnAPeerThatStopsInsideTheHead) {
    tls_test::Server server([](tls_test::Conn& conn, int) {
        conn.write_cut(tls_test::ok_response("never complete"), 30);
        conn.park();
        return false;
    });
    ASSERT_FALSE(server.failed());

    https::HttpClient client(test_config());
    const auto start = Clock::now();
    auto res = client.send(get(server.url("/")));

    // What a response that never began has always said, timeout or not.
    EXPECT_EQ(res.statusCode, 0);
    EXPECT_EQ(res.statusText, "No response");
    EXPECT_LT(since_ms(start), kPromptMs);
}

TEST_F(IdleTimeoutTest, SendStreamGivesUpOnAPeerThatStopsInsideARecord) {
    tls_test::Server server([](tls_test::Conn& conn, int) {
        return answer_then_stop_inside_a_record(conn, "Content-Type: text/event-stream\r\n");
    });
    ASSERT_FALSE(server.failed());

    https::HttpClient client(test_config());
    const auto start = Clock::now();
    auto res = client.send_stream(get(server.url("/")), [](const https::SseEvent&) { return true; });

    EXPECT_EQ(res.statusCode, 200);
    EXPECT_FALSE(res.bodyComplete);
    EXPECT_LT(since_ms(start), kPromptMs);
}

TEST_F(IdleTimeoutTest, DownloadGivesUpOnAPeerThatStopsInsideARecord) {
    tls_test::Server server([](tls_test::Conn& conn, int) { return answer_then_stop_inside_a_record(conn); });
    ASSERT_FALSE(server.failed());

    const auto dest = std::filesystem::temp_directory_path()
                    / ("tinyhttps-idle-" + std::to_string(server.port()) + ".bin");
    https::HttpClient client(test_config());
    const auto start = Clock::now();
    auto result = client.download_to_file(server.url("/file"), dest);

    EXPECT_FALSE(result.ok());
    EXPECT_FALSE(result.error.empty());
    EXPECT_LT(since_ms(start), kPromptMs);
    std::error_code ec;
    std::filesystem::remove(dest, ec);
}

// The peer completes the handshake and never reads: the send buffers fill and
// the next send has nowhere to go.
TEST_F(IdleTimeoutTest, AWriteGivesUpOnAPeerThatStopsReading) {
    tls_test::Server server([](tls_test::Conn&, int) { return false; },
                            [](tls_test::Conn& conn) {
                                conn.park();
                                return false;
                            });
    ASSERT_FALSE(server.failed());

    https::HttpRequest req;
    req.method = https::Method::PUT;
    req.url = server.url("/upload");
    req.bodySource = generated(256ll * 1024 * 1024);

    https::HttpClient client(test_config());
    const auto start = Clock::now();
    auto res = client.send(req);

    EXPECT_EQ(res.statusCode, 0);
    EXPECT_EQ(res.statusText, "Write failed");
    EXPECT_LT(since_ms(start), kPromptMs);
}

// The other half: the bound is on the time without progress, so a transfer that
// keeps moving for several times the bound in total is not cut. The pace is set
// by sleeps of 10 and 20 ms, which every system honours to within its timer's
// tick (about 16 ms on Windows), far inside the 500 ms bound.

// An upload whose source yields 64 KiB every 10 ms or more, to a peer that reads
// as fast as it can: 8 MiB take more than 1.2 s.
TEST_F(IdleTimeoutTest, AnUploadThatKeepsMovingIsNotCut) {
    constexpr std::int64_t kBody = 8ll * 1024 * 1024;
    tls_test::Server server([](tls_test::Conn& conn, int) {
        conn.write(tls_test::ok_response(std::to_string(conn.body().size())));
        return false;
    });
    ASSERT_FALSE(server.failed());

    https::HttpRequest req;
    req.method = https::Method::PUT;
    req.url = server.url("/upload");
    auto source = generated(kBody);
    req.bodySource = https::BodySource{source.size, [read = source.read](std::int64_t offset, std::span<char> out) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        return read(offset, out);
    }};

    https::HttpClient client(test_config());
    const auto start = Clock::now();
    auto res = client.send(req);

    EXPECT_EQ(res.statusCode, 200) << res.statusText;
    EXPECT_EQ(res.body, std::to_string(kBody));
    EXPECT_GT(since_ms(start), 2 * kReadTimeoutMs);
}

// A response whose 2 MiB body arrives 32 KiB every 20 ms or more: 1.28 s at
// least, every wait far inside the bound.
TEST_F(IdleTimeoutTest, ADownloadThatKeepsMovingIsNotCut) {
    constexpr std::size_t kSlice = 32 * 1024;
    constexpr std::size_t kSlices = 64;
    tls_test::Server server([](tls_test::Conn& conn, int) {
        const std::string slice(kSlice, 'y');
        if (!conn.write("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(kSlice * kSlices) + "\r\n\r\n")) return false;
        for (std::size_t i = 0; i < kSlices; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            if (!conn.write(slice)) return false;
        }
        return false;
    });
    ASSERT_FALSE(server.failed());

    https::HttpClient client(test_config());
    const auto start = Clock::now();
    auto res = client.send(get(server.url("/")));

    EXPECT_EQ(res.statusCode, 200) << res.statusText;
    EXPECT_TRUE(res.bodyComplete) << res.bodyError;
    EXPECT_EQ(res.body.size(), kSlice * kSlices);
    EXPECT_GT(since_ms(start), 2 * kReadTimeoutMs);
}
