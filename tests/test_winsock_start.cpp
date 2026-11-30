// Winsock must be started before the first socket or getaddrinfo, and the
// library starts it itself: 0.3.5 never did, and on Windows every request then
// ended in "Connection failed" with no reason. This program is the first
// socket of its process, so platform_started() is false until connect runs.
#include <gtest/gtest.h>

import mcpplibs.tinyhttps;
import std;

TEST(Winsock, StartedByTheFirstConnect) {
    EXPECT_FALSE(mcpplibs::tinyhttps::Socket::platform_started());
    mcpplibs::tinyhttps::Socket socket;
    // Nothing listens on port 1 of the loopback: the connection is refused
    // quickly, which is a started Winsock answering, not an unstarted one.
    socket.connect("127.0.0.1", 1, 500);
    EXPECT_TRUE(mcpplibs::tinyhttps::Socket::platform_started());
}
