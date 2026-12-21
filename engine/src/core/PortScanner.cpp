#include "PortScanner.h"

#include "ScanPresetService.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>

namespace lanscope {

namespace {

// Bound how many sockets we keep in flight at once. fd_set on Windows defaults
// to FD_SETSIZE = 64; 32 leaves room for the rest of the worker's overhead.
constexpr size_t kBatchSize = 32;

struct Probe {
    SOCKET sock;
    size_t outIndex;
};

} // anonymous namespace

// =============================================================================
// scanHost
//
//   For each batch of up to kBatchSize ports:
//     1) Open one non-blocking socket per port and issue connect().
//        Instant connects (loopback / very fast services) are recorded right
//        there and the socket is closed.
//     2) Sockets that returned WSAEWOULDBLOCK go into a probe table.
//     3) select() is re-armed over the still-pending probes until every one
//        has resolved or the batch's single timeout window expires. (Up to
//        1.5.14 there was ONE select() per batch: it returned as soon as the
//        first socket became ready, and every port that answered a few ms
//        later -- the second open port on an iLO, 9100 next to 80 on a
//        Zebra, anything over a VPN -- was recorded as closed.)
//     4) Writable + SO_ERROR == 0 -> open; except-set -> refused (closed).
//
//   One timeout window per batch is still the worst case, so an offline
//   host with a 4-port discovery set costs ~400 ms, not 4 x 400 ms.
//
//   Only OPEN ports are returned (in scan order). Closed ports used to be
//   kept too -- 65,535 entries (~5 MB) per online host on an All-Ports
//   scan, copied several times and walked by every rule.
// =============================================================================
std::vector<PortStatus> PortScanner::scanHost(
    uint32_t hostOrderIp,
    const std::vector<int>& ports,
    int timeoutMs,
    const std::atomic<bool>& cancel,
    std::atomic<int64_t>* probesDone,
    const OpenPortsCallback& onOpenPorts)
{
    std::vector<PortStatus> open;

    if (timeoutMs <= 0) timeoutMs = 400;

    auto markOpen = [&](int port) {
        PortStatus ps;
        ps.port    = port;
        ps.service = ScanPresetService::serviceFor(port);
        ps.isOpen  = true;
        open.push_back(std::move(ps));
    };

    // Abortive close for sockets that completed the handshake: RST instead
    // of FIN means no TIME_WAIT entry per open port, which matters on an
    // All-Ports sweep with hundreds of workers (ephemeral-port pressure).
    auto closeAbortive = [](SOCKET s) {
        linger lg{ 1, 0 };
        ::setsockopt(s, SOL_SOCKET, SO_LINGER,
                     reinterpret_cast<const char*>(&lg), sizeof(lg));
        ::closesocket(s);
    };

    // Local resource exhaustion is NOT a verdict about the remote port.
    auto isLocalResourceError = [](int err) {
        return err == WSAENOBUFS || err == WSAEADDRINUSE
            || err == WSAEMFILE  || err == WSAEADDRNOTAVAIL;
    };

    for (size_t batchStart = 0; batchStart < ports.size(); batchStart += kBatchSize) {
        if (cancel.load(std::memory_order_relaxed)) break;

        const size_t batchEnd = std::min(batchStart + kBatchSize, ports.size());
        const size_t openBefore = open.size();

        Probe probes[kBatchSize];
        bool  resolved[kBatchSize] = {};
        size_t probeCount      = 0;
        size_t probesAttempted = 0;   // ports that produced an actual probe outcome

        // ---- Phase 1: open sockets + issue connects ----
        for (size_t i = batchStart; i < batchEnd; ++i) {
            const int port = ports[i];
            if (port < 1 || port > 65535) continue;

            SOCKET s = INVALID_SOCKET;
            int rc = SOCKET_ERROR, err = 0;
            for (int attempt = 0; attempt < 2; ++attempt) {
                s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (s == INVALID_SOCKET) {
                    err = ::WSAGetLastError();
                } else {
                    u_long nonBlocking = 1;
                    if (::ioctlsocket(s, FIONBIO, &nonBlocking) != 0) {
                        err = ::WSAGetLastError();
                        ::closesocket(s); s = INVALID_SOCKET;
                    } else {
                        sockaddr_in addr{};
                        addr.sin_family           = AF_INET;
                        addr.sin_port             = htons(static_cast<u_short>(port));
                        addr.sin_addr.S_un.S_addr = htonl(hostOrderIp);
                        rc  = ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
                        err = (rc == 0) ? 0 : ::WSAGetLastError();
                        if (rc != 0 && err != WSAEWOULDBLOCK) {
                            ::closesocket(s); s = INVALID_SOCKET;
                        }
                    }
                }
                // Out of sockets / ephemeral ports: back off once and retry
                // instead of silently reporting the port as closed.
                if (s == INVALID_SOCKET && isLocalResourceError(err) && attempt == 0
                    && !cancel.load(std::memory_order_relaxed)) {
                    ::Sleep(50);
                    continue;
                }
                break;
            }
            if (s == INVALID_SOCKET) {
                // Refused / unreachable -> definitive closed. A persistent
                // local resource error is not counted as probed work.
                if (!isLocalResourceError(err)) ++probesAttempted;
                continue;
            }
            if (rc == 0) {
                // Instant connect -- port is definitely open.
                markOpen(port);
                closeAbortive(s);
                ++probesAttempted;
                continue;
            }

            probes[probeCount++] = Probe{s, i};
            ++probesAttempted;
        }

        // ---- Phase 2: select() until every probe resolved or deadline ----
        if (probeCount > 0) {
            const ULONGLONG deadline = ::GetTickCount64() + static_cast<ULONGLONG>(timeoutMs);
            size_t pending = probeCount;
            while (pending > 0) {
                if (cancel.load(std::memory_order_relaxed)) break;
                const ULONGLONG now = ::GetTickCount64();
                if (now >= deadline) break;
                // Slice the wait so Stop is honoured within ~100 ms.
                const ULONGLONG left = std::min<ULONGLONG>(deadline - now, 100);

                fd_set wset, eset;
                FD_ZERO(&wset);
                FD_ZERO(&eset);
                for (size_t i = 0; i < probeCount; ++i) {
                    if (resolved[i]) continue;
                    FD_SET(probes[i].sock, &wset);
                    FD_SET(probes[i].sock, &eset);
                }
                timeval tv{};
                tv.tv_sec  = static_cast<long>(left / 1000);
                tv.tv_usec = static_cast<long>((left % 1000) * 1000);

                const int sel = ::select(0, nullptr, &wset, &eset, &tv);
                if (sel == SOCKET_ERROR) break;
                if (sel == 0) continue;

                for (size_t i = 0; i < probeCount; ++i) {
                    if (resolved[i]) continue;
                    SOCKET sk = probes[i].sock;
                    if (FD_ISSET(sk, &eset)) {          // refused
                        resolved[i] = true; --pending;
                    } else if (FD_ISSET(sk, &wset)) {
                        resolved[i] = true; --pending;
                        int sockErr = 0;
                        int len     = static_cast<int>(sizeof(sockErr));
                        if (::getsockopt(sk, SOL_SOCKET, SO_ERROR,
                                         reinterpret_cast<char*>(&sockErr), &len) == 0
                            && sockErr == 0)
                        {
                            markOpen(ports[probes[i].outIndex]);
                        }
                    }
                }
            }
            // Anything still pending at the deadline is filtered -> closed.
        }

        // ---- Phase 3: close every in-flight probe socket ----
        for (size_t i = 0; i < probeCount; ++i) {
            closeAbortive(probes[i].sock);
        }

        // ---- Phase 4: contribute to global probe counter ----
        // Count only ports we actually probed (skipping invalid port
        // numbers and socket-creation failures). The caller's progress
        // should reflect real work, not skipped work -- otherwise the
        // total can exceed the estimate and show >100% in the UI.
        if (probesDone && probesAttempted > 0) {
            probesDone->fetch_add(static_cast<int64_t>(probesAttempted),
                                  std::memory_order_relaxed);
        }

        // ---- Phase 5: keep scan order, emit snapshot if anything new ----
        // Probes resolve out of order within a batch; restore scan order.
        // Only fire the callback when the open count grows.
        if (open.size() > openBefore + 1) {
            std::stable_sort(open.begin() + static_cast<std::ptrdiff_t>(openBefore), open.end(),
                [&](const PortStatus& a, const PortStatus& b) {
                    auto pos = [&](int port) {
                        for (size_t i = batchStart; i < batchEnd; ++i)
                            if (ports[i] == port) return i;
                        return batchEnd;
                    };
                    return pos(a.port) < pos(b.port);
                });
        }
        if (onOpenPorts && open.size() > openBefore) {
            try { onOpenPorts(open); } catch (...) {}
        }
    }

    return open;
}

} // namespace lanscope
