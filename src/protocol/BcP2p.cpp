// SPDX-License-Identifier: AGPL-3.0-or-later
// Ported from neolink (crates/core/src/bc_protocol/connection/discovery.rs and
// udpsource.rs), AGPL-3.0.
#include "BcP2p.h"

#include "core/Log.h"
#include "protocol/BcUdp.h"

#include <QElapsedTimer>
#include <QMutex>
#include <QRandomGenerator>
#include <QWaitCondition>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <thread>
#include <vector>

namespace rl::BcP2p {

namespace {

using namespace rl::bcudp;

const char *const kP2pServers[] = {
    "p2p.reolink.com",  "p2p1.reolink.com", "p2p2.reolink.com",  "p2p3.reolink.com",
    "p2p4.reolink.com", "p2p5.reolink.com", "p2p6.reolink.com",  "p2p7.reolink.com",
    "p2p8.reolink.com", "p2p9.reolink.com", "p2p10.reolink.com", "p2p11.reolink.com",
};
constexpr quint16 kP2pPort = 9999;
constexpr int kResendMs = 500;
constexpr int kAckMs = 10;
constexpr int kHeartbeatMs = 1000;
constexpr int kRecvTimeoutMs = 10000;
constexpr int kRelayDelayMs = 2000; // give direct routes a head start
const QString kOs = QStringLiteral("MAC");

struct Addr {
    quint32 ip = 0; // host order
    quint16 port = 0;
    bool valid() const { return ip != 0 && (ip & 0xFF) != 0 && port != 0; }
    bool operator==(const Addr &o) const { return ip == o.ip && port == o.port; }
    bool operator<(const Addr &o) const { return ip != o.ip ? ip < o.ip : port < o.port; }
    QString ipString() const
    {
        return QStringLiteral("%1.%2.%3.%4")
            .arg(ip >> 24)
            .arg((ip >> 16) & 0xFF)
            .arg((ip >> 8) & 0xFF)
            .arg(ip & 0xFF);
    }
    QString toString() const { return ipString() + QLatin1Char(':') + QString::number(port); }
    sockaddr_in sa() const
    {
        sockaddr_in s{};
        s.sin_family = AF_INET;
        s.sin_addr.s_addr = htonl(ip);
        s.sin_port = htons(port);
        return s;
    }
    static Addr from(const sockaddr_in &s) { return {ntohl(s.sin_addr.s_addr), ntohs(s.sin_port)}; }
    static Addr parse(const QString &ip, const QString &port)
    {
        in_addr a{};
        if (inet_pton(AF_INET, ip.toLatin1().constData(), &a) != 1)
            return {};
        return {ntohl(a.s_addr), quint16(port.toUInt())};
    }
};

Addr fieldAddr(const Packet &p, const QString &name)
{
    return Addr::parse(p.field(name + QLatin1String("/ip")), p.field(name + QLatin1String("/port")));
}

quint32 newTid() { return QRandomGenerator::global()->bounded(1u, 256u); }

std::vector<Addr> broadcastAddrs()
{
    std::vector<Addr> out{{0xFFFFFFFFu, 0}};
    ifaddrs *ifs = nullptr;
    if (getifaddrs(&ifs) == 0) {
        for (ifaddrs *i = ifs; i; i = i->ifa_next) {
            if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !(i->ifa_flags & IFF_BROADCAST)
                || !(i->ifa_flags & IFF_UP) || !i->ifa_broadaddr)
                continue;
            const Addr b = Addr::from(*reinterpret_cast<sockaddr_in *>(i->ifa_broadaddr));
            if (std::find(out.begin(), out.end(), b) == out.end())
                out.push_back(b);
        }
        freeifaddrs(ifs);
    }
    std::vector<Addr> dests;
    for (const Addr &b : out)
        for (quint16 port : {quint16(2015), quint16(2018)})
            dests.push_back({b.ip, port});
    return dests;
}

std::vector<Addr> resolveServers()
{
    std::vector<Addr> out;
    for (const char *host : kP2pServers) {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo *res = nullptr;
        if (getaddrinfo(host, nullptr, &hints, &res) != 0)
            continue;
        for (addrinfo *r = res; r; r = r->ai_next) {
            Addr a = Addr::from(*reinterpret_cast<sockaddr_in *>(r->ai_addr));
            a.port = kP2pPort;
            if (a.valid() && (a.ip >> 24) != 127
                && std::find(out.begin(), out.end(), a) == out.end())
                out.push_back(a);
        }
        freeaddrinfo(res);
    }
    return out;
}

// Our address as the register should see it: the local address the kernel
// would use to reach it.
Addr localAddrToward(const Addr &dest, quint16 port)
{
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return {};
    Addr out;
    sockaddr_in s = dest.sa();
    if (::connect(fd, reinterpret_cast<sockaddr *>(&s), sizeof s) == 0) {
        sockaddr_in l{};
        socklen_t len = sizeof l;
        if (getsockname(fd, reinterpret_cast<sockaddr *>(&l), &len) == 0)
            out = {Addr::from(l).ip, port};
    }
    ::close(fd);
    return out;
}

class P2pLink final : public BcLink
{
public:
    P2pLink(QString uid, int timeoutMs) : m_uid(std::move(uid)), m_timeoutMs(timeoutMs) {}

    ~P2pLink() override
    {
        m_stop.store(true);
        if (m_thread.joinable())
            m_thread.join();
        if (m_fd >= 0)
            ::close(m_fd);
    }

    // Returns once connected, failed, timed out or aborted.
    bool start(QString *error, const std::atomic<bool> *abort)
    {
        if (!openSocket()) {
            *error = QStringLiteral("can't open a UDP socket");
            return false;
        }
        m_thread = std::thread([this] { run(); });
        QMutexLocker lock(&m_mutex);
        while (m_state == State::Discovering) {
            m_cond.wait(&m_mutex, 100);
            if (abort && abort->load()) {
                m_stop.store(true);
                *error = QStringLiteral("aborted");
                return false;
            }
        }
        if (m_state != State::Connected) {
            *error = m_error;
            return false;
        }
        return true;
    }

    qint64 write(const QByteArray &data) override
    {
        QMutexLocker lock(&m_mutex);
        if (m_state != State::Connected)
            return -1;
        m_tx.append(data);
        return data.size();
    }
    bool flush() override { return isConnected(); }
    bool waitForReadyRead(int msecs) override
    {
        QMutexLocker lock(&m_mutex);
        if (!m_rx.isEmpty())
            return true;
        if (m_state != State::Connected)
            return false;
        m_cond.wait(&m_mutex, msecs);
        return !m_rx.isEmpty();
    }
    QByteArray readAll() override
    {
        QMutexLocker lock(&m_mutex);
        return std::exchange(m_rx, QByteArray());
    }
    qint64 bytesAvailable() const override
    {
        QMutexLocker lock(&m_mutex);
        return m_rx.size();
    }
    bool isConnected() const override
    {
        QMutexLocker lock(&m_mutex);
        return m_state == State::Connected;
    }
    QString errorString() const override
    {
        QMutexLocker lock(&m_mutex);
        return m_error;
    }
    void disconnectFromHost() override { m_stop.store(true); }

private:
    enum class State { Discovering, Connected, Closed };

    bool openSocket()
    {
        m_fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (m_fd < 0)
            return false;
        const int one = 1;
        setsockopt(m_fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
        // The official client and neolink use a port in 53500-53999.
        std::vector<quint16> ports;
        for (quint16 p = 53500; p < 54000; ++p)
            ports.push_back(p);
        std::shuffle(ports.begin(), ports.end(), *QRandomGenerator::global());
        for (quint16 p : ports) {
            sockaddr_in s = Addr{0, p}.sa();
            if (::bind(m_fd, reinterpret_cast<sockaddr *>(&s), sizeof s) == 0) {
                m_localPort = p;
                return true;
            }
        }
        sockaddr_in s = Addr{0, 0}.sa();
        if (::bind(m_fd, reinterpret_cast<sockaddr *>(&s), sizeof s) != 0)
            return false;
        socklen_t len = sizeof s;
        getsockname(m_fd, reinterpret_cast<sockaddr *>(&s), &len);
        m_localPort = ntohs(s.sin_port);
        return true;
    }

    void sendTo(const Addr &a, const QByteArray &bytes)
    {
        sockaddr_in s = a.sa();
        ::sendto(m_fd, bytes.constData(), size_t(bytes.size()), 0,
                 reinterpret_cast<sockaddr *>(&s), sizeof s);
    }
    void sendDisc(const Addr &a, quint32 tid, const QString &name,
                  const QList<QPair<QString, QString>> &fields)
    {
        sendTo(a, encodeDisc(tid, message(name, fields)));
    }

    // Wait up to ms for a datagram. Returns false on timeout.
    bool recv(int ms, QByteArray *data, Addr *from)
    {
        pollfd pfd{m_fd, POLLIN, 0};
        if (::poll(&pfd, 1, qMax(ms, 0)) <= 0)
            return false;
        data->resize(65536);
        sockaddr_in s{};
        socklen_t len = sizeof s;
        const ssize_t n = ::recvfrom(m_fd, data->data(), size_t(data->size()), 0,
                                     reinterpret_cast<sockaddr *>(&s), &len);
        if (n < 0)
            return false;
        data->resize(int(n));
        *from = Addr::from(s);
        return true;
    }

    void finish(State st, const QString &error = {})
    {
        QMutexLocker lock(&m_mutex);
        if (m_state == State::Closed)
            return;
        m_state = st;
        if (!error.isEmpty())
            m_error = error;
        m_cond.wakeAll();
    }

    void run()
    {
        if (discover())
            session();
        finish(State::Closed, m_why.isEmpty() ? QStringLiteral("connection closed") : m_why);
    }

    // ---- discovery ------------------------------------------------------

    struct Pending { // a request we repeat until it is answered
        Addr to;
        quint32 tid = 0;
        QString name;
        QList<QPair<QString, QString>> fields;
        qint64 next = 0;
    };

    bool discover()
    {
        QElapsedTimer clock;
        clock.start();
        m_cid = qint32(QRandomGenerator::global()->generate());

        const QString cid = QString::number(m_cid);
        const QString mtu = QString::number(kMtu);

        std::vector<Pending> pending;
        // local: broadcast for the device on this LAN
        const quint32 localTid = newTid();
        std::vector<Addr> localDests = broadcastAddrs();
        // Test hook: extra "ip:port" destinations for the local request, and
        // no Reolink servers, so a fake device on loopback can be the target.
        const bool testMode = qEnvironmentVariableIsSet("REOLINK_P2P_TEST_DEST");
        if (testMode) {
            const QStringList hp = qEnvironmentVariable("REOLINK_P2P_TEST_DEST").split(QLatin1Char(':'));
            localDests = {Addr::parse(hp.value(0), hp.value(1))};
        }
        for (const Addr &a : localDests)
            pending.push_back({a, localTid, QStringLiteral("C2D_C"),
                               {{QStringLiteral("uid"), m_uid},
                                {QStringLiteral("cli/port"), QString::number(m_localPort)},
                                {QStringLiteral("cid"), cid},
                                {QStringLiteral("mtu"), mtu},
                                {QStringLiteral("debug"), QStringLiteral("false")},
                                {QStringLiteral("p"), kOs}}});
        // UID lookup on Reolink's P2P servers
        const std::vector<Addr> servers = testMode ? std::vector<Addr>{} : resolveServers();
        for (const Addr &a : servers)
            pending.push_back({a, newTid(), QStringLiteral("C2M_Q"),
                               {{QStringLiteral("uid"), m_uid}, {QStringLiteral("p"), kOs}}});
        qCInfo(lcProto) << "P2P" << m_uid << "discovery from port" << m_localPort << "-"
                        << servers.size() << "Reolink P2P servers";
        if (servers.empty() && !testMode)
            qCWarning(lcProto) << "P2P" << m_uid
                               << "couldn't resolve p2p*.reolink.com; trying the LAN only";

        std::map<Addr, Addr> registers; // register -> its relay
        bool registered = false;
        qint64 registeredAt = 0;
        quint32 sid = 0;
        Addr reg, dev, dmap, relay;
        bool relayQueued = false;

        auto erase = [&](auto pred) {
            pending.erase(std::remove_if(pending.begin(), pending.end(), pred), pending.end());
        };
        auto connected = [&](const Addr &at, qint32 did, const QString &conn) {
            m_camera = at;
            m_did = did;
            m_reg = registered ? reg : Addr{};
            m_sid = sid;
            m_conn = conn;
            qCInfo(lcProto) << "P2P" << m_uid << "connected" << conn << "at" << at.toString()
                            << "in" << clock.elapsed() << "ms";
            return true;
        };

        QByteArray data;
        Addr from;
        while (!m_stop.load()) {
            const qint64 now = clock.elapsed();
            if (now >= m_timeoutMs) {
                m_why = registered
                              ? QStringLiteral("the device didn't answer over P2P (it may be offline)")
                              : QStringLiteral("no answer for UID %1 on the LAN or from Reolink's "
                                               "P2P servers")
                                    .arg(m_uid);
                qCWarning(lcProto) << "P2P" << m_uid << m_why;
                return false;
            }
            if (registered && !relayQueued && relay.valid() && now - registeredAt >= kRelayDelayMs) {
                relayQueued = true;
                pending.push_back({relay, newTid(), QStringLiteral("C2D_T"),
                                   {{QStringLiteral("sid"), QString::number(sid)},
                                    {QStringLiteral("conn"), QStringLiteral("relay")},
                                    {QStringLiteral("cid"), cid},
                                    {QStringLiteral("mtu"), mtu}}});
            }
            qint64 wake = now + kResendMs;
            for (Pending &p : pending) {
                if (p.next <= now) {
                    sendDisc(p.to, p.tid, p.name, p.fields);
                    p.next = now + kResendMs;
                }
                wake = qMin(wake, p.next);
            }
            if (!recv(int(wake - now), &data, &from))
                continue;
            const Packet pkt = parse(data);
            if (pkt.kind != Packet::Kind::Disc)
                continue;
            qCDebug(lcProto).noquote() << "P2P" << m_uid << "<-" << from.toString() << pkt.msg;

            if (pkt.msg == QLatin1String("D2C_C_R")) { // local
                if (pkt.intField(QStringLiteral("cid")) == m_cid
                    && pkt.intField(QStringLiteral("rsp")) == 0)
                    return connected(from, pkt.intField(QStringLiteral("did")),
                                     QStringLiteral("local"));
            } else if (pkt.msg == QLatin1String("M2C_Q_R")) {
                erase([&](const Pending &p) { return p.name == QLatin1String("C2M_Q") && p.to == from; });
                const Addr r = fieldAddr(pkt, QStringLiteral("reg"));
                const Addr relayAt = fieldAddr(pkt, QStringLiteral("relay"));
                if (registered || !r.valid() || !relayAt.valid() || registers.count(r))
                    continue;
                registers[r] = relayAt;
                const Addr me = localAddrToward(r, m_localPort);
                qCInfo(lcProto) << "P2P" << m_uid << "register" << r.toString() << "relay"
                                << relayAt.toString();
                pending.push_back({r, newTid(), QStringLiteral("C2R_C"),
                                   {{QStringLiteral("uid"), m_uid},
                                    {QStringLiteral("cli/ip"), me.ipString()},
                                    {QStringLiteral("cli/port"), QString::number(m_localPort)},
                                    {QStringLiteral("relay/ip"), relayAt.ipString()},
                                    {QStringLiteral("relay/port"), QString::number(relayAt.port)},
                                    {QStringLiteral("cid"), cid},
                                    {QStringLiteral("debug"), QStringLiteral("false")},
                                    {QStringLiteral("family"), QStringLiteral("4")},
                                    {QStringLiteral("p"), kOs},
                                    {QStringLiteral("r"), QStringLiteral("3")}}});
            } else if (pkt.msg == QLatin1String("R2C_C_R")) {
                if (registered || !registers.count(from))
                    continue;
                const int rsp = pkt.intField(QStringLiteral("rsp"));
                const Addr pDev = fieldAddr(pkt, QStringLiteral("dev"));
                const Addr pDmap = fieldAddr(pkt, QStringLiteral("dmap"));
                const Addr pRelay = fieldAddr(pkt, QStringLiteral("relay"));
                if (!pDev.valid() && !pDmap.valid() && !pRelay.valid())
                    continue;
                if (rsp == -1 || rsp == -3 || pkt.field(QStringLiteral("sid")).isEmpty()) {
                    // The register refreshes its data lazily: ask again.
                    for (Pending &p : pending)
                        if (p.name == QLatin1String("C2R_C") && p.to == from)
                            p.next = now + 1000;
                    continue;
                }
                registered = true;
                registeredAt = now;
                reg = from;
                sid = pkt.field(QStringLiteral("sid")).toUInt();
                dev = pDev;
                dmap = pDmap;
                relay = pRelay;
                qCInfo(lcProto) << "P2P" << m_uid << "registered: sid" << sid << "dev"
                                << dev.toString() << "dmap" << dmap.toString() << "relay"
                                << relay.toString();
                erase([](const Pending &p) {
                    return p.name == QLatin1String("C2R_C") || p.name == QLatin1String("C2M_Q");
                });
                if (dev.valid()) // remote: straight to the device's LAN address
                    pending.push_back({dev, newTid(), QStringLiteral("C2D_T"),
                                       {{QStringLiteral("sid"), QString::number(sid)},
                                        {QStringLiteral("conn"), QStringLiteral("local")},
                                        {QStringLiteral("cid"), cid},
                                        {QStringLiteral("mtu"), mtu}}});
            } else if (pkt.msg == QLatin1String("D2C_T")) { // device calls us (local / map)
                if (!registered || pkt.intField(QStringLiteral("cid")) != m_cid
                    || pkt.field(QStringLiteral("sid")).toUInt() != sid)
                    continue;
                const QString conn = pkt.field(QStringLiteral("conn"));
                if (conn != QLatin1String("local") && conn != QLatin1String("map"))
                    continue;
                const qint32 did = pkt.intField(QStringLiteral("did"));
                erase([&](const Pending &p) { return p.name == QLatin1String("C2D_A") && p.to == from; });
                pending.push_back({from, pkt.tid, QStringLiteral("C2D_A"),
                                   {{QStringLiteral("sid"), QString::number(sid)},
                                    {QStringLiteral("conn"), conn},
                                    {QStringLiteral("cid"), cid},
                                    {QStringLiteral("did"), QString::number(did)},
                                    {QStringLiteral("mtu"), mtu}},
                                   0});
            } else if (pkt.msg == QLatin1String("D2C_CFM")) { // remote, map or relay confirmed
                if (registered && pkt.intField(QStringLiteral("cid")) == m_cid
                    && pkt.field(QStringLiteral("sid")).toUInt() == sid
                    && pkt.intField(QStringLiteral("rsp")) == 0)
                    return connected(from, pkt.intField(QStringLiteral("did")),
                                     pkt.field(QStringLiteral("conn")));
            }
        }
        m_why = QStringLiteral("aborted");
        return false;
    }

    // ---- session --------------------------------------------------------

    QByteArray buildAck() const
    {
        if (m_want == 0)
            return encodeAck(m_did, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, {});
        QByteArray map;
        if (!m_received.empty()) {
            const quint32 last = m_received.rbegin()->first;
            for (quint32 i = m_want; i <= last; ++i)
                map.append(char(m_received.count(i) ? 1 : 0));
        }
        // The field neolink calls latency, and fills with the mean gap between
        // the device's acks, throttles the device: on an NVR through the relay
        // ~20 ms there held HD to ~40 KB/s, 0 lets it send ~150 KB/s. The
        // official client starts with 0, too.
        return encodeAck(m_did, 0, m_want - 1, 0, map);
    }

    void handleAck(const Packet &ack)
    {
        if (ack.packetId != 0xFFFFFFFFu) {
            m_sent.erase(m_sent.begin(), m_sent.upper_bound(ack.packetId));
            for (int i = 0; i < ack.payload.size(); ++i)
                if (ack.payload.at(i))
                    m_sent.erase(ack.packetId + 1 + quint32(i));
        }
    }

    void heartbeat()
    {
        sendDisc(m_camera, newTid(), QStringLiteral("C2D_HB"),
                 {{QStringLiteral("cid"), QString::number(m_cid)},
                  {QStringLiteral("did"), QString::number(m_did)}});
    }

    void session()
    {
        m_clock.start();
        {
            QMutexLocker lock(&m_mutex);
            m_state = State::Connected;
            m_cond.wakeAll();
        }
        int cfmLeft = m_reg.valid() ? 5 : 0; // tell the register which route won
        qint64 nextAck = 0, nextHb = 0, nextResend = kResendMs, nextCfm = 0, nextStats = 2000;
        qint64 lastRx = 0;
        QByteArray data;
        Addr from;
        heartbeat();

        while (!m_stop.load()) {
            const qint64 now = m_clock.elapsed();
            if (now - lastRx > kRecvTimeoutMs) {
                m_why = QStringLiteral("the device stopped answering");
                qCWarning(lcProto) << "P2P" << m_uid << m_why;
                break;
            }
            // Application -> device
            QByteArray tx;
            {
                QMutexLocker lock(&m_mutex);
                tx = std::exchange(m_tx, QByteArray());
            }
            for (int at = 0; at < tx.size(); at += kMtu - kDataHeader) {
                const QByteArray pkt = encodeData(m_did, m_nextId, tx.mid(at, kMtu - kDataHeader));
                m_sent[m_nextId++] = pkt;
                sendTo(m_camera, pkt);
            }
            if (now >= nextResend) {
                for (const auto &kv : m_sent)
                    sendTo(m_camera, kv.second);
                nextResend = now + kResendMs;
            }
            if (now >= nextAck) {
                sendTo(m_camera, buildAck());
                nextAck = now + kAckMs;
            }
            if (now >= nextStats) {
                qCDebug(lcProto) << "P2P" << m_uid << "rx" << m_stPkts << "pkts" << m_stBytes / 1024
                                 << "KiB dups" << m_stDups << "want" << m_want << "held"
                                 << m_received.size() << "unacked tx" << m_sent.size();
                m_stPkts = m_stBytes = m_stDups = 0;
                nextStats = now + 2000;
            }
            if (now >= nextHb) {
                heartbeat();
                nextHb = now + kHeartbeatMs;
            }
            if (cfmLeft > 0 && now >= nextCfm) {
                sendDisc(m_reg, newTid(), QStringLiteral("C2R_CFM"),
                         {{QStringLiteral("sid"), QString::number(m_sid)},
                          {QStringLiteral("conn"), m_conn},
                          {QStringLiteral("rsp"), QStringLiteral("0")},
                          {QStringLiteral("cid"), QString::number(m_cid)},
                          {QStringLiteral("did"), QString::number(m_did)}});
                --cfmLeft;
                nextCfm = now + kResendMs;
            }

            // Device -> application
            int budget = 256; // don't let a burst starve the acks
            bool delivered = false;
            int wait = int(qMax<qint64>(0, nextAck - m_clock.elapsed()));
            while (budget-- > 0 && recv(wait, &data, &from)) {
                wait = 0;
                if (!(from == m_camera))
                    continue;
                const Packet pkt = parse(data);
                if (pkt.kind == Packet::Kind::Invalid)
                    continue;
                lastRx = m_clock.elapsed();
                if (pkt.kind == Packet::Kind::Data && pkt.connectionId == m_cid) {
                    ++m_stPkts;
                    m_stBytes += pkt.payload.size();
                    if (pkt.packetId < m_want || m_received.count(pkt.packetId))
                        ++m_stDups;
                    if (pkt.packetId >= m_want)
                        m_received.emplace(pkt.packetId, pkt.payload);
                } else if (pkt.kind == Packet::Kind::Ack && pkt.connectionId == m_cid) {
                    handleAck(pkt);
                } else if (pkt.kind == Packet::Kind::Disc
                           && (pkt.msg == QLatin1String("D2C_DISC")
                               || pkt.msg == QLatin1String("R2C_DISC"))) {
                    m_why = QStringLiteral("the device closed the connection");
                    qCInfo(lcProto) << "P2P" << m_uid << pkt.msg;
                    m_stop.store(true);
                    break;
                }
                QByteArray chunk;
                for (auto it = m_received.find(m_want); it != m_received.end();
                     it = m_received.find(m_want)) {
                    chunk.append(it->second);
                    m_received.erase(it);
                    ++m_want;
                }
                if (!chunk.isEmpty()) {
                    QMutexLocker lock(&m_mutex);
                    m_rx.append(chunk);
                    delivered = true;
                }
            }
            if (delivered) {
                QMutexLocker lock(&m_mutex);
                m_cond.wakeAll();
            }
        }
        // Say goodbye so the device frees the session at once.
        if (m_why.isEmpty() || m_why == QLatin1String("aborted"))
            for (int i = 0; i < 3; ++i)
                sendDisc(m_camera, newTid(), QStringLiteral("C2D_DISC"),
                         {{QStringLiteral("cid"), QString::number(m_cid)},
                          {QStringLiteral("did"), QString::number(m_did)}});
    }

    const QString m_uid;
    const int m_timeoutMs;
    int m_fd = -1;
    quint16 m_localPort = 0;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};

    // Shared with the caller's thread, under m_mutex.
    mutable QMutex m_mutex;
    QWaitCondition m_cond;
    State m_state = State::Discovering;
    QString m_error;
    QByteArray m_tx;
    QByteArray m_rx;

    // Worker thread only.
    QString m_why; // why the worker stopped
    qint32 m_cid = 0;
    qint32 m_did = 0;
    quint32 m_sid = 0;
    QString m_conn;
    Addr m_camera;
    Addr m_reg;
    QElapsedTimer m_clock;
    quint32 m_nextId = 0;
    std::map<quint32, QByteArray> m_sent;
    quint32 m_want = 0;
    std::map<quint32, QByteArray> m_received;
    qint64 m_stPkts = 0, m_stBytes = 0, m_stDups = 0; // debug stats
};

} // namespace

std::unique_ptr<BcLink> connect(const QString &uid, int timeoutMs, QString *error,
                                const std::atomic<bool> *abort)
{
    auto link = std::make_unique<P2pLink>(uid, timeoutMs);
    QString err;
    if (!link->start(&err, abort)) {
        if (error)
            *error = err;
        return nullptr;
    }
    return link;
}

} // namespace rl::BcP2p
