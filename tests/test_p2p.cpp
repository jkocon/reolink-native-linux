// SPDX-License-Identifier: AGPL-3.0-or-later
// BcUdp samples in tests/data/bcudp are captures from neolink's test suite.
#include "protocol/BaichuanAlarms.h"
#include "protocol/BcCrypto.h"
#include "protocol/BcLink.h"
#include "protocol/BcUdp.h"

#include <QFile>
#include <QtEndian>
#include <QRandomGenerator>
#include <QtTest>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <map>
#include <set>
#include <thread>

using namespace rl;
using namespace rl::bcudp;

static QByteArray sample(const char *name)
{
    QFile f(QStringLiteral(BCUDP_SAMPLES "/") + QLatin1String(name));
    if (!f.open(QIODevice::ReadOnly))
        qFatal("missing sample %s", name);
    return f.readAll();
}

// Baichuan framing for the fake NVR and its test clients.
static QByteArray bcFrame(quint32 cmd, quint8 ch, quint16 tag, quint16 status, quint16 cls,
                          const QByteArray &body)
{
    QByteArray m(cls == 0x6514 ? 20 : 24, 0);
    qToLittleEndian<quint32>(0x0ABCDEF0, m.data());
    qToLittleEndian<quint32>(cmd, m.data() + 4);
    qToLittleEndian<quint32>(quint32(body.size()), m.data() + 8);
    m[12] = char(ch);
    qToLittleEndian<quint16>(tag, m.data() + 14);
    qToLittleEndian<quint16>(status, m.data() + 16);
    qToLittleEndian<quint16>(cls, m.data() + 18);
    return m + body;
}

static bool bcTake(QByteArray &buf, QByteArray *m)
{
    if (buf.size() < 20)
        return false;
    const quint16 cls = qFromLittleEndian<quint16>(buf.constData() + 18);
    const int len = (cls == 0x6514 ? 20 : 24) + int(qFromLittleEndian<quint32>(buf.constData() + 8));
    if (buf.size() < len)
        return false;
    *m = buf.left(len);
    buf.remove(0, len);
    return true;
}
static quint32 bcCmd(const QByteArray &m) { return qFromLittleEndian<quint32>(m.constData() + 4); }
static quint16 bcTag(const QByteArray &m) { return qFromLittleEndian<quint16>(m.constData() + 14); }
static quint16 bcStatus(const QByteArray &m) { return qFromLittleEndian<quint16>(m.constData() + 16); }

// A device on loopback that answers the local P2P request and echoes the
// Baichuan bytes it gets (or, with `baichuan`, plays a minimal NVR). It drops the first copy of some packets both ways,
// so resends and the ack map are exercised.
class FakeDevice
{
public:
    static constexpr qint32 kDid = 77;

    explicit FakeDevice(bool baichuan = false) : m_baichuan(baichuan)
    {
        m_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in s{};
        s.sin_family = AF_INET;
        s.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(m_fd, reinterpret_cast<sockaddr *>(&s), sizeof s);
        socklen_t len = sizeof s;
        getsockname(m_fd, reinterpret_cast<sockaddr *>(&s), &len);
        port = ntohs(s.sin_port);
        m_thread = std::thread([this] { run(); });
    }
    ~FakeDevice()
    {
        m_stop = true;
        m_thread.join();
        ::close(m_fd);
    }

    quint16 port = 0;
    std::atomic<bool> sawDisconnect{false};
    std::atomic<int> resendsSeen{0};
    std::atomic<int> connects{0}; // P2P connections set up
    std::atomic<int> logins{0};   // Baichuan logins received
    std::atomic<int> stops{0};    // cmd 4 received

private:
    void send(const QByteArray &b)
    {
        ::sendto(m_fd, b.constData(), size_t(b.size()), 0,
                 reinterpret_cast<sockaddr *>(&m_client), sizeof m_client);
    }

    void run()
    {
        std::map<quint32, QByteArray> received, unacked;
        std::set<quint32> dropped;
        quint32 want = 0, nextOut = 0;
        qint32 cid = 0;
        QByteArray buf(65536, 0);
        QElapsedTimer resend;
        resend.start();
        while (!m_stop) {
            if (resend.elapsed() > 200) {
                for (const auto &kv : unacked)
                    send(kv.second);
                resend.restart();
            }
            pollfd p{m_fd, POLLIN, 0};
            if (::poll(&p, 1, 20) <= 0)
                continue;
            socklen_t len = sizeof m_client;
            const ssize_t n = ::recvfrom(m_fd, buf.data(), size_t(buf.size()), 0,
                                         reinterpret_cast<sockaddr *>(&m_client), &len);
            const Packet pkt = parse(buf.left(int(n)));
            if (pkt.kind == Packet::Kind::Disc) {
                if (pkt.msg == QLatin1String("C2D_C")
                    && pkt.field(QStringLiteral("uid")) == QLatin1String("TESTUID00000000A")) {
                    if (pkt.intField(QStringLiteral("cid")) != cid)
                        ++connects;
                    cid = pkt.intField(QStringLiteral("cid"));
                    send(encodeDisc(pkt.tid,
                                    message(QStringLiteral("D2C_C_R"),
                                            {{QStringLiteral("timer/def"), QStringLiteral("3000")},
                                             {QStringLiteral("timer/hb"), QStringLiteral("20000")},
                                             {QStringLiteral("timer/hbt"), QStringLiteral("60000")},
                                             {QStringLiteral("rsp"), QStringLiteral("0")},
                                             {QStringLiteral("cid"), QString::number(cid)},
                                             {QStringLiteral("did"), QString::number(kDid)}})));
                } else if (pkt.msg == QLatin1String("C2D_DISC")) {
                    sawDisconnect = true;
                }
            } else if (pkt.kind == Packet::Kind::Ack && pkt.connectionId == kDid) {
                if (pkt.packetId != 0xFFFFFFFFu)
                    unacked.erase(unacked.begin(), unacked.upper_bound(pkt.packetId));
                for (int i = 0; i < pkt.payload.size(); ++i)
                    if (pkt.payload.at(i))
                        unacked.erase(pkt.packetId + 1 + quint32(i));
            } else if (pkt.kind == Packet::Kind::Data && pkt.connectionId == kDid) {
                if (pkt.packetId == 1 && dropped.insert(1).second)
                    continue; // lose the first copy
                if (dropped.count(pkt.packetId) && pkt.packetId == 1)
                    ++resendsSeen;
                if (pkt.packetId >= want)
                    received.emplace(pkt.packetId, pkt.payload);
                QByteArray echo;
                for (auto it = received.find(want); it != received.end(); it = received.find(want)) {
                    echo += it->second;
                    received.erase(it);
                    ++want;
                }
                QByteArray map;
                if (!received.empty())
                    for (quint32 i = want; i <= received.rbegin()->first; ++i)
                        map.append(char(received.count(i) ? 1 : 0));
                if (m_baichuan)
                    echo = nvr(echo);
                send(want ? encodeAck(cid, 0, want - 1, 0, map)
                          : encodeAck(cid, 0xFFFFFFFFu, 0xFFFFFFFFu, 0, map));
                for (int at = 0; at < echo.size(); at += 1000) {
                    const quint32 id = nextOut++;
                    const QByteArray out = encodeData(cid, id, echo.mid(at, 1000));
                    unacked[id] = out;
                    if (id != 2) // the client must ask again for packet 2
                        send(out);
                }
            }
        }
    }

    // Answer complete Baichuan messages: hello, login, preview start/stop.
    QByteArray nvr(const QByteArray &in)
    {
        m_bcIn += in;
        QByteArray out, m;
        while (bcTake(m_bcIn, &m)) {
            const quint32 cmd = bcCmd(m);
            const quint16 cls = qFromLittleEndian<quint16>(m.constData() + 18);
            if (cmd == 1 && cls == 0x6514) {
                out += bcFrame(1, 0, bcTag(m), 0xDD01, 0x0000,
                               bc::xorCrypt("<body><Encryption><nonce>N0NCE</nonce>"
                                            "</Encryption></body>",
                                            0));
            } else if (cmd == 1) {
                ++logins;
                out += bcFrame(1, 0, bcTag(m), 200, 0x0000, QByteArray());
            } else if (cmd == 3) {
                const quint8 ch = quint8(m.at(12));
                for (int i = 0; i < 3; ++i)
                    out += bcFrame(3, ch, bcTag(m), 0, 0x0000,
                                   "media-" + QByteArray::number(ch));
            } else if (cmd == 4) {
                ++stops;
            }
        }
        return out;
    }

    bool m_baichuan = false;
    QByteArray m_bcIn;
    int m_fd = -1;
    sockaddr_in m_client{};
    std::atomic<bool> m_stop{false};
    std::thread m_thread;
};

class TestP2p : public QObject
{
    Q_OBJECT

private slots:
    void alarmEventListParses()
    {
        const QByteArray xml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<body>\n"
            "<AlarmEventList version=\"1.1\">\n"
            "<AlarmEvent version=\"1.1\">\n<channelId>0</channelId>\n<status>none</status>\n"
            "<recording>0</recording>\n<timeStamp>0</timeStamp>\n</AlarmEvent>\n"
            "<AlarmEvent version=\"1.1\">\n<channelId>3</channelId>\n<status>MD</status>\n"
            "<AItype>people,vehicle</AItype>\n<recording>1</recording>\n"
            "<timeStamp>1766094000</timeStamp>\n</AlarmEvent>\n"
            "<AlarmEvent version=\"1.1\">\n<channelId>7</channelId>\n<status>MD</status>\n"
            "<AItype>dog_cat</AItype>\n<recording>0</recording>\n<timeStamp>0</timeStamp>\n"
            "</AlarmEvent>\n</AlarmEventList>\n</body>\n";
        const auto ev = rl::BaichuanAlarms::parse(xml);
        QCOMPARE(ev.size(), 3);
        QCOMPARE(ev[0].channel, 0);
        QVERIFY(!ev[0].motion && !ev[0].person);
        QCOMPARE(ev[1].channel, 3);
        QVERIFY(ev[1].motion && ev[1].person && ev[1].vehicle && !ev[1].pet);
        QCOMPARE(ev[2].channel, 7);
        QVERIFY(ev[2].motion && ev[2].pet && !ev[2].person);
    }

    void xmlCryptMatchesCapture()
    {
        QCOMPARE(xmlCrypt(87, sample("xml_crypto_sample1.bin")),
                 sample("xml_crypto_sample1_plaintext.bin"));
        const QByteArray zeros(256, 0);
        QCOMPARE(xmlCrypt(0, xmlCrypt(0, zeros)), zeros);
    }

    void parsesDiscoveryCaptures()
    {
        Packet p = parse(sample("udp_negotiate_disc.bin"));
        QCOMPARE(p.kind, Packet::Kind::Disc);
        QCOMPARE(p.tid, 96u);
        QCOMPARE(p.msg, QStringLiteral("C2D_DISC"));
        QCOMPARE(p.intField(QStringLiteral("cid")), 82000);
        QCOMPARE(p.intField(QStringLiteral("did")), 80);

        p = parse(sample("udp_negotiate_camt.bin"));
        QCOMPARE(p.msg, QStringLiteral("D2C_T"));
        QCOMPARE(p.tid, 113u);
        QCOMPARE(p.field(QStringLiteral("sid")), QStringLiteral("62098713"));
        QCOMPARE(p.field(QStringLiteral("conn")), QStringLiteral("local"));
        QCOMPARE(p.intField(QStringLiteral("cid")), 82001);
        QCOMPARE(p.intField(QStringLiteral("did")), 96);

        p = parse(sample("udp_negotiate_clientt.bin"));
        QCOMPARE(p.msg, QStringLiteral("C2D_T"));
        QCOMPARE(p.tid, 1101u);
        QCOMPARE(p.intField(QStringLiteral("mtu")), 1350);

        p = parse(sample("udp_negotiate_camcfm.bin"));
        QCOMPARE(p.msg, QStringLiteral("D2C_CFM"));
        QCOMPARE(p.intField(QStringLiteral("rsp"), -1), 0);
        QCOMPARE(p.intField(QStringLiteral("did")), 96);
    }

    void ackAndDataRoundTrip()
    {
        const QByteArray ackBytes = sample("udp_ack.bin");
        const Packet ack = parse(ackBytes);
        QCOMPARE(ack.kind, Packet::Kind::Ack);
        QCOMPARE(ack.connectionId, 80);
        QCOMPARE(ack.packetId, 2439u);
        QCOMPARE(encodeAck(ack.connectionId, ack.groupId, ack.packetId, ack.latency, ack.payload),
                 ackBytes);

        const QByteArray dataBytes = sample("udp_data.bin");
        const Packet data = parse(dataBytes);
        QCOMPARE(data.kind, Packet::Kind::Data);
        QCOMPARE(data.connectionId, 82000);
        QCOMPARE(data.packetId, 2439u);
        QCOMPARE(data.payload.size(), 1176);
        QCOMPARE(encodeData(data.connectionId, data.packetId, data.payload), dataBytes);
    }

    void discoveryRoundTripWithNesting()
    {
        const QByteArray b = encodeDisc(
            42, message(QStringLiteral("C2R_C"),
                        {{QStringLiteral("uid"), QStringLiteral("95270000YGAKNWKJ")},
                         {QStringLiteral("cli/ip"), QStringLiteral("10.0.0.5")},
                         {QStringLiteral("cli/port"), QStringLiteral("53600")},
                         {QStringLiteral("relay/ip"), QStringLiteral("18.162.200.47")},
                         {QStringLiteral("relay/port"), QStringLiteral("58100")},
                         {QStringLiteral("cid"), QStringLiteral("-376737975")}}));
        const Packet p = parse(b);
        QCOMPARE(p.kind, Packet::Kind::Disc);
        QCOMPARE(p.tid, 42u);
        QCOMPARE(p.msg, QStringLiteral("C2R_C"));
        QCOMPARE(p.field(QStringLiteral("cli/port")), QStringLiteral("53600"));
        QCOMPARE(p.field(QStringLiteral("relay/ip")), QStringLiteral("18.162.200.47"));
        QCOMPARE(p.intField(QStringLiteral("cid")), -376737975);
        QByteArray corrupt = b;
        corrupt[25] = char(corrupt[25] ^ 0x5A);
        QCOMPARE(parse(corrupt).kind, Packet::Kind::Invalid);
    }

    void recognisesUids()
    {
        QVERIFY(BcLink::isUid(QStringLiteral("95270000YGAKNWKJ")));
        QVERIFY(BcLink::isUid(QStringLiteral(" uid:952700Y0abcdefgh ")));
        QVERIFY(!BcLink::isUid(QStringLiteral("192.168.1.10")));
        QVERIFY(!BcLink::isUid(QStringLiteral("frontdoor")));
        QVERIFY(!BcLink::isUid(QStringLiteral("camera.example.org")));
        QVERIFY(!BcLink::isUid(QStringLiteral("ABCDEFGHIJKLMNOP"))); // no digit
        QCOMPARE(BcLink::uidOf(QStringLiteral("uid: 95270000ygaknwkj")),
                 QStringLiteral("95270000YGAKNWKJ"));
    }

    void connectsAndEchoesOverLossyLink()
    {
        FakeDevice dev;
        qputenv("REOLINK_P2P_TEST_DEST", "127.0.0.1:" + QByteArray::number(dev.port));
        QString err;
        std::unique_ptr<BcLink> link = BcLink::open(QStringLiteral("TESTUID00000000A"), 9000,
                                                    5000, &err, nullptr, /*shared=*/false);
        QVERIFY2(link, qPrintable(err));
        QVERIFY(link->isConnected());

        QByteArray sent(6000, 0); // > 4 Data packets each way
        for (char &c : sent)
            c = char(QRandomGenerator::global()->bounded(256));
        QCOMPARE(link->write(sent), qint64(sent.size()));
        QByteArray got;
        QElapsedTimer t;
        t.start();
        while (got.size() < sent.size() && t.elapsed() < 8000)
            if (link->waitForReadyRead(200))
                got += link->readAll();
        QCOMPARE(got.size(), sent.size());
        QCOMPARE(got, sent);
        QVERIFY(dev.resendsSeen >= 1);

        link.reset();
        QTRY_VERIFY_WITH_TIMEOUT(dev.sawDisconnect.load(), 2000);
        qunsetenv("REOLINK_P2P_TEST_DEST");
    }

    // Several clients of one UID share one P2P connection and one login, get
    // their own replies and media, and a leaving client's preview is stopped.
    void sharedSessionMultiplexesClients()
    {
        FakeDevice dev(/*baichuan=*/true);
        qputenv("REOLINK_P2P_TEST_DEST", "127.0.0.1:" + QByteArray::number(dev.port));
        const QString uid = QStringLiteral("TESTUID00000000A");

        auto readMsg = [](BcLink &l, QByteArray &buf, QByteArray *m) {
            QElapsedTimer t;
            t.start();
            while (!bcTake(buf, m)) {
                if (t.elapsed() > 5000)
                    return false;
                if (l.waitForReadyRead(100))
                    buf += l.readAll();
            }
            return true;
        };
        auto login = [&](BcLink &l, QByteArray &buf, const QByteArray &user) {
            l.write(bcFrame(1, 0, 1, 0xDC12, 0x6514, {}));
            QByteArray m;
            if (!readMsg(l, buf, &m) || bcCmd(m) != 1)
                return -1;
            const QByteArray body = "<body><LoginUser><userName>" + user
                                    + "</userName><password>PW</password></LoginUser></body>";
            l.write(bcFrame(1, 0, 1, 0, 0x6414, bc::xorCrypt(body, 0)));
            if (!readMsg(l, buf, &m) || bcCmd(m) != 1)
                return -1;
            return int(bcStatus(m));
        };

        QString err;
        auto a = BcLink::open(uid, 9000, 5000, &err);
        QVERIFY2(a, qPrintable(err));
        auto b = BcLink::open(uid, 9000, 5000, &err);
        QVERIFY2(b, qPrintable(err));
        QByteArray bufA, bufB, bufC, m;
        QCOMPARE(login(*a, bufA, "USER"), 200);
        QCOMPARE(login(*b, bufB, "USER"), 200);
        auto c = BcLink::open(uid, 9000, 5000, &err);
        QCOMPARE(login(*c, bufC, "OTHER"), 401); // not the session's credentials
        QCOMPARE(dev.connects.load(), 1);
        QCOMPARE(dev.logins.load(), 1);

        // Same client tag (20) on both: each still gets only its own stream.
        a->write(bcFrame(3, 2, 20, 0, 0x6414, "start"));
        b->write(bcFrame(3, 5, 20, 0, 0x6414, "start"));
        for (int i = 0; i < 3; ++i) {
            QVERIFY(readMsg(*a, bufA, &m));
            QCOMPARE(bcTag(m), quint16(20));
            QCOMPARE(m.mid(24), QByteArray("media-2"));
            QVERIFY(readMsg(*b, bufB, &m));
            QCOMPARE(bcTag(m), quint16(20));
            QCOMPARE(m.mid(24), QByteArray("media-5"));
        }

        a.reset(); // its preview must be stopped on the device
        QTRY_COMPARE_WITH_TIMEOUT(dev.stops.load(), 1, 3000);
        QVERIFY(b->isConnected());
        b.reset();
        c.reset();
        QTRY_COMPARE_WITH_TIMEOUT(dev.stops.load(), 2, 3000);
        qunsetenv("REOLINK_P2P_TEST_DEST");
    }

    void unknownUidTimesOut()
    {
        FakeDevice dev; // answers only its own UID
        qputenv("REOLINK_P2P_TEST_DEST", "127.0.0.1:" + QByteArray::number(dev.port));
        std::atomic<bool> abort{false};
        std::thread stopper([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(800));
            abort = true;
        });
        QString err;
        QElapsedTimer t;
        t.start();
        auto link = BcLink::open(QStringLiteral("OTHERUID0000000B"), 9000, 5000, &err, &abort);
        stopper.join();
        QVERIFY(!link);
        QVERIFY(t.elapsed() < 3000); // abort cut the 20 s wait short
        qunsetenv("REOLINK_P2P_TEST_DEST");
    }
};

QTEST_GUILESS_MAIN(TestP2p)
#include "test_p2p.moc"
