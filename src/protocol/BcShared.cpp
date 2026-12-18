// SPDX-License-Identifier: AGPL-3.0-or-later
#include "BcShared.h"

#include "core/Log.h"
#include "protocol/BcCrypto.h"
#include "protocol/BcP2p.h"

#include <QElapsedTimer>
#include <QMutex>
#include <QWaitCondition>
#include <QtEndian>

#include <condition_variable>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

namespace rl::BcShared {

namespace {

constexpr quint32 kMagic = 0x0ABCDEF0;
constexpr quint32 kMagicRev = 0x0FEDCBA0;
constexpr quint16 kClassLegacy = 0x6514;
constexpr int kLingerMs = 30000;
constexpr qsizetype kPushCacheMax = 64 * 1024;

quint32 cmdOf(const QByteArray &m) { return qFromLittleEndian<quint32>(m.constData() + 4); }
quint16 tagOf(const QByteArray &m) { return qFromLittleEndian<quint16>(m.constData() + 14); }
quint16 statusOf(const QByteArray &m) { return qFromLittleEndian<quint16>(m.constData() + 16); }
quint16 classOf(const QByteArray &m) { return qFromLittleEndian<quint16>(m.constData() + 18); }
int headerLen(const QByteArray &m)
{
    const quint16 cls = classOf(m);
    return cls == 0x6414 || cls == 0x0000 ? 24 : 20;
}
QByteArray withTag(QByteArray m, quint16 tag)
{
    qToLittleEndian(tag, m.data() + 14);
    return m;
}
QByteArray withCmd(QByteArray m, quint32 cmd)
{
    qToLittleEndian(cmd, m.data() + 4);
    return m;
}
QByteArray withStatus(QByteArray m, quint16 status)
{
    qToLittleEndian(status, m.data() + 16);
    return m;
}

// Take one complete message off the front of buf. False if incomplete. A
// buffer that doesn't start with a header is dropped (resync).
bool takeMessage(QByteArray &buf, QByteArray *msg)
{
    if (buf.size() < 20)
        return false;
    const quint32 magic = qFromLittleEndian<quint32>(buf.constData());
    if (magic != kMagic && magic != kMagicRev) {
        buf.clear();
        return false;
    }
    const int len = headerLen(buf) + int(qFromLittleEndian<quint32>(buf.constData() + 8));
    if (buf.size() < len)
        return false;
    *msg = buf.left(len);
    buf.remove(0, len);
    return true;
}

// The hashed user name and password of a login (cmd 1, XOR body).
QByteArray loginCredentials(const QByteArray &m)
{
    const QByteArray xml = bc::xorCrypt(m.mid(headerLen(m)), quint8(m.at(12)));
    auto el = [&](const char *name) {
        const QByteArray open = QByteArray("<") + name + ">";
        const int a = xml.indexOf(open);
        const int z = xml.indexOf(QByteArray("</") + name + ">", a);
        return a < 0 || z < 0 ? QByteArray() : xml.mid(a + open.size(), z - a - open.size());
    };
    return el("userName") + '\n' + el("password");
}

class Session;

class VirtualLink final : public BcLink
{
public:
    VirtualLink(std::shared_ptr<Session> s) : m_session(std::move(s)) {}
    ~VirtualLink() override;

    qint64 write(const QByteArray &data) override;
    bool flush() override { return isConnected(); }
    bool waitForReadyRead(int msecs) override;
    QByteArray readAll() override;
    qint64 bytesAvailable() const override;
    bool isConnected() const override;
    QString errorString() const override;
    void disconnectFromHost() override;

    // Session-side state, guarded by the session's mutex.
    QByteArray rx;
    QByteArray out; // partial message written by the client
    QWaitCondition cond;
    bool closed = false;
    bool loggedIn = false;
    std::map<quint16, quint16> tags;       // client tag -> session tag
    std::map<quint16, QByteArray> streams; // session tag -> its cmd-3 start

private:
    std::shared_ptr<Session> m_session;
};

class Session : public std::enable_shared_from_this<Session>
{
public:
    Session(QString uid, std::unique_ptr<BcLink> link) : uid(std::move(uid)), m_link(std::move(link))
    {
    }

    const QString uid;
    mutable QMutex mutex; // guards everything below and the clients' state
    bool dead = false;
    QString error;

    void start()
    {
        auto self = shared_from_this();
        std::thread([self] { self->readLoop(); }).detach();
    }

    void attach(VirtualLink *c)
    {
        QMutexLocker lock(&mutex);
        m_clients.insert(c);
    }

    void detach(VirtualLink *c)
    {
        QMutexLocker lock(&mutex);
        // Stop the client's live previews: the session outlives it.
        for (const auto &s : c->streams)
            sendLocked(withCmd(s.second, 4));
        for (const auto &t : c->tags)
            m_routes.erase(t.second);
        m_clients.erase(c);
        m_helloWait.erase(std::remove_if(m_helloWait.begin(), m_helloWait.end(),
                                         [c](const auto &w) { return w.first == c; }),
                          m_helloWait.end());
        m_loginWait.erase(std::remove_if(m_loginWait.begin(), m_loginWait.end(),
                                         [c](const auto &w) { return w.first == c; }),
                          m_loginWait.end());
        if (m_clients.empty())
            m_idle.start();
    }

    // A complete message from a client.
    void fromClient(VirtualLink *c, const QByteArray &m)
    {
        QMutexLocker lock(&mutex);
        if (dead)
            return;
        const quint32 cmd = cmdOf(m);
        const quint16 tag = tagOf(m);
        if (cmd == 1 && classOf(m) == kClassLegacy) { // hello
            if (!m_nonceReply.isEmpty()) {
                deliver(c, withTag(m_nonceReply, tag));
            } else {
                m_helloWait.push_back({c, tag});
                if (!m_helloTag) {
                    m_helloTag = route(c, tag);
                    sendLocked(withTag(m, m_helloTag));
                }
            }
            return;
        }
        if (cmd == 1) { // login
            const QByteArray creds = loginCredentials(m);
            if (!m_loginReply.isEmpty()) {
                answerLogin(c, tag, creds);
            } else {
                m_loginWait.push_back({c, {tag, creds}});
                if (!m_loginTag) {
                    m_loginCreds = creds;
                    m_loginTag = route(c, tag);
                    sendLocked(withTag(m, m_loginTag));
                }
            }
            return;
        }
        if (cmd == 2 || !c->loggedIn) // logout: the session is shared
            return;
        auto t = c->tags.find(tag);
        const quint16 st = t != c->tags.end() ? t->second : route(c, tag);
        if (cmd == 3)
            c->streams[st] = withTag(m, st);
        else if (cmd == 4)
            c->streams.erase(st);
        qCDebug(lcProto) << "shared" << uid << "-> cmd" << cmd << "ch" << quint8(m.at(12))
                         << "tag" << tag << "as" << st << "len" << m.size();
        sendLocked(withTag(m, st));
    }

private:
    struct Route {
        VirtualLink *client;
        quint16 tag;
    };

    quint16 route(VirtualLink *c, quint16 tag)
    {
        do {
            m_nextTag = quint16(m_nextTag + 1);
        } while (m_nextTag < 1000 || m_routes.count(m_nextTag));
        m_routes[m_nextTag] = {c, tag};
        c->tags[tag] = m_nextTag;
        return m_nextTag;
    }

    void sendLocked(const QByteArray &m)
    {
        m_link->write(m);
        m_link->flush();
    }

    void deliver(VirtualLink *c, const QByteArray &m)
    {
        c->rx.append(m);
        c->cond.wakeAll();
    }

    void answerLogin(VirtualLink *c, quint16 tag, const QByteArray &creds)
    {
        if (creds != m_loginCreds || statusOf(m_loginReply) != 200) {
            deliver(c, withStatus(withTag(m_loginReply, tag), 401));
            return;
        }
        c->loggedIn = true;
        deliver(c, withTag(m_loginReply, tag));
        for (const auto &p : m_pushes) // what it would have got after its own login
            deliver(c, p.second);
    }

    void fromDevice(const QByteArray &m)
    {
        const quint32 cmd = cmdOf(m);
        const quint16 tag = tagOf(m);
        if (cmd == 1 && m_helloTag && tag == m_helloTag && m_nonceReply.isEmpty()) {
            m_nonceReply = m;
            for (const auto &w : m_helloWait)
                deliver(w.first, withTag(m, w.second));
            m_helloWait.clear();
            return;
        }
        if (cmd == 1 && m_loginTag && tag == m_loginTag && m_loginReply.isEmpty()) {
            m_loginReply = m;
            qCInfo(lcProto) << "shared session" << uid << "login status" << statusOf(m);
            for (const auto &w : m_loginWait)
                answerLogin(w.first, w.second.first, w.second.second);
            m_loginWait.clear();
            if (statusOf(m) != 200) { // nothing more to share
                dead = true;
                error = QStringLiteral("login refused");
            }
            return;
        }
        if (m_logged[tag]++ < 2 || cmd != 3)
            qCDebug(lcProto) << "shared" << uid << "<- cmd" << cmd << "tag" << tag << "ch"
                             << quint8(m.at(12)) << "status" << statusOf(m) << "len" << m.size()
                             << (m_routes.count(tag) ? "" : "(unrouted)");
        auto r = m_routes.find(tag);
        if (r != m_routes.end()) {
            deliver(r->second.client, withTag(m, r->second.tag));
            return;
        }
        // Not an answer to anyone: a push, or media of a stream already stopped.
        if (cmd == 3 || cmd == 5 || cmd == 143 || m.size() > kPushCacheMax)
            return;
        if (cmd != 33 && cmd != 109) // alarms and pictures are news once: never replay
            m_pushes[cmd] = m;
        for (VirtualLink *c : m_clients)
            if (c->loggedIn)
                deliver(c, m);
    }

    void readLoop();

    std::unique_ptr<BcLink> m_link;
    std::set<VirtualLink *> m_clients;
    std::map<quint16, Route> m_routes;
    quint16 m_nextTag = 1000;
    quint16 m_helloTag = 0, m_loginTag = 0;
    QByteArray m_nonceReply, m_loginReply, m_loginCreds;
    std::vector<std::pair<VirtualLink *, quint16>> m_helloWait;
    std::vector<std::pair<VirtualLink *, std::pair<quint16, QByteArray>>> m_loginWait;
    std::map<quint32, QByteArray> m_pushes;
    std::map<quint16, int> m_logged; // debug: messages logged per tag
    QElapsedTimer m_idle;
};

// The live sessions, by UID. Never destroyed: detached reader threads may
// still use it while the process exits.
struct Registry {
    std::mutex mutex;
    std::condition_variable cv;
    std::map<QString, std::shared_ptr<Session>> sessions;
    std::set<QString> connecting;
};
Registry &registry()
{
    static Registry *r = new Registry;
    return *r;
}

void Session::readLoop()
{
    QByteArray buf;
    for (;;) {
        const bool got = m_link->waitForReadyRead(200);
        QMutexLocker lock(&mutex);
        if (got)
            buf.append(m_link->readAll());
        QByteArray m;
        while (takeMessage(buf, &m))
            fromDevice(m);
        if (!got && !m_link->isConnected() && !dead) {
            dead = true;
            error = m_link->errorString();
        }
        if (!dead && m_clients.empty() && m_idle.isValid() && m_idle.hasExpired(kLingerMs))
            dead = true;
        if (dead) {
            for (VirtualLink *c : m_clients)
                c->cond.wakeAll();
            break;
        }
    }
    {
        Registry &reg = registry();
        std::lock_guard<std::mutex> g(reg.mutex);
        auto it = reg.sessions.find(uid);
        if (it != reg.sessions.end() && it->second.get() == this)
            reg.sessions.erase(it);
    }
    qCInfo(lcProto) << "shared session" << uid << "closed:" << error;
    QMutexLocker lock(&mutex);
    m_link->disconnectFromHost(); // say goodbye now; the link goes with the last reference
}

VirtualLink::~VirtualLink() { m_session->detach(this); }

qint64 VirtualLink::write(const QByteArray &data)
{
    QByteArray m;
    std::vector<QByteArray> msgs;
    {
        QMutexLocker lock(&m_session->mutex);
        if (m_session->dead || closed)
            return -1;
        out.append(data);
        while (takeMessage(out, &m))
            msgs.push_back(m);
    }
    for (const QByteArray &msg : msgs)
        m_session->fromClient(this, msg);
    return data.size();
}

bool VirtualLink::waitForReadyRead(int msecs)
{
    QMutexLocker lock(&m_session->mutex);
    if (!rx.isEmpty())
        return true;
    if (m_session->dead || closed)
        return false;
    cond.wait(&m_session->mutex, msecs);
    return !rx.isEmpty();
}

QByteArray VirtualLink::readAll()
{
    QMutexLocker lock(&m_session->mutex);
    return std::exchange(rx, QByteArray());
}

qint64 VirtualLink::bytesAvailable() const
{
    QMutexLocker lock(&m_session->mutex);
    return rx.size();
}

bool VirtualLink::isConnected() const
{
    QMutexLocker lock(&m_session->mutex);
    return !m_session->dead && !closed;
}

QString VirtualLink::errorString() const
{
    QMutexLocker lock(&m_session->mutex);
    return m_session->error;
}

void VirtualLink::disconnectFromHost()
{
    QMutexLocker lock(&m_session->mutex);
    closed = true;
    cond.wakeAll();
}

} // namespace

std::unique_ptr<BcLink> open(const QString &uid, int timeoutMs, QString *error,
                             const std::atomic<bool> *abort)
{
    Registry &reg = registry();
    std::shared_ptr<Session> session;
    {
        std::unique_lock<std::mutex> lock(reg.mutex);
        // One connect per UID at a time: the others wait for it.
        while (reg.connecting.count(uid)) {
            if (abort && abort->load()) {
                if (error)
                    *error = QStringLiteral("aborted");
                return nullptr;
            }
            reg.cv.wait_for(lock, std::chrono::milliseconds(100));
        }
        auto it = reg.sessions.find(uid);
        if (it != reg.sessions.end()) {
            QMutexLocker sl(&it->second->mutex);
            if (!it->second->dead)
                session = it->second;
        }
        if (!session)
            reg.connecting.insert(uid);
    }
    if (!session) {
        QString err;
        std::unique_ptr<BcLink> link = BcP2p::connect(uid, timeoutMs, &err, abort);
        std::lock_guard<std::mutex> lock(reg.mutex);
        reg.connecting.erase(uid);
        reg.cv.notify_all();
        if (!link) {
            if (error)
                *error = err;
            return nullptr;
        }
        session = std::make_shared<Session>(uid, std::move(link));
        reg.sessions[uid] = session;
        session->start();
        qCInfo(lcProto) << "shared session" << uid << "opened";
    }
    auto client = std::make_unique<VirtualLink>(session);
    session->attach(client.get());
    return client;
}

} // namespace rl::BcShared
