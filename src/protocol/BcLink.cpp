#include "BcLink.h"

#include "protocol/BcP2p.h"
#include "protocol/BcShared.h"

#include <QRegularExpression>
#include <QTcpSocket>

namespace rl {

namespace {

class TcpLink final : public BcLink
{
public:
    QTcpSocket sock;

    qint64 write(const QByteArray &data) override { return sock.write(data); }
    bool flush() override { return sock.flush(); }
    bool waitForReadyRead(int msecs) override { return sock.waitForReadyRead(msecs); }
    QByteArray readAll() override { return sock.readAll(); }
    qint64 bytesAvailable() const override { return sock.bytesAvailable(); }
    bool isConnected() const override
    {
        return sock.state() == QAbstractSocket::ConnectedState;
    }
    QString errorString() const override { return sock.errorString(); }
    void disconnectFromHost() override { sock.disconnectFromHost(); }
};

} // namespace

bool BcLink::isUid(const QString &host)
{
    QString h = host.trimmed();
    if (h.startsWith(QLatin1String("uid:"), Qt::CaseInsensitive))
        return true;
    // 16 letters and digits, with both kinds present: no dots, so not an IPv4
    // address or a qualified host name, and too regular for a bare one.
    static const QRegularExpression re(QStringLiteral("^(?=.*[0-9])(?=.*[A-Za-z])[0-9A-Za-z]{16}$"));
    return re.match(h).hasMatch();
}

QString BcLink::uidOf(const QString &host)
{
    QString h = host.trimmed();
    if (h.startsWith(QLatin1String("uid:"), Qt::CaseInsensitive))
        h = h.mid(4).trimmed();
    return h.toUpper();
}

std::unique_ptr<BcLink> BcLink::open(const QString &host, int port, int timeoutMs,
                                     QString *error, const std::atomic<bool> *abort,
                                     bool shared)
{
    if (isUid(host))
        return shared ? BcShared::open(uidOf(host), qMax(timeoutMs, 20000), error, abort)
                      : BcP2p::connect(uidOf(host), qMax(timeoutMs, 20000), error, abort);

    auto link = std::make_unique<TcpLink>();
    link->sock.connectToHost(host, static_cast<quint16>(port));
    if (!link->sock.waitForConnected(timeoutMs)) {
        if (error)
            *error = link->sock.errorString();
        return nullptr;
    }
    return link;
}

} // namespace rl
