#pragma once

#include <QByteArray>
#include <QString>

#include <atomic>
#include <memory>

// The byte stream a Baichuan session runs over: TCP port 9000 to an address,
// or a UDP P2P connection to a device found by its UID (BcP2p).
//
// The methods mirror the blocking QTcpSocket calls the Baichuan code already
// used, so the protocol layer is the same over either transport.
namespace rl {

class BcLink
{
public:
    virtual ~BcLink() = default;

    virtual qint64 write(const QByteArray &data) = 0;
    virtual bool flush() = 0;
    // Wait up to msecs for bytes to read. Returns false at once when the
    // connection is gone (like QTcpSocket).
    virtual bool waitForReadyRead(int msecs) = 0;
    virtual QByteArray readAll() = 0;
    virtual qint64 bytesAvailable() const = 0;
    virtual bool isConnected() const = 0;
    virtual QString errorString() const = 0;
    virtual void disconnectFromHost() = 0;

    // A Reolink UID (e.g. 95270000YGAKNWKJ), optionally written "uid:…",
    // rather than an IP address or host name.
    static bool isUid(const QString &host);
    // The bare upper-case UID of such a host string.
    static QString uidOf(const QString &host);

    // Connect to host:port over TCP, or, when host is a UID, find the device
    // through LAN broadcast and Reolink's P2P servers and connect over UDP
    // (port is then unused). Blocks up to timeoutMs (a UID gets at least 20 s,
    // as P2P setup takes several round trips). `abort`, when set, cuts the
    // wait short. Returns null on failure, with the reason in *error.
    //
    // With `shared` (the default), every client of one UID runs over a single
    // Baichuan session (BcShared): a P2P device allows only a few. Pass false
    // for a stream that can't be stopped on a shared session (recorded
    // playback); it then gets a P2P connection of its own.
    static std::unique_ptr<BcLink> open(const QString &host, int port, int timeoutMs,
                                        QString *error = nullptr,
                                        const std::atomic<bool> *abort = nullptr,
                                        bool shared = true);
};

} // namespace rl
