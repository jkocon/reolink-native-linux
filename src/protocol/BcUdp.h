#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>

// BcUdp: the UDP framing Reolink devices use for UID (P2P) connections.
//
// Ported from neolink (AGPL-3.0, crates/core/src/bcudp). This file, and the
// P2P transport built on it, put this fork under the AGPL-3.0; see
// LICENSE-AGPL and the README.
//
// Three packet kinds share the socket:
//   Discovery (magic 0x2a87cf3a): an XML message under <P2P>, XOR-encrypted with
//       a key offset by the packet's transmission id (tid), with a CRC.
//   Data (0x2a87cf10): a numbered slice of the Baichuan byte stream.
//   Ack (0x2a87cf20): the receiver's last in-order packet id plus a map of the
//       packets it holds past that point.
// A Baichuan message is the same byte stream as over TCP 9000, cut into Data
// packets of at most MTU - 20 bytes.
namespace rl::bcudp {

constexpr quint32 kMagicDisc = 0x2a87cf3a;
constexpr quint32 kMagicAck = 0x2a87cf20;
constexpr quint32 kMagicData = 0x2a87cf10;
constexpr int kMtu = 1350;
constexpr int kDataHeader = 20;

// Reflected CRC-32 (polynomial 0x04c11db7) with a zero initial value and no
// final xor: what the device puts on Discovery payloads.
quint32 crc(const QByteArray &data);

// XOR cipher of Discovery XML; encrypt and decrypt are the same operation.
QByteArray xmlCrypt(quint32 tid, const QByteArray &data);

struct Packet {
    enum class Kind { Invalid, Disc, Ack, Data };
    Kind kind = Kind::Invalid;

    // Disc
    quint32 tid = 0;
    QString msg;                    // element under <P2P>, e.g. "D2C_C_R"
    QHash<QString, QString> fields; // leaf values by path, e.g. "reg/ip"
    QByteArray xml;                 // decrypted XML, for logging

    // Ack and Data
    qint32 connectionId = 0;
    quint32 packetId = 0;

    // Ack
    quint32 groupId = 0;
    quint32 latency = 0;

    // Ack: received map; Data: the slice of the Baichuan stream
    QByteArray payload;

    QString field(const QString &path) const { return fields.value(path); }
    int intField(const QString &path, int fallback = 0) const;
};

// Parse one datagram. Returns Kind::Invalid for anything malformed (wrong
// magic, short read, bad CRC, undecodable XML).
Packet parse(const QByteArray &datagram);

// Encode a Discovery packet. `body` is the XML inside <P2P>.
QByteArray encodeDisc(quint32 tid, const QByteArray &body);
QByteArray encodeData(qint32 connectionId, quint32 packetId, const QByteArray &payload);
QByteArray encodeAck(qint32 connectionId, quint32 groupId, quint32 packetId, quint32 latency,
                     const QByteArray &receivedMap);

// Build the XML body of a message: <name><k1>v1</k1>…</name>. Values whose
// key contains '/' are nested one level ("cli/port" -> <cli><port>…</port></cli>),
// consecutive keys sharing a parent going into the same element.
QByteArray message(const QString &name, const QList<QPair<QString, QString>> &fields);

} // namespace rl::bcudp
