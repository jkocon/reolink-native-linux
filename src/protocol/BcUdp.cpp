// SPDX-License-Identifier: AGPL-3.0-or-later
// Ported from neolink (crates/core/src/bcudp), AGPL-3.0.
#include "BcUdp.h"

#include <QXmlStreamReader>
#include <QtEndian>

namespace rl::bcudp {

namespace {

constexpr quint32 kXmlKey[8] = {0x1f2d3c4b, 0x5a6c7f8d, 0x38172e4b, 0x8271635a,
                                0x863f1a2b, 0xa5c6f7d8, 0x8371e1b4, 0x17f2d3a5};

void putLE32(QByteArray &b, quint32 v)
{
    char c[4];
    qToLittleEndian(v, c);
    b.append(c, 4);
}

quint32 le32(const QByteArray &b, int at)
{
    return qFromLittleEndian<quint32>(b.constData() + at);
}

bool parseXml(const QByteArray &xml, QString *msg, QHash<QString, QString> *fields)
{
    QXmlStreamReader r(xml);
    QStringList path; // elements below the message element
    int depth = 0;    // 1 = <P2P>, 2 = message
    while (!r.atEnd()) {
        const auto t = r.readNext();
        if (t == QXmlStreamReader::StartElement) {
            ++depth;
            if (depth == 1) {
                if (r.name() != QLatin1String("P2P"))
                    return false;
            } else if (depth == 2) {
                *msg = r.name().toString();
            } else {
                path.append(r.name().toString());
            }
        } else if (t == QXmlStreamReader::Characters) {
            if (depth > 2 && !r.isWhitespace())
                (*fields)[path.join(QLatin1Char('/'))] = r.text().toString().trimmed();
        } else if (t == QXmlStreamReader::EndElement) {
            if (depth > 2)
                path.removeLast();
            --depth;
        }
    }
    return !r.hasError() && !msg->isEmpty();
}

} // namespace

quint32 crc(const QByteArray &data)
{
    static quint32 table[256];
    static const bool init = [] {
        for (quint32 i = 0; i < 256; ++i) {
            quint32 c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : c >> 1;
            table[i] = c;
        }
        return true;
    }();
    Q_UNUSED(init);
    quint32 c = 0;
    for (const char ch : data)
        c = table[(c ^ quint8(ch)) & 0xFF] ^ (c >> 8);
    return c;
}

QByteArray xmlCrypt(quint32 tid, const QByteArray &data)
{
    char key[32];
    for (int i = 0; i < 8; ++i)
        qToLittleEndian<quint32>(kXmlKey[i] + tid, key + 4 * i);
    QByteArray out(data);
    for (int i = 0; i < out.size(); ++i)
        out[i] = char(out[i] ^ key[i % 32]);
    return out;
}

int Packet::intField(const QString &path, int fallback) const
{
    bool ok = false;
    const int v = fields.value(path).toInt(&ok);
    return ok ? v : fallback;
}

Packet parse(const QByteArray &d)
{
    Packet p;
    if (d.size() < 20)
        return p;
    const quint32 magic = le32(d, 0);
    if (magic == kMagicDisc) {
        const quint32 size = le32(d, 4);
        if (le32(d, 8) != 1 || d.size() < 20 + qint64(size))
            return p;
        const quint32 tid = le32(d, 12);
        const quint32 checksum = le32(d, 16);
        const QByteArray enc = d.mid(20, int(size));
        if (crc(enc) != checksum)
            return p;
        p.xml = xmlCrypt(tid, enc);
        if (!parseXml(p.xml, &p.msg, &p.fields))
            return p;
        p.tid = tid;
        p.kind = Packet::Kind::Disc;
    } else if (magic == kMagicAck) {
        if (d.size() < 28)
            return p;
        p.connectionId = qint32(le32(d, 4));
        p.groupId = le32(d, 12);
        p.packetId = le32(d, 16);
        p.latency = le32(d, 20);
        const quint32 size = le32(d, 24);
        if (d.size() < 28 + qint64(size))
            return p;
        p.payload = d.mid(28, int(size));
        p.kind = Packet::Kind::Ack;
    } else if (magic == kMagicData) {
        p.connectionId = qint32(le32(d, 4));
        p.packetId = le32(d, 12);
        const quint32 size = le32(d, 16);
        if (d.size() < 20 + qint64(size))
            return p;
        p.payload = d.mid(20, int(size));
        p.kind = Packet::Kind::Data;
    }
    return p;
}

QByteArray encodeDisc(quint32 tid, const QByteArray &body)
{
    const QByteArray enc = xmlCrypt(tid, QByteArrayLiteral("<P2P>\n") + body + "</P2P>\n");
    QByteArray b;
    putLE32(b, kMagicDisc);
    putLE32(b, quint32(enc.size()));
    putLE32(b, 1);
    putLE32(b, tid);
    putLE32(b, crc(enc));
    b.append(enc);
    return b;
}

QByteArray encodeData(qint32 connectionId, quint32 packetId, const QByteArray &payload)
{
    QByteArray b;
    putLE32(b, kMagicData);
    putLE32(b, quint32(connectionId));
    putLE32(b, 0);
    putLE32(b, packetId);
    putLE32(b, quint32(payload.size()));
    b.append(payload);
    return b;
}

QByteArray encodeAck(qint32 connectionId, quint32 groupId, quint32 packetId, quint32 latency,
                     const QByteArray &receivedMap)
{
    QByteArray b;
    putLE32(b, kMagicAck);
    putLE32(b, quint32(connectionId));
    putLE32(b, 0);
    putLE32(b, groupId);
    putLE32(b, packetId);
    putLE32(b, latency);
    putLE32(b, quint32(receivedMap.size()));
    b.append(receivedMap);
    return b;
}

QByteArray message(const QString &name, const QList<QPair<QString, QString>> &fields)
{
    QByteArray out = "<" + name.toUtf8() + ">\n";
    QString open; // currently open parent element
    for (const auto &f : fields) {
        const int slash = f.first.indexOf(QLatin1Char('/'));
        const QString parent = slash > 0 ? f.first.left(slash) : QString();
        const QString leaf = slash > 0 ? f.first.mid(slash + 1) : f.first;
        if (parent != open) {
            if (!open.isEmpty())
                out += "</" + open.toUtf8() + ">\n";
            if (!parent.isEmpty())
                out += "<" + parent.toUtf8() + ">\n";
            open = parent;
        }
        out += "<" + leaf.toUtf8() + ">" + f.second.toHtmlEscaped().toUtf8() + "</"
               + leaf.toUtf8() + ">\n";
    }
    if (!open.isEmpty())
        out += "</" + open.toUtf8() + ">\n";
    out += "</" + name.toUtf8() + ">\n";
    return out;
}

} // namespace rl::bcudp
