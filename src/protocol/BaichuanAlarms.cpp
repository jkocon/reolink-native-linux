// SPDX-License-Identifier: AGPL-3.0-or-later
#include "BaichuanAlarms.h"

#include "core/Log.h"

#include <QElapsedTimer>
#include <QXmlStreamReader>

#include <thread>

namespace rl {

QVector<BaichuanAlarms::Event> BaichuanAlarms::parse(const QByteArray &xml)
{
    QVector<Event> out;
    QXmlStreamReader r(xml);
    Event ev;
    bool inEvent = false;
    QString leaf;
    while (!r.atEnd()) {
        const auto t = r.readNext();
        if (t == QXmlStreamReader::StartElement) {
            leaf = r.name().toString();
            if (leaf == QLatin1String("AlarmEvent")) {
                ev = Event{};
                inEvent = true;
            }
        } else if (t == QXmlStreamReader::Characters && inEvent && !r.isWhitespace()) {
            const QString v = r.text().toString().trimmed();
            if (leaf == QLatin1String("channelId")) {
                ev.channel = v.toInt();
            } else if (leaf == QLatin1String("status")) {
                // "MD" (motion), "none"; some firmware lists several, comma-separated.
                ev.motion = v.split(QLatin1Char(',')).contains(QLatin1String("MD"),
                                                              Qt::CaseInsensitive);
            } else if (leaf == QLatin1String("AItype")) {
                for (const QString &a : v.split(QLatin1Char(','))) {
                    const QString k = a.trimmed().toLower();
                    if (k == QLatin1String("people") || k == QLatin1String("person")
                        || k == QLatin1String("face"))
                        ev.person = true;
                    else if (k == QLatin1String("vehicle"))
                        ev.vehicle = true;
                    else if (k == QLatin1String("dog_cat") || k == QLatin1String("pet")
                             || k == QLatin1String("animal"))
                        ev.pet = true;
                }
            }
        } else if (t == QXmlStreamReader::EndElement) {
            if (r.name() == QLatin1String("AlarmEvent") && inEvent) {
                out.append(ev);
                inEvent = false;
            }
            leaf.clear();
        }
    }
    return out;
}

struct BaichuanAlarms::State {
    BaichuanControl::Params params;
    std::function<void(const QVector<Event> &)> onEvents;
    std::atomic<bool> stop{false};
    std::mutex deliver; // held while onEvents runs; the destructor waits on it
};

BaichuanAlarms::BaichuanAlarms(BaichuanControl::Params params,
                               std::function<void(const QVector<Event> &)> onEvents)
    : m_state(std::make_shared<State>())
{
    m_state->params = std::move(params);
    m_state->onEvents = std::move(onEvents);
    std::thread(&BaichuanAlarms::run, m_state).detach();
}

BaichuanAlarms::~BaichuanAlarms()
{
    m_state->stop.store(true);
    std::lock_guard<std::mutex> lock(m_state->deliver); // let a delivery finish
}

void BaichuanAlarms::run(std::shared_ptr<State> st)
{
    const BaichuanControl::Params &m_params = st->params;
    std::atomic<bool> &m_stop = st->stop;
    int backoffSecs = 5;
    auto sleepFor = [&m_stop](int secs) {
        for (int i = 0; i < secs * 10 && !m_stop.load(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    };
    while (!m_stop.load()) {
        BaichuanControl bc(m_params);
        if (!bc.open()) {
            // Never hammer a refused login: the device locks the account.
            if (bc.lastFailure() == BaichuanControl::FailureKind::Auth
                || bc.lastFailure() == BaichuanControl::FailureKind::Locked) {
                qCWarning(lcProto) << m_params.host << "alarms: login refused, giving up";
                return;
            }
            sleepFor(backoffSecs);
            backoffSecs = qMin(backoffSecs * 2, 120);
            continue;
        }
        quint16 status = 0;
        bc.transact(31, -1, QByteArray(), &status);
        if (status != 200) {
            // Some cameras only take the request on their channel.
            bc.transact(31, 0, QByteArray(), &status);
        }
        qCInfo(lcProto) << m_params.host << "alarms: subscribed, status" << status;
        if (status != 200) {
            bc.close();
            sleepFor(backoffSecs);
            backoffSecs = qMin(backoffSecs * 2, 120);
            continue;
        }
        backoffSecs = 5;
        QElapsedTimer alive;
        alive.start();
        while (!m_stop.load() && bc.isOpen()) {
            const QByteArray xml = bc.waitForPush(33, 1000);
            if (xml.isEmpty()) {
                // A ping now and then, so a dead session is noticed.
                if (alive.hasExpired(30000)) {
                    quint16 ping = 0;
                    bc.transact(93, -1, QByteArray(), &ping);
                    if (ping == 0)
                        break;
                    alive.restart();
                }
                continue;
            }
            alive.restart();
            const QVector<Event> events = parse(xml);
            qCDebug(lcProto) << m_params.host << "alarms:" << events.size() << "event(s)";
            if (!events.isEmpty()) {
                std::lock_guard<std::mutex> lock(st->deliver);
                if (!m_stop.load())
                    st->onEvents(events);
            }
        }
        bc.close();
        if (!m_stop.load()) {
            qCInfo(lcProto) << m_params.host << "alarms: connection lost, reconnecting";
            sleepFor(backoffSecs);
        }
    }
}

} // namespace rl
