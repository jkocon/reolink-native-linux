#pragma once

#include "protocol/BaichuanControl.h"

#include <QByteArray>
#include <QVector>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>

// Motion and AI alarms pushed by a device over Baichuan: subscribe with cmd 31,
// then the device sends cmd 33 (AlarmEventList) whenever a channel's state
// changes. The native counterpart of polling HTTP GetMdState/GetAiState, and
// the only source of events for a device without HTTP (Baichuan-only, or
// reached by UID).
//
// Message ids and the AlarmEvent shape as documented by neolink (AGPL-3.0,
// crates/core/src/bc_protocol/motion.rs), part of this AGPL fork.
namespace rl {

class BaichuanAlarms
{
public:
    struct Event {
        int channel = 0;
        bool motion = false;
        bool person = false;
        bool vehicle = false;
        bool pet = false;
    };

    // Parse an AlarmEventList (one entry per channel that changed).
    static QVector<Event> parse(const QByteArray &xml);

    // Listen on a worker thread until destroyed, reconnecting after failures
    // (with backoff). `onEvents` runs on the worker thread, never after the
    // destructor returned. The thread is detached: a connect in progress (up to
    // ~20 s by UID) must not hold up whoever destroys this.
    BaichuanAlarms(BaichuanControl::Params params,
                   std::function<void(const QVector<Event> &)> onEvents);
    ~BaichuanAlarms();

private:
    struct State;
    static void run(std::shared_ptr<State> st);
    std::shared_ptr<State> m_state;
};

} // namespace rl
