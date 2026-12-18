#pragma once

#include "protocol/BcLink.h"

// One Baichuan session per UID, shared by every client of that device.
//
// A device reached over P2P (an NVR through Reolink's relay) accepts only a
// handful of remote sessions, and each costs seconds to set up. The official
// app runs all its streams and requests over one session; so does this.
//
// Each client still talks plain Baichuan to its own BcLink, as over TCP. The
// shared session underneath:
//   - logs in once: the first client's hello and login go to the device, later
//     clients get the same replies (the same nonce, so the same AES key) as
//     long as their login carries the same credentials;
//   - gives each client's message numbers (header bytes 14-15) a session-wide
//     number on the way out and restores them on the way back, so replies and
//     media reach the client that asked;
//   - hands unsolicited messages (pushes) to every client, and replays the
//     latest of each to a client that joins later;
//   - stops a client's live previews (cmd 4) when it disconnects;
//   - lingers 30 s after the last client leaves, then closes.
namespace rl::BcShared {

std::unique_ptr<BcLink> open(const QString &uid, int timeoutMs, QString *error,
                             const std::atomic<bool> *abort);

} // namespace rl::BcShared
