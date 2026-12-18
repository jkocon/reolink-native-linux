#pragma once

#include "protocol/BcLink.h"

#include <QHash>
#include <QString>

// Connection to a Reolink device by its UID, over UDP: Reolink's "P2P".
//
// Ported from neolink (AGPL-3.0: crates/core/src/bc_protocol/connection/
// discovery.rs and udpsource.rs). This file, and the rest of the P2P transport,
// put this fork under the AGPL-3.0.
//
// Finding the device. All of these run at once on one socket; the first to
// get a confirmation from the device wins:
//   local  - C2D_C broadcast on the LAN (ports 2015, 2018); the device with
//            that UID answers D2C_C_R.
//   P2P servers - C2M_Q to p2p*.reolink.com:9999 returns the UID's register
//            and relay servers; C2R_C to the register announces us and returns
//            the device's LAN (dev) and public (dmap) addresses and a session id.
//   remote - C2D_T straight to the device's LAN address.
//   map    - the device, told by the register, punches through to us (D2C_T);
//            we accept (C2D_A).
//   relay  - C2D_T to Reolink's relay, which forwards everything. Tried last,
//            as the video then goes through Reolink's servers.
// Then: Baichuan over Data packets, with an Ack every 10 ms, a heartbeat every
// second and resends of unacknowledged packets every 500 ms.
namespace rl::BcP2p {

std::unique_ptr<BcLink> connect(const QString &uid, int timeoutMs, QString *error,
                                const std::atomic<bool> *abort);

} // namespace rl::BcP2p
