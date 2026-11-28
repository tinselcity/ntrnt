#ifndef _NTRNT_RQST_WINDOW_H
#define _NTRNT_RQST_WINDOW_H
//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
#include <stdint.h>
#include <algorithm>
#include "ntrnt/def.h"
namespace ns_ntrnt {
//! ----------------------------------------------------------------------------
//! \class rqst_window
//! \details: sizes a peer's block request pipeline from its measured download
//!           rate, so slow peers only hold a few blocks and fast peers get a
//!           deep pipeline.
//!
//!           - before any rate is measured ("slow start"):
//!               initial + blocks received so far
//!           - after:
//!               max(smoothed, last) rate * window seconds / block size
//!             fast to grow (last sample), slow to shrink (smoothed).
//!           - always clamped to [min, min(peer reqq, max inflight)]
//! ----------------------------------------------------------------------------
class rqst_window {
 public:
  rqst_window(void)
      : m_ema_bps(0.0), m_last_bps(0), m_blocks_recvd(0), m_rated(false) {}
  // -------------------------------------------------
  // forget everything (peer reconnect)
  // -------------------------------------------------
  void reset(void) {
    m_ema_bps = 0.0;
    m_last_bps = 0;
    m_blocks_recvd = 0;
    m_rated = false;
  }
  // -------------------------------------------------
  // block received from peer
  // -------------------------------------------------
  void on_block(void) { ++m_blocks_recvd; }
  // -------------------------------------------------
  // periodic rate sample (bytes/s)
  // -------------------------------------------------
  void sample(uint64_t a_bps) {
    m_last_bps = a_bps;
    if (!m_rated) {
      // first real sample seeds the average
      if (a_bps == 0) {
        return;
      }
      m_ema_bps = (double)a_bps;
      m_rated = true;
      return;
    }
    m_ema_bps += NTRNT_SESSION_RQST_RATE_ALPHA * ((double)a_bps - m_ema_bps);
  }
  // -------------------------------------------------
  // max number of blocks to have inflight to peer
  // -------------------------------------------------
  uint32_t target(int64_t a_peer_reqq) const {
    // cap: what the peer said it can queue, bounded by our own max
    uint64_t l_cap = NTRNT_SESSION_PEER_MAX_INFLIGHT;
    if ((a_peer_reqq > 0) && ((uint64_t)a_peer_reqq < l_cap)) {
      l_cap = (uint64_t)a_peer_reqq;
    }
    uint64_t l_t;
    if (!m_rated) {
      l_t = NTRNT_SESSION_RQST_INITIAL + m_blocks_recvd;
    } else {
      double l_bps = std::max(m_ema_bps, (double)m_last_bps);
      l_t = (uint64_t)((l_bps * NTRNT_SESSION_RQST_WINDOW_S) /
                       (double)NTRNT_TORRENT_BLOCK_SIZE);
    }
    l_t = std::max<uint64_t>(l_t, NTRNT_SESSION_RQST_MIN);
    l_t = std::min<uint64_t>(l_t, l_cap);
    return (uint32_t)l_t;
  }
  // -------------------------------------------------
  // accessors
  // -------------------------------------------------
  double get_ema_bps(void) const { return m_ema_bps; }
  bool get_rated(void) const { return m_rated; }
  uint64_t get_blocks_recvd(void) const { return m_blocks_recvd; }

 private:
  double m_ema_bps;
  uint64_t m_last_bps;
  uint64_t m_blocks_recvd;
  bool m_rated;
};
}  // namespace ns_ntrnt
#endif
