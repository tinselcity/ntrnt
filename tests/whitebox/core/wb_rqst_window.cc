//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
#include "catch/catch.hpp"
#include "core/rqst_window.h"
#include "ntrnt/def.h"
//! ----------------------------------------------------------------------------
//! helpers
//! ----------------------------------------------------------------------------
static const uint64_t s_kb = 1024;
static const uint64_t s_mb = 1024 * 1024;
// blocks needed to hold N seconds of data at rate
static uint32_t blocks_for(uint64_t a_bps) {
  return (uint32_t)((a_bps * NTRNT_SESSION_RQST_WINDOW_S) /
                    NTRNT_TORRENT_BLOCK_SIZE);
}
//! ----------------------------------------------------------------------------
//! tests
//! ----------------------------------------------------------------------------
TEST_CASE("rqst_window sizing", "[rqst_window]") {
  ns_ntrnt::rqst_window l_w;
  const int64_t l_reqq = 2000;  // peer allows plenty
  SECTION("slow start: initial, +1 per block until rate known") {
    REQUIRE(l_w.target(l_reqq) == NTRNT_SESSION_RQST_INITIAL);
    for (int i = 0; i < 10; ++i) {
      l_w.on_block();
    }
    REQUIRE(l_w.target(l_reqq) == NTRNT_SESSION_RQST_INITIAL + 10);
    // zero samples (choked / idle) don't end slow start
    l_w.sample(0);
    REQUIRE_FALSE(l_w.get_rated());
    REQUIRE(l_w.target(l_reqq) == NTRNT_SESSION_RQST_INITIAL + 10);
  }
  SECTION("rate based: seconds of data at measured rate") {
    l_w.sample(1 * s_mb);
    REQUIRE(l_w.get_rated());
    REQUIRE(l_w.target(l_reqq) == blocks_for(1 * s_mb));
    REQUIRE(l_w.target(l_reqq) == 192);
  }
  SECTION("slow peer floored at minimum") {
    l_w.sample(20 * s_kb);
    REQUIRE(l_w.target(l_reqq) == NTRNT_SESSION_RQST_MIN);
  }
  SECTION("capped by peer reqq and our max") {
    l_w.sample(100 * s_mb);
    REQUIRE(l_w.target(l_reqq) == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    REQUIRE(l_w.target(250) == 250);
    // bogus/absent reqq -> our max
    REQUIRE(l_w.target(0) == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    REQUIRE(l_w.target(-1) == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    // tiny reqq wins over floor
    REQUIRE(l_w.target(2) == 2);
  }
  SECTION("fast to grow") {
    l_w.sample(100 * s_kb);
    l_w.sample(2 * s_mb);
    REQUIRE(l_w.target(l_reqq) == blocks_for(2 * s_mb));
  }
  SECTION("slow to shrink, decays to floor, no return to slow start") {
    l_w.sample(1 * s_mb);
    l_w.sample(0);
    // ema = 0.7 * 1MB
    REQUIRE(l_w.target(l_reqq) == 134);
    REQUIRE(l_w.target(l_reqq) < blocks_for(1 * s_mb));
    for (int i = 0; i < 50; ++i) {
      l_w.on_block();
      l_w.sample(0);
    }
    REQUIRE(l_w.get_rated());
    REQUIRE(l_w.target(l_reqq) == NTRNT_SESSION_RQST_MIN);
  }
  SECTION("reset returns to slow start") {
    l_w.sample(5 * s_mb);
    l_w.on_block();
    l_w.reset();
    REQUIRE_FALSE(l_w.get_rated());
    REQUIRE(l_w.target(l_reqq) == NTRNT_SESSION_RQST_INITIAL);
  }
}
