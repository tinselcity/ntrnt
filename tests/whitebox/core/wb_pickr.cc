//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <memory>
#include <set>
#include <string>
#include <vector>
#include "catch/catch.hpp"
#include "core/info_pickr.h"
#include "core/peer.h"
#include "core/pickr.h"
#include "core/session.h"
#include "ntrnt/def.h"
#include "support/nbq.h"
#include "support/net_util.h"
//! ----------------------------------------------------------------------------
//! whitebox access (friend of pickr and peer)
//! ----------------------------------------------------------------------------
namespace ns_ntrnt {
struct pickr_test_access {
  static int32_t get_block_rqsts(pickr& a_pickr, block_rqst_vec_t& ao_vec,
                                 peer& a_peer) {
    return a_pickr.get_block_rqsts(ao_vec, a_peer,
                                   a_peer.get_btp_pieces_have());
  }
  static size_t num_rqsts(pickr& a_pickr) {
    return a_pickr.m_block_rqst_map.size();
  }
  static void set_reqq(peer& a_peer, int64_t a_reqq) {
    a_peer.m_ltep_reqq = a_reqq;
  }
  static size_t& inflight(peer& a_peer) {
    return a_peer.m_num_block_rqst_inflight;
  }
  static rqst_window& window(peer& a_peer) { return a_peer.m_rqst_window; }
  // requests on record for peer
  static size_t num_rqsts(pickr& a_pickr, peer& a_peer) {
    size_t l_n = 0;
    for (auto&& i_br : a_pickr.m_block_rqst_map) {
      if (i_br.second.m_ctx == (void*)&a_peer) {
        ++l_n;
      }
    }
    return l_n;
  }
  // make every outstanding request look 2 minutes old, then expire
  static void expire_all(pickr& a_pickr) {
    for (auto&& i_br : a_pickr.m_block_rqst_map) {
      i_br.second.m_time_ms = 0;
    }
    block_rqst_vec_t l_v;
    a_pickr.rm_expired(l_v);
  }
  static void set_unchoked(peer& a_peer) {
    a_peer.m_btp_peer_choking = false;
    a_peer.m_btp_am_interested = true;
  }
};
}  // namespace ns_ntrnt
using ns_ntrnt::pickr_test_access;
//! ----------------------------------------------------------------------------
//! harness
//! ----------------------------------------------------------------------------
namespace {
// 128 pieces x 256 KiB == 16 blocks/piece, 2048 blocks total
const size_t s_num_pieces = 128;
const size_t s_piece_len = 256 * 1024;
const size_t s_num_blocks =
    s_num_pieces * (s_piece_len / NTRNT_TORRENT_BLOCK_SIZE);
std::string bstr(const std::string& a_s) {
  return std::to_string(a_s.size()) + ":" + a_s;
}
// bencoded single file info dict (piece hashes are junk -nothing on disk)
std::string make_info(void) {
  std::string l_pieces(20 * s_num_pieces, '\xAB');
  return "d6:lengthi" + std::to_string(s_num_pieces * s_piece_len) + "e" +
         "4:name" + bstr("wb_pickr.bin") + "12:piece lengthi" +
         std::to_string(s_piece_len) + "e" + "6:pieces" + bstr(l_pieces) + "e";
}
struct fixture {
  std::string m_old_cwd;
  std::string m_dir;
  std::unique_ptr<ns_ntrnt::session> m_ses;
  std::vector<std::unique_ptr<ns_ntrnt::peer>> m_peers;
  fixture() : m_old_cwd(), m_dir(), m_ses(), m_peers() {
    // stub creates files relative to cwd -use scratch dir
    char l_cwd[4096];
    REQUIRE(getcwd(l_cwd, sizeof(l_cwd)) != nullptr);
    m_old_cwd = l_cwd;
    char l_tmpl[] = "/tmp/wb_pickr_XXXXXX";
    REQUIRE(mkdtemp(l_tmpl) != nullptr);
    m_dir = l_tmpl;
    REQUIRE(chdir(m_dir.c_str()) == 0);
    m_ses.reset(new ns_ntrnt::session());
    std::string l_info = make_info();
    REQUIRE(m_ses->get_info_pickr().parse_info(l_info.data(), l_info.size()) ==
            NTRNT_STATUS_OK);
    REQUIRE(m_ses->get_pickr().get_pieces().get_size() == s_num_pieces);
  }
  ~fixture() {
    // peers before session (peer dtor calls into pickr)
    m_peers.clear();
    m_ses.reset();
    int l_s = chdir(m_old_cwd.c_str());
    (void)l_s;
    std::string l_f = m_dir + "/wb_pickr.bin";
    unlink(l_f.c_str());
    rmdir(m_dir.c_str());
  }
  ns_ntrnt::pickr& pkr() { return m_ses->get_pickr(); }
  // connected, unchoked peer that has every piece
  ns_ntrnt::peer& add_peer(int64_t a_reqq = 2000) {
    std::string l_addr =
        "23.0.0." + std::to_string(m_peers.size() + 1) + ":6881";
    sockaddr_storage l_sas;
    REQUIRE(ns_ntrnt::str_to_sas(l_addr, l_sas) == NTRNT_STATUS_OK);
    m_peers.emplace_back(new ns_ntrnt::peer(ns_ntrnt::NTRNT_PEER_FROM_TRACKER,
                                            *m_ses, m_ses->get_peer_mgr(),
                                            l_sas));
    ns_ntrnt::peer& l_p = *m_peers.back();
    l_p.set_state(ns_ntrnt::peer::STATE_CONNECTED);
    ns_ntrnt::btfield& l_have = l_p.get_btp_pieces_have();
    l_have.set_size(s_num_pieces);
    for (size_t i = 0; i < s_num_pieces; ++i) {
      l_have.set(i, true);
    }
    pickr_test_access::set_reqq(l_p, a_reqq);
    return l_p;
  }
  // deliver block (data is junk -never completes a piece in these tests)
  void deliver(ns_ntrnt::peer& a_p, const ns_ntrnt::block_rqst_t& a_br) {
    std::string l_data(a_br.m_len, '\x5A');
    ns_ntrnt::nbq l_q(4096);
    l_q.write(l_data.data(), l_data.size());
    REQUIRE(pkr().recv_piece(&a_p, l_q, a_br.m_idx, a_br.m_off, a_br.m_len) ==
            NTRNT_STATUS_OK);
  }
  // invariant: inflight count == requests on record for peer
  void check_count(ns_ntrnt::peer& a_p) {
    INFO("inflight: " << pickr_test_access::inflight(a_p) << " on record: "
                      << pickr_test_access::num_rqsts(pkr(), a_p));
    REQUIRE(pickr_test_access::inflight(a_p) ==
            pickr_test_access::num_rqsts(pkr(), a_p));
  }
  ns_ntrnt::block_rqst_vec_t request_v(ns_ntrnt::peer& a_p) {
    ns_ntrnt::block_rqst_vec_t l_v;
    REQUIRE(pickr_test_access::get_block_rqsts(pkr(), l_v, a_p) ==
            NTRNT_STATUS_OK);
    return l_v;
  }
  size_t request(ns_ntrnt::peer& a_p) {
    ns_ntrnt::block_rqst_vec_t l_v;
    REQUIRE(pickr_test_access::get_block_rqsts(pkr(), l_v, a_p) ==
            NTRNT_STATUS_OK);
    return l_v.size();
  }
};
const uint64_t s_kb = 1024;
const uint64_t s_mb = 1024 * 1024;
}  // namespace
//! ----------------------------------------------------------------------------
//! tests
//! ----------------------------------------------------------------------------
TEST_CASE("pickr request pipeline sizing", "[pickr]") {
  SECTION("new peer gets slow start initial window") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    REQUIRE(f.request(l_p) == NTRNT_SESSION_RQST_INITIAL);
    REQUIRE(pickr_test_access::inflight(l_p) == NTRNT_SESSION_RQST_INITIAL);
    // nothing more until blocks arrive
    REQUIRE(f.request(l_p) == 0);
  }
  SECTION("slow peer only holds a few blocks") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    pickr_test_access::window(l_p).sample(20 * s_kb);
    REQUIRE(f.request(l_p) == NTRNT_SESSION_RQST_MIN);
  }
  SECTION("fast peer gets deep pipeline, capped by max and reqq") {
    fixture f;
    ns_ntrnt::peer& l_med = f.add_peer();
    pickr_test_access::window(l_med).sample(1 * s_mb);
    REQUIRE(f.request(l_med) == 192);
    ns_ntrnt::peer& l_fast = f.add_peer();
    pickr_test_access::window(l_fast).sample(50 * s_mb);
    REQUIRE(f.request(l_fast) == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    ns_ntrnt::peer& l_capped = f.add_peer(250);
    pickr_test_access::window(l_capped).sample(50 * s_mb);
    REQUIRE(f.request(l_capped) == 250);
  }
  SECTION("tops up to target, not beyond") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    pickr_test_access::window(l_p).sample(1 * s_mb);
    REQUIRE(f.request(l_p) == 192);
    // 42 blocks delivered
    pickr_test_access::inflight(l_p) -= 42;
    REQUIRE(f.request(l_p) == 42);
  }
  SECTION("peer lowering reqq below inflight requests nothing (no wrap)") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    pickr_test_access::window(l_p).sample(50 * s_mb);
    REQUIRE(f.request(l_p) == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    pickr_test_access::set_reqq(l_p, 100);
    REQUIRE(f.request(l_p) == 0);
    REQUIRE(f.pkr().get_stat_num_blocks_rqstd() == 0);  // stat untouched here
    REQUIRE(pickr_test_access::num_rqsts(f.pkr()) ==
            NTRNT_SESSION_PEER_MAX_INFLIGHT);
  }
  SECTION("slow and fast peers split blocks without overlap") {
    fixture f;
    ns_ntrnt::peer& l_slow = f.add_peer();
    pickr_test_access::window(l_slow).sample(10 * s_kb);
    ns_ntrnt::peer& l_fast = f.add_peer();
    pickr_test_access::window(l_fast).sample(2 * s_mb);
    size_t l_total = 0;
    std::set<uint64_t> l_keys;
    for (auto l_pp : {&l_slow, &l_fast, &l_slow}) {
      ns_ntrnt::block_rqst_vec_t l_v;
      REQUIRE(pickr_test_access::get_block_rqsts(f.pkr(), l_v, *l_pp) ==
              NTRNT_STATUS_OK);
      for (auto&& i_b : l_v) {
        l_keys.insert(((uint64_t)i_b.m_idx << 32) | i_b.m_off);
      }
      l_total += l_v.size();
    }
    REQUIRE(pickr_test_access::inflight(l_slow) == NTRNT_SESSION_RQST_MIN);
    REQUIRE(pickr_test_access::inflight(l_fast) == 384);
    REQUIRE(l_total == NTRNT_SESSION_RQST_MIN + 384);
    REQUIRE(l_keys.size() == l_total);
    REQUIRE(pickr_test_access::num_rqsts(f.pkr()) == l_total);
  }
  SECTION("never requests more than remaining blocks") {
    fixture f;
    size_t l_total = 0;
    for (int i = 0; i < 8; ++i) {
      ns_ntrnt::peer& l_p = f.add_peer();
      pickr_test_access::window(l_p).sample(50 * s_mb);
      l_total += f.request(l_p);
    }
    REQUIRE(l_total == s_num_blocks);
  }
}
TEST_CASE("pickr inflight accounting", "[pickr]") {
  SECTION("normal delivery keeps count in step") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    pickr_test_access::set_unchoked(l_p);
    ns_ntrnt::block_rqst_vec_t l_v = f.request_v(l_p);
    REQUIRE(l_v.size() == NTRNT_SESSION_RQST_INITIAL);
    f.check_count(l_p);
    f.deliver(l_p, l_v[0]);
    f.check_count(l_p);
    f.deliver(l_p, l_v[1]);
    f.check_count(l_p);
  }
  SECTION("late block after expiry is not counted twice") {
    fixture f;
    ns_ntrnt::peer& l_a = f.add_peer();
    pickr_test_access::set_unchoked(l_a);
    ns_ntrnt::block_rqst_vec_t l_old = f.request_v(l_a);
    REQUIRE(l_old.size() == NTRNT_SESSION_RQST_INITIAL);
    // all of a's requests time out
    pickr_test_access::expire_all(f.pkr());
    REQUIRE(pickr_test_access::inflight(l_a) == 0);
    f.check_count(l_a);
    // a gets a fresh batch
    REQUIRE(f.request(l_a) == NTRNT_SESSION_RQST_INITIAL);
    f.check_count(l_a);
    // ...then a block from the expired batch arrives late
    f.deliver(l_a, l_old[0]);
    f.check_count(l_a);
  }
  SECTION("blocks sent after choke are not counted") {
    fixture f;
    ns_ntrnt::peer& l_a = f.add_peer();
    pickr_test_access::set_unchoked(l_a);
    ns_ntrnt::block_rqst_vec_t l_old = f.request_v(l_a);
    // choke clears a's requests
    ns_ntrnt::block_rqst_vec_t l_rm;
    REQUIRE(f.pkr().rm_ctx(&l_a, l_rm) == NTRNT_STATUS_OK);
    REQUIRE(l_rm.size() == l_old.size());
    REQUIRE(pickr_test_access::inflight(l_a) == 0);
    // unchoke, new requests
    REQUIRE(f.request(l_a) == NTRNT_SESSION_RQST_INITIAL);
    // peer sends pre-choke blocks anyway
    for (size_t i = 0; i < 4; ++i) {
      f.deliver(l_a, l_old[i]);
      f.check_count(l_a);
    }
  }
  SECTION("block requested from b but delivered by a doesn't touch a") {
    fixture f;
    ns_ntrnt::peer& l_a = f.add_peer();
    ns_ntrnt::peer& l_b = f.add_peer();
    pickr_test_access::set_unchoked(l_a);
    pickr_test_access::set_unchoked(l_b);
    ns_ntrnt::block_rqst_vec_t l_va = f.request_v(l_a);
    pickr_test_access::expire_all(f.pkr());
    // b now holds blocks a used to have
    REQUIRE(f.request(l_b) == NTRNT_SESSION_RQST_INITIAL);
    REQUIRE(f.request(l_a) == NTRNT_SESSION_RQST_INITIAL);
    f.deliver(l_a, l_va[0]);
    f.check_count(l_a);
    f.check_count(l_b);
  }
}
