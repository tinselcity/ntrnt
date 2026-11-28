//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <map>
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
#include "support/sha1.h"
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
  // distinct blocks with at least one request
  static size_t num_blocks_rqstd(pickr& a_pickr) {
    return a_pickr.m_block_rqst_map.size();
  }
  // total requests (endgame counts a block more than once)
  static size_t num_rqsts(pickr& a_pickr) {
    size_t l_n = 0;
    for (auto&& i_br : a_pickr.m_block_rqst_map) {
      l_n += i_br.second.size();
    }
    return l_n;
  }
  // requests on record for peer
  static size_t num_rqsts(pickr& a_pickr, peer& a_peer) {
    size_t l_n = 0;
    for (auto&& i_br : a_pickr.m_block_rqst_map) {
      for (auto&& i_r : i_br.second) {
        if (i_r.m_ctx == (void*)&a_peer) {
          ++l_n;
        }
      }
    }
    return l_n;
  }
  // requesters per block, keyed by pickr key
  static std::map<uint64_t, std::vector<void*>> rqstrs(pickr& a_pickr) {
    std::map<uint64_t, std::vector<void*>> l_m;
    for (auto&& i_br : a_pickr.m_block_rqst_map) {
      for (auto&& i_r : i_br.second) {
        l_m[i_br.first].push_back(i_r.m_ctx);
      }
    }
    return l_m;
  }
  // a peer's outstanding requests
  static block_rqst_vec_t rqsts_for(pickr& a_pickr, peer& a_peer) {
    block_rqst_vec_t l_v;
    for (auto&& i_br : a_pickr.m_block_rqst_map) {
      for (auto&& i_r : i_br.second) {
        if (i_r.m_ctx == (void*)&a_peer) {
          l_v.push_back(i_r);
        }
      }
    }
    return l_v;
  }
  // set age of a peer's requests (all peers if null)
  static void set_rqst_time(pickr& a_pickr, peer* a_peer, uint64_t a_ms) {
    for (auto&& i_br : a_pickr.m_block_rqst_map) {
      for (auto&& i_r : i_br.second) {
        if (!a_peer || (i_r.m_ctx == (void*)a_peer)) {
          i_r.m_time_ms = a_ms;
        }
      }
    }
  }
  // make every outstanding request look ancient, then expire
  static void expire_all(pickr& a_pickr) {
    set_rqst_time(a_pickr, nullptr, 0);
    block_rqst_vec_t l_v;
    a_pickr.rm_expired(l_v);
  }
  static bool in_endgame(pickr& a_pickr) { return a_pickr.in_endgame(); }
  static void set_reqq(peer& a_peer, int64_t a_reqq) {
    a_peer.m_ltep_reqq = a_reqq;
  }
  static size_t& inflight(peer& a_peer) {
    return a_peer.m_num_block_rqst_inflight;
  }
  static rqst_window& window(peer& a_peer) { return a_peer.m_rqst_window; }
  static void set_unchoked(peer& a_peer) {
    a_peer.m_btp_peer_choking = false;
    a_peer.m_btp_am_interested = true;
  }
  // drain peer's outgoing queue
  static std::string take_out_q(peer& a_peer) {
    std::string l_s(a_peer.m_out_q.read_avail(), '\0');
    a_peer.m_out_q.read(&l_s[0], l_s.size());
    return l_s;
  }
};
}  // namespace ns_ntrnt
using ns_ntrnt::pickr_test_access;
//! ----------------------------------------------------------------------------
//! harness
//! ----------------------------------------------------------------------------
namespace {
// 127 full pieces of 256 KiB (16 blocks) + short last piece of 100000
// bytes (6 full blocks + one 1696 byte block) == 2039 blocks
const size_t s_num_pieces = 128;
const size_t s_piece_len = 256 * 1024;
const size_t s_last_piece_len = 100000;
const size_t s_total_len = (s_num_pieces - 1) * s_piece_len + s_last_piece_len;
const size_t s_blocks_per_piece = s_piece_len / NTRNT_TORRENT_BLOCK_SIZE;
const size_t s_last_piece_blocks = 7;
const uint32_t s_last_block_len = s_last_piece_len % NTRNT_TORRENT_BLOCK_SIZE;
const size_t s_num_blocks =
    (s_num_pieces - 1) * s_blocks_per_piece + s_last_piece_blocks;
const uint64_t s_kb = 1024;
const uint64_t s_mb = 1024 * 1024;
std::string bstr(const std::string& a_s) {
  return std::to_string(a_s.size()) + ":" + a_s;
}
size_t piece_len(size_t a_idx) {
  return (a_idx == s_num_pieces - 1) ? s_last_piece_len : s_piece_len;
}
// piece content is one repeated byte per piece
char piece_byte(size_t a_idx) {
  return (char)(a_idx + 1);
}
// bencoded single file info dict w/ real piece hashes
std::string make_info(void) {
  std::string l_pieces;
  for (size_t i = 0; i < s_num_pieces; ++i) {
    std::string l_data(piece_len(i), piece_byte(i));
    ns_ntrnt::sha1 l_h;
    l_h.update((const uint8_t*)l_data.data(), l_data.size());
    l_pieces.append((const char*)l_h.get_hash(), 20);
  }
  return "d6:lengthi" + std::to_string(s_total_len) + "e" + "4:name" +
         bstr("wb_pickr.bin") + "12:piece lengthi" +
         std::to_string(s_piece_len) + "e" + "6:pieces" + bstr(l_pieces) + "e";
}
uint64_t key(uint32_t a_idx, uint32_t a_off) {
  return ((uint64_t)a_idx << 32) | (a_off / NTRNT_TORRENT_BLOCK_SIZE);
}
// wire format of a cancel message
std::string cancel_msg(const ns_ntrnt::block_rqst_t& a_br) {
  std::string l_m;
  uint32_t l_v[4] = {htonl(13), htonl(a_br.m_idx), htonl(a_br.m_off),
                     htonl(a_br.m_len)};
  l_m.append((const char*)&l_v[0], 4);
  l_m.push_back((char)8);
  l_m.append((const char*)&l_v[1], 12);
  return l_m;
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
    REQUIRE(pkr().get_pieces().get_size() == s_num_pieces);
    REQUIRE(pkr().get_blocks_missing() == s_num_blocks);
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
  // connected peer that has every piece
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
  // fast peer: big allowance, unchoked
  ns_ntrnt::peer& add_fast_peer(void) {
    ns_ntrnt::peer& l_p = add_peer();
    pickr_test_access::window(l_p).sample(50 * s_mb);
    pickr_test_access::set_unchoked(l_p);
    return l_p;
  }
  int32_t deliver_raw(ns_ntrnt::peer& a_p, uint32_t a_idx, uint32_t a_off,
                      uint32_t a_len, char a_byte) {
    std::string l_data(a_len, a_byte);
    ns_ntrnt::nbq l_q(4096);
    l_q.write(l_data.data(), l_data.size());
    return pkr().recv_piece(&a_p, l_q, a_idx, a_off, a_len);
  }
  // deliver correct data for a block
  void deliver(ns_ntrnt::peer& a_p, const ns_ntrnt::block_rqst_t& a_br) {
    REQUIRE(deliver_raw(a_p, a_br.m_idx, a_br.m_off, a_br.m_len,
                        piece_byte(a_br.m_idx)) == NTRNT_STATUS_OK);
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
  size_t request(ns_ntrnt::peer& a_p) { return request_v(a_p).size(); }
};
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
      for (auto&& i_b : f.request_v(*l_pp)) {
        l_keys.insert(key(i_b.m_idx, i_b.m_off));
        ++l_total;
      }
    }
    REQUIRE(pickr_test_access::inflight(l_slow) == NTRNT_SESSION_RQST_MIN);
    REQUIRE(pickr_test_access::inflight(l_fast) == 384);
    REQUIRE(l_total == NTRNT_SESSION_RQST_MIN + 384);
    REQUIRE(l_keys.size() == l_total);
    REQUIRE(pickr_test_access::num_rqsts(f.pkr()) == l_total);
    REQUIRE_FALSE(pickr_test_access::in_endgame(f.pkr()));
  }
  SECTION("short last block requested with correct length") {
    fixture f;
    // enough peers to cover everything
    std::map<uint64_t, uint32_t> l_len;
    for (int i = 0; i < 4; ++i) {
      ns_ntrnt::peer& l_p = f.add_fast_peer();
      for (auto&& i_b : f.request_v(l_p)) {
        l_len[key(i_b.m_idx, i_b.m_off)] = i_b.m_len;
      }
    }
    REQUIRE(l_len.size() == s_num_blocks);
    uint32_t l_last = (uint32_t)(s_num_pieces - 1);
    REQUIRE(l_len[key(l_last, 6 * NTRNT_TORRENT_BLOCK_SIZE)] ==
            s_last_block_len);
    REQUIRE(l_len[key(l_last, 5 * NTRNT_TORRENT_BLOCK_SIZE)] ==
            NTRNT_TORRENT_BLOCK_SIZE);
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
    REQUIRE(f.pkr().get_blocks_missing() == s_num_blocks - 2);
  }
  SECTION("late block after expiry is not counted twice") {
    fixture f;
    ns_ntrnt::peer& l_a = f.add_peer();
    pickr_test_access::set_unchoked(l_a);
    ns_ntrnt::block_rqst_vec_t l_old = f.request_v(l_a);
    REQUIRE(l_old.size() == NTRNT_SESSION_RQST_INITIAL);
    pickr_test_access::expire_all(f.pkr());
    REQUIRE(pickr_test_access::inflight(l_a) == 0);
    f.check_count(l_a);
    REQUIRE(f.request(l_a) == NTRNT_SESSION_RQST_INITIAL);
    f.check_count(l_a);
    f.deliver(l_a, l_old[0]);
    f.check_count(l_a);
  }
  SECTION("blocks sent after choke are not counted") {
    fixture f;
    ns_ntrnt::peer& l_a = f.add_peer();
    pickr_test_access::set_unchoked(l_a);
    ns_ntrnt::block_rqst_vec_t l_old = f.request_v(l_a);
    ns_ntrnt::block_rqst_vec_t l_rm;
    REQUIRE(f.pkr().rm_ctx(&l_a, l_rm) == NTRNT_STATUS_OK);
    REQUIRE(l_rm.size() == l_old.size());
    REQUIRE(pickr_test_access::inflight(l_a) == 0);
    REQUIRE(f.request(l_a) == NTRNT_SESSION_RQST_INITIAL);
    for (size_t i = 0; i < 4; ++i) {
      f.deliver(l_a, l_old[i]);
      f.check_count(l_a);
    }
  }
  SECTION("block requested from b but delivered by a: both stay correct") {
    fixture f;
    ns_ntrnt::peer& l_a = f.add_peer();
    ns_ntrnt::peer& l_b = f.add_peer();
    pickr_test_access::set_unchoked(l_a);
    pickr_test_access::set_unchoked(l_b);
    ns_ntrnt::block_rqst_vec_t l_va = f.request_v(l_a);
    pickr_test_access::expire_all(f.pkr());
    REQUIRE(f.request(l_b) == NTRNT_SESSION_RQST_INITIAL);
    REQUIRE(f.request(l_a) == NTRNT_SESSION_RQST_INITIAL);
    f.deliver(l_a, l_va[0]);
    f.check_count(l_a);
    f.check_count(l_b);
  }
}
TEST_CASE("pickr endgame", "[pickr]") {
  SECTION("no duplicates while unrequested blocks remain") {
    fixture f;
    ns_ntrnt::peer& l_a = f.add_fast_peer();
    ns_ntrnt::peer& l_b = f.add_fast_peer();
    REQUIRE(f.request(l_a) == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    REQUIRE(f.request(l_b) == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    REQUIRE_FALSE(pickr_test_access::in_endgame(f.pkr()));
    REQUIRE(f.pkr().get_stat_endgame_rqsts() == 0);
    REQUIRE(pickr_test_access::num_blocks_rqstd(f.pkr()) ==
            2 * NTRNT_SESSION_PEER_MAX_INFLIGHT);
  }
  SECTION("once all requested: duplicates, oldest first, never same peer") {
    fixture f;
    std::vector<ns_ntrnt::peer*> l_ps;
    for (int i = 0; i < 4; ++i) {
      l_ps.push_back(&f.add_fast_peer());
      f.request(*l_ps.back());
    }
    // 4 x 512 >= 2039 -everything requested
    REQUIRE(pickr_test_access::num_blocks_rqstd(f.pkr()) == s_num_blocks);
    REQUIRE(pickr_test_access::in_endgame(f.pkr()));
    // peer 0's requests are the oldest (stuck)
    pickr_test_access::set_rqst_time(f.pkr(), nullptr, 1000000);
    pickr_test_access::set_rqst_time(f.pkr(), l_ps[0], 5);
    // an existing peer w/ spare allowance doesn't duplicate its own
    pickr_test_access::inflight(*l_ps[0]) = 0;
    ns_ntrnt::block_rqst_vec_t l_self = f.request_v(*l_ps[0]);
    for (auto&& i_b : l_self) {
      std::vector<void*> l_r =
          pickr_test_access::rqstrs(f.pkr())[key(i_b.m_idx, i_b.m_off)];
      REQUIRE(std::count(l_r.begin(), l_r.end(), (void*)l_ps[0]) == 1);
    }
    pickr_test_access::inflight(*l_ps[0]) =
        pickr_test_access::num_rqsts(f.pkr(), *l_ps[0]);
    // fresh peer duplicates peer 0's (oldest) blocks
    pickr_test_access::set_rqst_time(f.pkr(), nullptr, 1000000);
    pickr_test_access::set_rqst_time(f.pkr(), l_ps[0], 5);
    // blocks only peer 0 has asked for are the oldest single-requester
    // candidates (there can be < 512: setup already doubled a few)
    std::set<uint64_t> l_only0;
    for (auto&& i_r : pickr_test_access::rqstrs(f.pkr())) {
      if ((i_r.second.size() == 1) && (i_r.second[0] == (void*)l_ps[0])) {
        l_only0.insert(i_r.first);
      }
    }
    REQUIRE(l_only0.size() > 0);
    REQUIRE(l_only0.size() <= NTRNT_SESSION_PEER_MAX_INFLIGHT);
    ns_ntrnt::peer& l_e = f.add_fast_peer();
    ns_ntrnt::block_rqst_vec_t l_dups = f.request_v(l_e);
    REQUIRE(l_dups.size() == NTRNT_SESSION_PEER_MAX_INFLIGHT);
    REQUIRE(f.pkr().get_stat_endgame_rqsts() >= l_dups.size());
    std::set<uint64_t> l_keys;
    for (auto&& i_b : l_dups) {
      l_keys.insert(key(i_b.m_idx, i_b.m_off));
      REQUIRE(pickr_test_access::rqstrs(f.pkr())[key(i_b.m_idx, i_b.m_off)]
                  .size() == 2);
    }
    REQUIRE(l_keys.size() == l_dups.size());
    // oldest first: every block only peer 0 had is now doubled by e
    for (auto&& i_k : l_only0) {
      REQUIRE(l_keys.count(i_k) == 1);
    }
    f.check_count(l_e);
  }
  SECTION("at most max requesters per block") {
    fixture f;
    size_t l_total = 0;
    // far more peers than needed
    for (int i = 0; i < 12; ++i) {
      ns_ntrnt::peer& l_p = f.add_fast_peer();
      l_total += f.request(l_p);
      f.check_count(l_p);
    }
    REQUIRE(pickr_test_access::num_blocks_rqstd(f.pkr()) == s_num_blocks);
    REQUIRE(l_total == NTRNT_SESSION_ENDGAME_MAX_RQSTRS * s_num_blocks);
    for (auto&& i_r : pickr_test_access::rqstrs(f.pkr())) {
      REQUIRE(i_r.second.size() <= NTRNT_SESSION_ENDGAME_MAX_RQSTRS);
      std::set<void*> l_uniq(i_r.second.begin(), i_r.second.end());
      REQUIRE(l_uniq.size() == i_r.second.size());
    }
  }
  SECTION("receiving a duplicated block cancels the other request") {
    fixture f;
    std::vector<ns_ntrnt::peer*> l_ps;
    for (int i = 0; i < 4; ++i) {
      l_ps.push_back(&f.add_fast_peer());
      f.request(*l_ps.back());
    }
    ns_ntrnt::peer& l_e = f.add_fast_peer();
    ns_ntrnt::block_rqst_vec_t l_dups = f.request_v(l_e);
    REQUIRE_FALSE(l_dups.empty());
    const ns_ntrnt::block_rqst_t l_br = l_dups[0];
    std::vector<void*> l_r =
        pickr_test_access::rqstrs(f.pkr())[key(l_br.m_idx, l_br.m_off)];
    REQUIRE(l_r.size() == 2);
    ns_ntrnt::peer* l_orig =
        (ns_ntrnt::peer*)((l_r[0] == (void*)&l_e) ? l_r[1] : l_r[0]);
    for (auto l_pp : l_ps) {
      pickr_test_access::take_out_q(*l_pp);
    }
    uint64_t l_cancels = f.pkr().get_stat_cancels();
    // duplicate peer wins the race
    f.deliver(l_e, l_br);
    REQUIRE(f.pkr().get_stat_cancels() == l_cancels + 1);
    REQUIRE(pickr_test_access::rqstrs(f.pkr()).count(
                key(l_br.m_idx, l_br.m_off)) == 0);
    std::string l_out = pickr_test_access::take_out_q(*l_orig);
    REQUIRE(l_out.find(cancel_msg(l_br)) != std::string::npos);
    f.check_count(l_e);
    for (auto l_pp : l_ps) {
      f.check_count(*l_pp);
    }
    // original's copy shows up late -discarded, counts unchanged
    f.deliver(*l_orig, l_br);
    f.check_count(*l_orig);
  }
  SECTION("choke of one requester keeps the other's request") {
    fixture f;
    std::vector<ns_ntrnt::peer*> l_ps;
    for (int i = 0; i < 4; ++i) {
      l_ps.push_back(&f.add_fast_peer());
      f.request(*l_ps.back());
    }
    ns_ntrnt::peer& l_e = f.add_fast_peer();
    size_t l_dups = f.request(l_e);
    REQUIRE(l_dups > 0);
    size_t l_before = pickr_test_access::num_rqsts(f.pkr());
    ns_ntrnt::block_rqst_vec_t l_rm;
    REQUIRE(f.pkr().rm_ctx(&l_e, l_rm) == NTRNT_STATUS_OK);
    REQUIRE(l_rm.size() == l_dups);
    REQUIRE(pickr_test_access::num_rqsts(f.pkr()) == l_before - l_dups);
    // every block still requested by someone
    REQUIRE(pickr_test_access::num_blocks_rqstd(f.pkr()) == s_num_blocks);
    for (auto l_pp : l_ps) {
      f.check_count(*l_pp);
    }
  }
  SECTION("download completes with endgame duplicates in flight") {
    fixture f;
    std::vector<ns_ntrnt::peer*> l_ps;
    for (int i = 0; i < 6; ++i) {
      l_ps.push_back(&f.add_fast_peer());
    }
    // each round every peer tops up then delivers half of what it holds
    int l_rounds = 0;
    while (!f.pkr().complete() && l_rounds < 100) {
      ++l_rounds;
      for (auto l_pp : l_ps) {
        f.request(*l_pp);
      }
      for (auto l_pp : l_ps) {
        ns_ntrnt::block_rqst_vec_t l_v =
            pickr_test_access::rqsts_for(f.pkr(), *l_pp);
        for (size_t i = 0; i < (l_v.size() + 1) / 2; ++i) {
          f.deliver(*l_pp, l_v[i]);
        }
      }
      for (auto l_pp : l_ps) {
        f.check_count(*l_pp);
      }
    }
    REQUIRE(f.pkr().complete());
    REQUIRE(f.pkr().get_blocks_missing() == 0);
    REQUIRE(pickr_test_access::num_rqsts(f.pkr()) == 0);
    REQUIRE(f.pkr().get_stat_endgame_rqsts() > 0);
    for (auto l_pp : l_ps) {
      REQUIRE(pickr_test_access::inflight(*l_pp) == 0);
    }
  }
}
TEST_CASE("pickr bad data", "[pickr]") {
  SECTION("piece failing hash check is fetched again") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    // deliver all of piece 3 with wrong bytes
    for (uint32_t i_b = 0; i_b < s_blocks_per_piece; ++i_b) {
      REQUIRE(f.deliver_raw(l_p, 3, i_b * NTRNT_TORRENT_BLOCK_SIZE,
                            NTRNT_TORRENT_BLOCK_SIZE, 'X') == NTRNT_STATUS_OK);
    }
    REQUIRE_FALSE(f.pkr().get_pieces().test(3));
    REQUIRE(f.pkr().get_blocks_missing() == s_num_blocks);
    // piece 3's blocks are requestable again: enough peers to
    // request every missing block
    for (int i = 0; i < 4; ++i) {
      f.request(f.add_fast_peer());
    }
    REQUIRE(pickr_test_access::num_blocks_rqstd(f.pkr()) == s_num_blocks);
    auto l_r = pickr_test_access::rqstrs(f.pkr());
    for (uint32_t i_b = 0; i_b < s_blocks_per_piece; ++i_b) {
      REQUIRE(l_r.count(key(3, i_b * NTRNT_TORRENT_BLOCK_SIZE)) == 1);
    }
  }
  SECTION("good piece verifies") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    for (uint32_t i_b = 0; i_b < s_blocks_per_piece; ++i_b) {
      REQUIRE(f.deliver_raw(l_p, 3, i_b * NTRNT_TORRENT_BLOCK_SIZE,
                            NTRNT_TORRENT_BLOCK_SIZE,
                            piece_byte(3)) == NTRNT_STATUS_OK);
    }
    REQUIRE(f.pkr().get_pieces().test(3));
    REQUIRE(f.pkr().get_blocks_missing() == s_num_blocks - s_blocks_per_piece);
  }
  SECTION("malformed piece messages are rejected") {
    fixture f;
    ns_ntrnt::peer& l_p = f.add_peer();
    const uint32_t l_bs = NTRNT_TORRENT_BLOCK_SIZE;
    // index past end of torrent
    REQUIRE(f.deliver_raw(l_p, s_num_pieces, 0, l_bs, 'a') ==
            NTRNT_STATUS_ERROR);
    REQUIRE(f.deliver_raw(l_p, 0xFFFFFFFF, 0, l_bs, 'a') == NTRNT_STATUS_ERROR);
    // offset not on a block boundary
    REQUIRE(f.deliver_raw(l_p, 0, 100, l_bs, 'a') == NTRNT_STATUS_ERROR);
    // offset past end of piece
    REQUIRE(f.deliver_raw(l_p, 0, s_piece_len, l_bs, 'a') ==
            NTRNT_STATUS_ERROR);
    // wrong lengths
    REQUIRE(f.deliver_raw(l_p, 0, 0, l_bs - 1, 'a') == NTRNT_STATUS_ERROR);
    REQUIRE(f.deliver_raw(l_p, 0, 0, 2 * l_bs, 'a') == NTRNT_STATUS_ERROR);
    uint32_t l_last = (uint32_t)(s_num_pieces - 1);
    REQUIRE(f.deliver_raw(l_p, l_last, 6 * l_bs, l_bs, 'a') ==
            NTRNT_STATUS_ERROR);
    REQUIRE(f.pkr().get_blocks_missing() == s_num_blocks);
    // short last block w/ correct length is fine
    REQUIRE(f.deliver_raw(l_p, l_last, 6 * l_bs, s_last_block_len,
                          piece_byte(l_last)) == NTRNT_STATUS_OK);
    REQUIRE(f.pkr().get_blocks_missing() == s_num_blocks - 1);
  }
}
