//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <map>
#include <string>
#include <vector>
#include "catch/catch.hpp"
#include "dht/dhsco.h"
#include "ntrnt/def.h"
//! ----------------------------------------------------------------------------
//! whitebox access to private members (friend of dhsco)
//! ----------------------------------------------------------------------------
namespace ns_ntrnt {
struct dhsco_test_access {
  static void rotate_secrets(dhsco& a_d) { a_d.rotate_secrets(); }
  static size_t blocklist_size(dhsco& a_d) { return a_d.m_blocklist.size(); }
};
}  // namespace ns_ntrnt
//! ----------------------------------------------------------------------------
//! test harness
//! ----------------------------------------------------------------------------
namespace {
// -----------------------------------------------------------------------------
// captured outgoing datagram
// -----------------------------------------------------------------------------
struct sent_msg_t {
  sent_msg_t() : m_buf(), m_to() {}
  std::string m_buf;
  struct sockaddr_storage m_to;
};
std::vector<sent_msg_t> g_sent;
// -----------------------------------------------------------------------------
// sendto callback -capture instead of hitting the network
// -----------------------------------------------------------------------------
int32_t capture_sendto(int, const void* a_buf, int a_len, int,
                       const struct sockaddr* a_to, int a_to_len) {
  sent_msg_t l_m;
  l_m.m_buf.assign((const char*)a_buf, a_len);
  memset(&l_m.m_to, 0, sizeof(l_m.m_to));
  memcpy(&l_m.m_to, a_to, a_to_len);
  g_sent.push_back(l_m);
  return a_len;
}
// -----------------------------------------------------------------------------
// search/value callback recorder
// -----------------------------------------------------------------------------
struct event_t {
  event_t() : m_ev(DHT_EVENT_NONE), m_id(), m_data() {}
  dht_event_t m_ev;
  std::string m_id;
  std::string m_data;
};
void record_cb(void* a_ctx, dht_event_t a_ev, const uint8_t* a_id,
               const void* a_data, size_t a_len) {
  std::vector<event_t>* l_evs = (std::vector<event_t>*)a_ctx;
  event_t l_e;
  l_e.m_ev = a_ev;
  l_e.m_id.assign((const char*)a_id, 20);
  if (a_data) {
    l_e.m_data.assign((const char*)a_data, a_len);
  }
  l_evs->push_back(l_e);
}
// -----------------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------------
const int s_fd = 100;
std::string make_id(uint8_t a_seed) {
  // bytes >= 0x80 avoid accidental ascii matches in the memmem parser
  std::string l_id(20, '\0');
  for (int i = 0; i < 20; ++i) {
    l_id[i] = (char)(0x80 | ((a_seed * 31 + i * 7) & 0x7F));
  }
  return l_id;
}
std::string random_id(uint32_t& a_state) {
  std::string l_id(20, '\0');
  for (int i = 0; i < 20; ++i) {
    a_state = a_state * 1103515245 + 12345;
    l_id[i] = (char)(0x80 | ((a_state >> 16) & 0x7F));
  }
  // vary top bits so ids spread across buckets
  a_state = a_state * 1103515245 + 12345;
  l_id[0] = (char)((a_state >> 16) & 0xFF);
  return l_id;
}
struct sockaddr_in make_sin(uint32_t a_host, uint16_t a_port) {
  struct sockaddr_in l_sin;
  memset(&l_sin, 0, sizeof(l_sin));
  l_sin.sin_family = AF_INET;
  l_sin.sin_port = htons(a_port);
  l_sin.sin_addr.s_addr = htonl(a_host);
  return l_sin;
}
// public (non-local) address 23.0.x.y
struct sockaddr_in pub_sin(uint32_t a_n, uint16_t a_port = 6881) {
  return make_sin((23u << 24) | (a_n & 0xFFFFFF), a_port);
}
std::string tid4(const char* a_pfx, uint16_t a_seq = 0) {
  std::string l_t(a_pfx, 2);
  l_t.append((const char*)&a_seq, 2);
  return l_t;
}
std::string q_ping(const std::string& a_id, const std::string& a_tid) {
  return "d1:ad2:id20:" + a_id + "e1:q4:ping1:t4:" + a_tid + "1:y1:qe";
}
std::string r_pong(const std::string& a_id) {
  return "d1:rd2:id20:" + a_id + "e1:t4:" + tid4("pn") + "1:y1:re";
}
std::string q_find_node(const std::string& a_id, const std::string& a_target,
                        const std::string& a_tid) {
  return "d1:ad2:id20:" + a_id + "6:target20:" + a_target +
         "e1:q9:find_node1:t4:" + a_tid + "1:y1:qe";
}
std::string q_get_peers(const std::string& a_id, const std::string& a_ih,
                        const std::string& a_tid) {
  return "d1:ad2:id20:" + a_id + "9:info_hash20:" + a_ih +
         "e1:q9:get_peers1:t4:" + a_tid + "1:y1:qe";
}
std::string q_announce(const std::string& a_id, const std::string& a_ih,
                       const std::string& a_token, const std::string& a_tid) {
  return "d1:ad2:id20:" + a_id + "9:info_hash20:" + a_ih +
         "4:porti6881e5:token" + std::to_string(a_token.size()) + ":" +
         a_token + "e1:q13:announce_peer1:t4:" + a_tid + "1:y1:qe";
}
// -----------------------------------------------------------------------------
// deliver a datagram (std::string guarantees trailing NUL the parser needs)
// -----------------------------------------------------------------------------
void deliver(ns_ntrnt::dhsco& a_d, const std::string& a_msg,
             const struct sockaddr_in& a_from,
             std::vector<event_t>* a_evs = nullptr) {
  time_t l_sleep = 0;
  int32_t l_s = a_d.periodic(a_msg.c_str(), a_msg.size(),
                             (const struct sockaddr*)&a_from, sizeof(a_from),
                             &l_sleep, a_evs ? record_cb : nullptr, a_evs);
  REQUIRE(l_s == NTRNT_STATUS_OK);
}
// -----------------------------------------------------------------------------
// messages sent to a given address
// -----------------------------------------------------------------------------
std::vector<std::string> sent_to(const struct sockaddr_in& a_to) {
  std::vector<std::string> l_r;
  for (auto&& i_m : g_sent) {
    const struct sockaddr_in* l_sin = (const struct sockaddr_in*)&i_m.m_to;
    if (l_sin->sin_family == AF_INET &&
        l_sin->sin_addr.s_addr == a_to.sin_addr.s_addr &&
        l_sin->sin_port == a_to.sin_port) {
      l_r.push_back(i_m.m_buf);
    }
  }
  return l_r;
}
bool contains(const std::string& a_hay, const std::string& a_needle) {
  return a_hay.find(a_needle) != std::string::npos;
}
// reply (or error) to a_to carrying transaction id a_tid
std::string find_reply(const struct sockaddr_in& a_to,
                       const std::string& a_tid) {
  for (auto&& i_m : sent_to(a_to)) {
    if (contains(i_m, "1:t4:" + a_tid) &&
        (contains(i_m, "1:y1:re") || contains(i_m, "1:y1:ee"))) {
      return i_m;
    }
  }
  return std::string();
}
std::string extract(const std::string& a_msg, const std::string& a_key,
                    size_t a_len) {
  size_t l_p = a_msg.find(a_key);
  if (l_p == std::string::npos || l_p + a_key.size() + a_len > a_msg.size()) {
    return std::string();
  }
  return a_msg.substr(l_p + a_key.size(), a_len);
}
std::string compact4(const struct sockaddr_in& a_sin) {
  std::string l_c((const char*)&a_sin.sin_addr, 4);
  l_c.append((const char*)&a_sin.sin_port, 2);
  return l_c;
}
int good_count(ns_ntrnt::dhsco& a_d, int* ao_dubious = nullptr,
               int* ao_cached = nullptr) {
  int l_good = 0, l_dubious = 0, l_cached = 0, l_incoming = 0;
  a_d.status(AF_INET, &l_good, &l_dubious, &l_cached, &l_incoming);
  if (ao_dubious)
    *ao_dubious = l_dubious;
  if (ao_cached)
    *ao_cached = l_cached;
  return l_good;
}
// -----------------------------------------------------------------------------
// fixture
// -----------------------------------------------------------------------------
struct fixture {
  std::string m_myid;
  ns_ntrnt::dhsco m_dht;
  fixture()
      : m_myid(make_id(1)),
        m_dht(s_fd, -1, (const uint8_t*)make_id(1).data(),
              (const uint8_t*)"NT01") {
    g_dhsco_sendto_cb = capture_sendto;
    g_sent.clear();
  }
};
}  // namespace
//! ----------------------------------------------------------------------------
//! tests
//! ----------------------------------------------------------------------------
TEST_CASE("dhsco wire format", "[dhsco]") {
  g_dhsco_sendto_cb = capture_sendto;
  SECTION("ping_node emits exact bencoded ping") {
    fixture f;
    struct sockaddr_in l_to = pub_sin(1);
    REQUIRE(f.m_dht.ping_node((const sockaddr*)&l_to, sizeof(l_to)) > 0);
    auto l_msgs = sent_to(l_to);
    REQUIRE(l_msgs.size() == 1);
    std::string l_expect = "d1:ad2:id20:" + f.m_myid +
                           "e1:q4:ping1:t4:" + tid4("pn") + "1:v4:NT011:y1:qe";
    REQUIRE(l_msgs[0] == l_expect);
  }
  SECTION("incoming ping -> pong with echoed tid, node is dubious") {
    fixture f;
    struct sockaddr_in l_from = pub_sin(2);
    std::string l_tid = tid4("xx", 7);
    deliver(f.m_dht, q_ping(make_id(2), l_tid), l_from);
    std::string l_r = find_reply(l_from, l_tid);
    REQUIRE(l_r ==
            "d1:rd2:id20:" + f.m_myid + "e1:t4:" + l_tid + "1:v4:NT011:y1:re");
    int l_dubious = 0;
    REQUIRE(good_count(f.m_dht, &l_dubious) == 0);
    REQUIRE(l_dubious == 1);
  }
  SECTION("pong makes node good") {
    fixture f;
    deliver(f.m_dht, r_pong(make_id(3)), pub_sin(3));
    int l_dubious = 0;
    REQUIRE(good_count(f.m_dht, &l_dubious) == 1);
    REQUIRE(l_dubious == 0);
  }
  SECTION("local and self-addressed messages are ignored") {
    fixture f;
    struct sockaddr_in l_lo = make_sin(0x7F000001, 6881);
    deliver(f.m_dht, q_ping(make_id(4), tid4("aa")), l_lo);
    REQUIRE(sent_to(l_lo).empty());
    struct sockaddr_in l_from = pub_sin(5);
    deliver(f.m_dht, q_ping(f.m_myid, tid4("ab")), l_from);
    REQUIRE(find_reply(l_from, tid4("ab")).empty());
    REQUIRE(f.m_dht.status(AF_INET, nullptr, nullptr, nullptr, nullptr) == 0);
  }
}
TEST_CASE("dhsco routing table", "[dhsco]") {
  g_dhsco_sendto_cb = capture_sendto;
  SECTION("find_node returns known good nodes") {
    fixture f;
    struct sockaddr_in l_a = pub_sin(10);
    deliver(f.m_dht, r_pong(make_id(10)), l_a);
    struct sockaddr_in l_b = pub_sin(11);
    std::string l_tid = tid4("fq", 1);
    deliver(f.m_dht, q_find_node(make_id(11), make_id(10), l_tid), l_b);
    std::string l_r = find_reply(l_b, l_tid);
    REQUIRE_FALSE(l_r.empty());
    REQUIRE(contains(l_r, "5:nodes26:" + make_id(10) + compact4(l_a)));
  }
  SECTION("bucket splitting grows table past initial 128") {
    fixture f;
    uint32_t l_state = 42;
    for (uint32_t i = 0; i < 400; ++i) {
      deliver(f.m_dht, r_pong(random_id(l_state)), pub_sin(1000 + i));
    }
    int l_dubious = 0;
    int l_good = good_count(f.m_dht, &l_dubious);
    INFO("good: " << l_good);
    // split must re-insert all displaced nodes (was dropping all but one)
    REQUIRE(l_good > 200);
    REQUIRE(l_good <= 400);
    REQUIRE(l_dubious == 0);
  }
  SECTION("blocklist is bounded and evicts oldest") {
    fixture f;
    const uint32_t l_num = DHT_MAX_BLACKLISTED + 5;
    for (uint32_t i = 0; i < l_num; ++i) {
      deliver(f.m_dht, "d1:rd2:id20:" + make_id(100 + i) + "e1:t2:pn1:y1:re",
              pub_sin(3000 + i));
    }
    REQUIRE(ns_ntrnt::dhsco_test_access::blocklist_size(f.m_dht) ==
            DHT_MAX_BLACKLISTED);
    for (uint32_t i = 0; i < l_num; ++i) {
      struct sockaddr_in l_sin = pub_sin(3000 + i);
      int l_s = f.m_dht.ping_node((const sockaddr*)&l_sin, sizeof(l_sin));
      INFO("addr index: " << i);
      if (i < l_num - DHT_MAX_BLACKLISTED) {
        REQUIRE(l_s > 0);  // evicted
      } else {
        REQUIRE(l_s < 0);  // still blocked
      }
    }
  }
  SECTION("truncated tid gets node blacklisted") {
    fixture f;
    struct sockaddr_in l_from = pub_sin(20);
    deliver(f.m_dht, "d1:rd2:id20:" + make_id(20) + "e1:t2:pn1:y1:re", l_from);
    g_sent.clear();
    deliver(f.m_dht, q_ping(make_id(20), tid4("zz")), l_from);
    REQUIRE(sent_to(l_from).empty());
    REQUIRE(f.m_dht.ping_node((const sockaddr*)&l_from, sizeof(l_from)) < 0);
  }
}
TEST_CASE("dhsco storage", "[dhsco]") {
  g_dhsco_sendto_cb = capture_sendto;
  std::string l_ih = make_id(99);
  SECTION("get_peers token -> announce -> get_peers returns peer") {
    fixture f;
    struct sockaddr_in l_a = pub_sin(30, 5000);
    std::string l_tid = tid4("g1");
    deliver(f.m_dht, q_get_peers(make_id(30), l_ih, l_tid), l_a);
    std::string l_r = find_reply(l_a, l_tid);
    REQUIRE_FALSE(l_r.empty());
    REQUIRE_FALSE(contains(l_r, "6:valuesl"));
    std::string l_token = extract(l_r, "5:token8:", 8);
    REQUIRE(l_token.size() == 8);
    // announce
    l_tid = tid4("a1");
    deliver(f.m_dht, q_announce(make_id(30), l_ih, l_token, l_tid), l_a);
    l_r = find_reply(l_a, l_tid);
    REQUIRE(l_r ==
            "d1:rd2:id20:" + f.m_myid + "e1:t4:" + l_tid + "1:v4:NT011:y1:re");
    // re-announce is idempotent
    l_tid = tid4("a2");
    deliver(f.m_dht, q_announce(make_id(30), l_ih, l_token, l_tid), l_a);
    REQUIRE_FALSE(find_reply(l_a, l_tid).empty());
    // another node asks
    struct sockaddr_in l_b = pub_sin(31);
    l_tid = tid4("g2");
    deliver(f.m_dht, q_get_peers(make_id(31), l_ih, l_tid), l_b);
    l_r = find_reply(l_b, l_tid);
    struct sockaddr_in l_peer = pub_sin(30, 6881);
    REQUIRE(contains(l_r, "6:valuesl6:" + compact4(l_peer) + "e"));
    // local search answers from storage
    std::vector<event_t> l_evs;
    f.m_dht.search((const uint8_t*)l_ih.data(), 0, AF_INET, record_cb, &l_evs);
    REQUIRE(l_evs.size() >= 1);
    REQUIRE(l_evs[0].m_ev == DHT_EVENT_VALUES);
    REQUIRE(l_evs[0].m_id == l_ih);
    REQUIRE(l_evs[0].m_data == compact4(l_peer));
  }
  SECTION("many peers for one hash") {
    fixture f;
    for (uint32_t i = 0; i < 40; ++i) {
      struct sockaddr_in l_a = pub_sin(2000 + i);
      std::string l_tid = tid4("gm", i);
      deliver(f.m_dht, q_get_peers(make_id(50), l_ih, l_tid), l_a);
      std::string l_token = extract(find_reply(l_a, l_tid), "5:token8:", 8);
      REQUIRE(l_token.size() == 8);
      l_tid = tid4("am", i);
      deliver(f.m_dht, q_announce(make_id(50), l_ih, l_token, l_tid), l_a);
    }
    std::vector<event_t> l_evs;
    f.m_dht.search((const uint8_t*)l_ih.data(), 0, AF_INET, record_cb, &l_evs);
    size_t l_vals = 0;
    for (auto&& i_e : l_evs) {
      if (i_e.m_ev == DHT_EVENT_VALUES)
        ++l_vals;
    }
    REQUIRE(l_vals == 40);
  }
  SECTION("token survives one secret rotation, not two") {
    fixture f;
    struct sockaddr_in l_a = pub_sin(35);
    std::string l_tid = tid4("gr");
    deliver(f.m_dht, q_get_peers(make_id(35), l_ih, l_tid), l_a);
    std::string l_token = extract(find_reply(l_a, l_tid), "5:token8:", 8);
    REQUIRE(l_token.size() == 8);
    // one rotation: token was made w/ what is now the old secret
    ns_ntrnt::dhsco_test_access::rotate_secrets(f.m_dht);
    l_tid = tid4("r1");
    deliver(f.m_dht, q_announce(make_id(35), l_ih, l_token, l_tid), l_a);
    std::string l_r = find_reply(l_a, l_tid);
    REQUIRE(contains(l_r, "1:y1:re"));
    REQUIRE_FALSE(contains(l_r, "d1:eli203e"));
    // two rotations: token is stale
    ns_ntrnt::dhsco_test_access::rotate_secrets(f.m_dht);
    ns_ntrnt::dhsco_test_access::rotate_secrets(f.m_dht);
    l_tid = tid4("r2");
    deliver(f.m_dht, q_announce(make_id(35), l_ih, l_token, l_tid), l_a);
    REQUIRE(contains(find_reply(l_a, l_tid), "d1:eli203e"));
  }
  SECTION("announce with bad token is rejected") {
    fixture f;
    struct sockaddr_in l_a = pub_sin(40);
    std::string l_tid = tid4("ab");
    deliver(f.m_dht, q_announce(make_id(40), l_ih, "BADTOKEN", l_tid), l_a);
    std::string l_r = find_reply(l_a, l_tid);
    REQUIRE(contains(l_r, "d1:eli203e"));
    std::vector<event_t> l_evs;
    f.m_dht.search((const uint8_t*)l_ih.data(), 0, AF_INET, record_cb, &l_evs);
    for (auto&& i_e : l_evs) {
      REQUIRE(i_e.m_ev != DHT_EVENT_VALUES);
    }
  }
  SECTION("get_peers without info_hash is an error") {
    fixture f;
    struct sockaddr_in l_a = pub_sin(41);
    std::string l_tid = tid4("ge");
    deliver(f.m_dht,
            "d1:ad2:id20:" + make_id(41) + "e1:q9:get_peers1:t4:" + l_tid +
                "1:y1:qe",
            l_a);
    REQUIRE(contains(find_reply(l_a, l_tid), "d1:eli203e"));
  }
}
TEST_CASE("dhsco search", "[dhsco]") {
  g_dhsco_sendto_cb = capture_sendto;
  fixture f;
  std::string l_ih = make_id(77);
  std::map<uint16_t, uint8_t> l_port_to_seed;
  for (uint8_t i = 0; i < 10; ++i) {
    struct sockaddr_in l_a = pub_sin(60 + i, 7000 + i);
    l_port_to_seed[7000 + i] = 60 + i;
    deliver(f.m_dht, r_pong(make_id(60 + i)), l_a);
  }
  REQUIRE(good_count(f.m_dht) == 10);
  g_sent.clear();
  std::vector<event_t> l_evs;
  REQUIRE(f.m_dht.search((const uint8_t*)l_ih.data(), 0, AF_INET, record_cb,
                         &l_evs) == 1);
  // second call for same hash while running is a duplicate
  REQUIRE(f.m_dht.search((const uint8_t*)l_ih.data(), 0, AF_INET, record_cb,
                         &l_evs) == 0);
  // collect get_peers queries
  std::vector<sent_msg_t> l_gp;
  for (auto&& i_m : g_sent) {
    if (contains(i_m.m_buf, "1:q9:get_peers")) {
      REQUIRE(contains(i_m.m_buf, "9:info_hash20:" + l_ih));
      l_gp.push_back(i_m);
    }
  }
  REQUIRE(l_gp.size() >= 1);
  REQUIRE(l_gp.size() <= 4);
  // answer the first one with a value
  const struct sockaddr_in* l_to = (const struct sockaddr_in*)&l_gp[0].m_to;
  uint8_t l_seed = l_port_to_seed[ntohs(l_to->sin_port)];
  std::string l_tid = extract(l_gp[0].m_buf, "1:t4:", 4);
  REQUIRE(l_tid.substr(0, 2) == "gp");
  struct sockaddr_in l_value = pub_sin(0xABCD, 51413);
  std::string l_reply = "d1:rd2:id20:" + make_id(l_seed) +
                        "5:token8:TOKTOKTO6:valuesl6:" + compact4(l_value) +
                        "ee1:t4:" + l_tid + "1:y1:re";
  l_evs.clear();
  deliver(f.m_dht, l_reply, *l_to, &l_evs);
  bool l_found = false;
  for (auto&& i_e : l_evs) {
    if (i_e.m_ev == DHT_EVENT_VALUES) {
      REQUIRE(i_e.m_id == l_ih);
      REQUIRE(i_e.m_data == compact4(l_value));
      l_found = true;
    }
  }
  REQUIRE(l_found);
}
TEST_CASE("dhsco state save/load", "[dhsco]") {
  g_dhsco_sendto_cb = capture_sendto;
  char l_path[] = "/tmp/wb_dhsco_XXXXXX";
  int l_fd = mkstemp(l_path);
  REQUIRE(l_fd >= 0);
  close(l_fd);
  std::string l_file = l_path;
  std::string l_myid;
  {
    fixture f;
    l_myid = f.m_myid;
    for (uint8_t i = 0; i < 5; ++i) {
      deliver(f.m_dht, r_pong(make_id(80 + i)), pub_sin(80 + i));
    }
    // a dubious node is not saved
    deliver(f.m_dht, q_ping(make_id(90), tid4("pp")), pub_sin(90));
    REQUIRE(f.m_dht.save(l_file) == NTRNT_STATUS_OK);
  }
  {
    std::string l_other = make_id(2);
    ns_ntrnt::dhsco l_d(s_fd, -1, (const uint8_t*)l_other.data(), nullptr);
    REQUIRE(l_d.bootstrap_size() == 0);
    REQUIRE(l_d.load(l_file) == NTRNT_STATUS_OK);
    REQUIRE(l_d.bootstrap_size() == 5);
    g_sent.clear();
    REQUIRE(l_d.bootstrap_dq() > 0);
    REQUIRE(l_d.bootstrap_size() == 4);
    REQUIRE(g_sent.size() == 1);
    // id restored from file
    REQUIRE(contains(g_sent[0].m_buf, "2:id20:" + l_myid));
  }
  SECTION("load of missing/garbage file fails") {
    ns_ntrnt::dhsco l_d(s_fd, -1, (const uint8_t*)l_myid.data(), nullptr);
    REQUIRE(l_d.load("/nonexistent/wb_dhsco") != NTRNT_STATUS_OK);
    const char* l_bad[] = {"not json at all", "[1,2,3]", "{\"nodes\": 5}",
                           "{\"nodes\": [\"bogus\"]}", "{\"id\": \"abcd\"}"};
    for (auto&& i_bad : l_bad) {
      FILE* l_f = fopen(l_path, "w");
      REQUIRE(l_f != nullptr);
      fputs(i_bad, l_f);
      fclose(l_f);
      INFO("json: " << i_bad);
      REQUIRE(l_d.load(l_file) != NTRNT_STATUS_OK);
    }
  }
  unlink(l_path);
}
