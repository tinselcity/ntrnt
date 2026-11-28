//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
// ---------------------------------------------------------
// external includes
// ---------------------------------------------------------
#include "ntrnt/def.h"
// ---------------------------------------------------------
// internal includes
// ---------------------------------------------------------
#include "core/dht_mgr.h"
#include "core/peer_mgr.h"
#include "core/session.h"
#include "support/ndebug.h"
#include "support/net_util.h"
#include "support/time_util.h"
#include "support/trace.h"
// ---------------------------------------------------------
// openssl
// ---------------------------------------------------------
#include <openssl/evp.h>
#include <openssl/rand.h>
// ---------------------------------------------------------
// system
// ---------------------------------------------------------
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
//! ----------------------------------------------------------------------------
//! constants
//! ----------------------------------------------------------------------------
// dht routing state is persisted under $XDG_STATE_HOME/ntrnt (default
// ~/.local/state/ntrnt) -not /tmp: survives reboot, and a fixed name in a
// world-writable dir invites symlink clobbering.
#define _DHT_STATE_DIR "ntrnt"
#define _DHT_STATE_FILE "dht.json"
// legacy location -read once for migration if it's a regular file we own
#define _DHT_LEGACY_STATE_FILE "/tmp/ntrnt.dht.json"
#define _DHT_BOOTSTRAP_DEQUEUE_TIME_MS 100
// well-known DHT routers used when no saved state is available
static const char* s_dht_routers[] = {
    "router.bittorrent.com",  "6881", "router.utorrent.com", "6881",
    "dht.transmissionbt.com", "6881", "dht.libtorrent.org",  "25401",
};
// how often to check whether a search should be (re)started -this is a cheap
// check, it does NOT restart a running search (restarting resets all search
// node state, so a search started every second never completes)
#define _DHT_ANNOUNCE_TIME_MS 1000
// min good nodes in routing table before searching
#define _DHT_SEARCH_MIN_GOOD_NODES 4
// ...or search anyway after this long (small/slow bootstrap)
#define _DHT_SEARCH_MAX_WAIT_S 30
// re-search interval after a search completes: short while we need peers,
// long once the swarm is healthy (jech dht recommends ~15-30 min)
#define _DHT_RESEARCH_NEED_PEERS_S 60
#define _DHT_RESEARCH_HEALTHY_S (15 * 60)
// treat a search as lost if no SEARCH_DONE after this long
#define _DHT_SEARCH_TIMEOUT_S (5 * 60)
#define _DHT_PERIODIC_FIRST_TIME_MS 1000
//! ----------------------------------------------------------------------------
//! macros
//! ----------------------------------------------------------------------------
//! ----------------------------------------------------------------------------
//! ****************************************************************************
//!                            U S E R   D E F I N E D
//! ****************************************************************************
//! ----------------------------------------------------------------------------
namespace ns_ntrnt {
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
static int _dhsco_sendto(int a_sockfd, const void* a_buf, int a_len,
                         int a_flags, const struct sockaddr* a_to,
                         int a_to_len) {
  return sendto(a_sockfd, a_buf, a_len, a_flags, a_to, a_to_len);
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
static bool _dhsco_blacklisted(const struct sockaddr* a_sa, int a_sa_len) {
  return false;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
static void _dhsco_hash(void* a_hash_return, int a_hash_size, const void* a_v1,
                        int a_len1, const void* a_v2, int a_len2,
                        const void* a_v3, int a_len3) {
  // -------------------------------------------------
  // sha1 impl
  // -------------------------------------------------
  static const uint16_t s_hash_len = 20;
  uint8_t l_hash[s_hash_len];
  EVP_MD_CTX* l_ctx = nullptr;
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
  l_ctx = EVP_MD_CTX_new();
#else
  l_ctx = EVP_MD_CTX_create();
#endif
  EVP_DigestInit_ex(l_ctx, EVP_sha1(), nullptr);
  EVP_DigestUpdate(l_ctx, (const uint8_t*)a_v1, a_len1);
  EVP_DigestUpdate(l_ctx, (const uint8_t*)a_v2, a_len2);
  EVP_DigestUpdate(l_ctx, (const uint8_t*)a_v3, a_len3);
  EVP_DigestFinal_ex(l_ctx, (uint8_t*)l_hash, nullptr);
  if (a_hash_size > 20) {
    memset((char*)a_hash_return + 20, 0, a_hash_size - 20);
  }
  memcpy(a_hash_return, l_hash, a_hash_size > 20 ? 20 : a_hash_size);
  if (l_ctx) {
    EVP_MD_CTX_free(l_ctx);
    l_ctx = nullptr;
  }
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
static int _dhsco_random_bytes(void* a_buf, size_t a_size) {
  int l_s;
  l_s = RAND_bytes((uint8_t*)a_buf, a_size);
  if (l_s != 1) {
    return NTRNT_STATUS_ERROR;
  }
  return NTRNT_STATUS_OK;
}
}  // namespace ns_ntrnt
//! ----------------------------------------------------------------------------
//! dhsco cb
//! ----------------------------------------------------------------------------
dhsco_sendto_cb_t g_dhsco_sendto_cb = ns_ntrnt::_dhsco_sendto;
dhsco_blacklisted_cb_t g_dhsco_blacklisted_cb = ns_ntrnt::_dhsco_blacklisted;
dhsco_hash_cb_t g_dhsco_hash_cb = ns_ntrnt::_dhsco_hash;
dhsco_random_bytes_cb_t g_dhsco_random_bytes_cb = ns_ntrnt::_dhsco_random_bytes;
//! ----------------------------------------------------------------------------
//! ****************************************************************************
//!                       T I M E R   C A L L B A C K S
//! ****************************************************************************
//! ----------------------------------------------------------------------------
namespace ns_ntrnt {
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
static int32_t _periodic(void* a_data) {
  if (!a_data) {
    return NTRNT_STATUS_ERROR;
  }
  dht_mgr* l_dhm = static_cast<dht_mgr*>(a_data);
  int32_t l_s;
  l_s = l_dhm->periodic();
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("performing dht_periodic");
  }
  // TODO check status???
  return l_s;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
static int32_t _bootstrap(void* a_data) {
  if (!a_data) {
    return NTRNT_STATUS_ERROR;
  }
  dht_mgr* l_dhm = static_cast<dht_mgr*>(a_data);
  int32_t l_s;
  l_s = l_dhm->bootstrap_dq();
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("performing dht_bootstrap_dq");
  }
  // TODO check status???
  return l_s;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
static int32_t _announce(void* a_data) {
  if (!a_data) {
    return NTRNT_STATUS_ERROR;
  }
  dht_mgr* l_dhm = static_cast<dht_mgr*>(a_data);
  int32_t l_s;
  l_s = l_dhm->announce();
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("performing dht_announce");
  }
  // TODO check status???
  return l_s;
}
//! ----------------------------------------------------------------------------
//! ****************************************************************************
//!                            D H T   M A N A G E R
//! ****************************************************************************
//! ----------------------------------------------------------------------------
//! ----------------------------------------------------------------------------
//! \details: mkdir -p w/ mode 0700 for any directories created
//! \return:  NTRNT_STATUS_OK if a_dir exists as a directory on return
//! \param:   a_dir: absolute path
//! ----------------------------------------------------------------------------
static int32_t _mkdir_p(const std::string& a_dir) {
  size_t l_pos = 1;
  while (true) {
    l_pos = a_dir.find('/', l_pos);
    std::string l_sub = a_dir.substr(0, l_pos);
    if (!l_sub.empty() && (::mkdir(l_sub.c_str(), 0700) != 0) &&
        (errno != EEXIST)) {
      TRC_ERROR("performing mkdir [DIR: %s]. Reason: %s", l_sub.c_str(),
                strerror(errno));
      return NTRNT_STATUS_ERROR;
    }
    if (l_pos == std::string::npos) {
      break;
    }
    ++l_pos;
  }
  struct stat l_st;
  if ((::stat(a_dir.c_str(), &l_st) != 0) || !S_ISDIR(l_st.st_mode)) {
    return NTRNT_STATUS_ERROR;
  }
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: dht state dir: $XDG_STATE_HOME/ntrnt or ~/.local/state/ntrnt
//! \return:  path, or empty string if neither env var is usable
//! \param:   NA
//! ----------------------------------------------------------------------------
static std::string _dht_state_dir(void) {
  const char* l_xdg = getenv("XDG_STATE_HOME");
  if (l_xdg && (l_xdg[0] == '/')) {
    return std::string(l_xdg) + "/" + _DHT_STATE_DIR;
  }
  const char* l_home = getenv("HOME");
  if (l_home && (l_home[0] == '/')) {
    return std::string(l_home) + "/.local/state/" + _DHT_STATE_DIR;
  }
  return std::string();
}
//! ----------------------------------------------------------------------------
//! \details: true if a_path is a regular file (not a symlink) owned by us
//! \return:  bool
//! \param:   a_path: file path
//! ----------------------------------------------------------------------------
static bool _is_own_regular_file(const char* a_path) {
  struct stat l_st;
  if (::lstat(a_path, &l_st) != 0) {
    return false;
  }
  return S_ISREG(l_st.st_mode) && (l_st.st_uid == ::getuid());
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
dht_mgr::dht_mgr(session& a_session)
    : m_session(a_session),
      m_dhsco(nullptr),
      m_id(),
      m_search_active{false, false},
      m_search_start_s{0, 0},
      m_next_search_s{0, 0},
      m_state_file() {}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
dht_mgr::~dht_mgr(void) {
  // -------------------------------------------------
  // dht
  // -------------------------------------------------
  if (m_dhsco) {
    save_state();
  }
  if (m_dhsco) {
    delete m_dhsco;
    m_dhsco = nullptr;
  }
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t dht_mgr::init(void) {
  int32_t l_s;
  // -------------------------------------------------
  // *************************************************
  //                 D H T  S E T U P
  // *************************************************
  // -------------------------------------------------
  // -------------------------------------------------
  // dht id
  // -------------------------------------------------
  l_s = _dhsco_random_bytes(m_id.m_data, sizeof(m_id));
  if (l_s != NTRNT_STATUS_OK) {
    return NTRNT_STATUS_ERROR;
  }
  // -------------------------------------------------
  // setup dht
  // -------------------------------------------------
  m_dhsco = new dhsco(m_session.get_udp_fd(), m_session.get_udp6_fd(),
                      m_id.m_data, nullptr);
  // -------------------------------------------------
  // load dht state from file
  // -------------------------------------------------
  // (soft fail -may not exist yet)
  std::string l_dir = _dht_state_dir();
  if (!l_dir.empty()) {
    m_state_file = l_dir + "/" + _DHT_STATE_FILE;
  }
  if (m_state_file.empty()) {
    TRC_WARN("no XDG_STATE_HOME or HOME -dht state will not be saved");
  } else {
    TRC_DEBUG("dht state file: %s", m_state_file.c_str());
  }
  const char* l_loaded_from = nullptr;
  if (!m_state_file.empty() && _is_own_regular_file(m_state_file.c_str())) {
    l_s = m_dhsco->load(m_state_file);
    if (l_s != NTRNT_STATUS_OK) {
      TRC_WARN("failed loading dht state from: %s", m_state_file.c_str());
    } else {
      l_loaded_from = m_state_file.c_str();
    }
  } else if (_is_own_regular_file(_DHT_LEGACY_STATE_FILE)) {
    // one-time migration from the old /tmp location
    l_s = m_dhsco->load(_DHT_LEGACY_STATE_FILE);
    if (l_s != NTRNT_STATUS_OK) {
      TRC_WARN("failed loading dht state from: %s", _DHT_LEGACY_STATE_FILE);
    } else {
      l_loaded_from = _DHT_LEGACY_STATE_FILE;
    }
  } else if (!m_state_file.empty()) {
    TRC_DEBUG("no saved dht state at: %s", m_state_file.c_str());
  }
  if (l_loaded_from) {
    TRC_DEBUG("loaded dht state from: %s [NODES: %zu]", l_loaded_from,
              m_dhsco->bootstrap_size());
  }
  // fall back to well-known routers if no saved nodes
  if (!m_dhsco->bootstrap_size()) {
    for (size_t i_r = 0; i_r + 1 < sizeof(s_dht_routers) / sizeof(char*);
         i_r += 2) {
      struct addrinfo l_hints;
      memset(&l_hints, 0, sizeof(l_hints));
      l_hints.ai_family = AF_UNSPEC;
      l_hints.ai_socktype = SOCK_DGRAM;
      struct addrinfo* l_res = nullptr;
      if (getaddrinfo(s_dht_routers[i_r], s_dht_routers[i_r + 1], &l_hints,
                      &l_res) != 0) {
        continue;
      }
      for (struct addrinfo* i_a = l_res; i_a; i_a = i_a->ai_next) {
        if ((i_a->ai_family != AF_INET) && (i_a->ai_family != AF_INET6)) {
          continue;
        }
        sas_t l_sas;
        memset(&l_sas, 0, sizeof(l_sas));
        memcpy(&l_sas, i_a->ai_addr, i_a->ai_addrlen);
        m_dhsco->add_bootstrap_node(l_sas);
      }
      freeaddrinfo(l_res);
    }
    TRC_DEBUG("no saved dht nodes -bootstrapping from routers [NODES: %zu]",
              m_dhsco->bootstrap_size());
  }
  // -------------------------------------------------
  // *************************************************
  //           T I M E R (S)   K I C K O F F
  // *************************************************
  // -------------------------------------------------
  void* l_timer = NULL;
  // -------------------------------------------------
  // kick off bootstrap
  // -------------------------------------------------
  l_s = m_session.add_timer(_DHT_BOOTSTRAP_DEQUEUE_TIME_MS, _bootstrap,
                            (void*)this, &l_timer);
  UNUSED(l_s);
  UNUSED(l_timer);
  // -------------------------------------------------
  // kick off announce
  // -------------------------------------------------
  l_s = m_session.add_timer(_DHT_ANNOUNCE_TIME_MS, _announce, (void*)this,
                            &l_timer);
  UNUSED(l_s);
  UNUSED(l_timer);
  // -------------------------------------------------
  // kick off periodic
  // -------------------------------------------------
  l_s = m_session.add_timer(_DHT_PERIODIC_FIRST_TIME_MS, _periodic, (void*)this,
                            &l_timer);
  UNUSED(l_s);
  UNUSED(l_timer);
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t dht_mgr::recv_msg(struct sockaddr_storage& a_ss, socklen_t& a_ss_len,
                          uint8_t* a_msg, uint32_t a_msg_len) {
  if (!a_msg || !a_msg_len) {
    TRC_ERROR("bad message length msg: %p msg_len: %u", a_msg, a_msg_len);
    return NTRNT_STATUS_ERROR;
  }
  // dht requires zero-terminated messages
#if 0
        if (a_msg[a_msg_len] != '\0')
        {
                TRC_ERROR("bad message length msg: %p msg_len: %u -missing null terminator", a_msg, a_msg_len);
                return NTRNT_STATUS_ERROR;
        }
#else
  a_msg[a_msg_len] = '\0';
#endif
  // -------------------------------------------------
  // run periodic
  // -------------------------------------------------
  time_t l_to_sleep;
  int32_t l_s;
  l_s = m_dhsco->periodic((const void*)a_msg, (size_t)a_msg_len,
                          (const struct sockaddr*)&a_ss, a_ss_len, &l_to_sleep,
                          dht_cb, this);
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("performing dht_periodic.");
    return NTRNT_STATUS_ERROR;
  }
  //m_dhsco->display();
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t dht_mgr::ping(struct sockaddr_storage& a_sas) {
  int32_t l_s;
  l_s = m_dhsco->ping_node((const sockaddr*)&a_sas, sas_size(a_sas));
  UNUSED(l_s);
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
void dht_mgr::dht_cb(void* a_ctx, dht_event_t a_event,
                     uint8_t const* a_info_hash, void const* a_data,
                     size_t a_data_len) {
  if (!a_ctx) {
    TRC_ERROR("ctx == nullptr");
    return;
  }
  dht_mgr& l_mgr = *((dht_mgr*)a_ctx);
  session& l_ses = l_mgr.get_session();
  switch (a_event) {
    // -------------------------------------------------
    // DHT_EVENT_VALUES
    // -------------------------------------------------
    case DHT_EVENT_VALUES: {
      int32_t l_s;
      l_s = l_ses.add_peer_raw(AF_INET, (uint8_t*)a_data, a_data_len, nullptr,
                               0, NTRNT_PEER_FROM_DHT);
      UNUSED(l_s);
      break;
    }
    // -------------------------------------------------
    // DHT_EVENT_VALUES6
    // -------------------------------------------------
    case DHT_EVENT_VALUES6: {
      int32_t l_s;
      l_s = l_ses.add_peer_raw(AF_INET6, (uint8_t*)a_data, a_data_len, nullptr,
                               0, NTRNT_PEER_FROM_DHT);
      UNUSED(l_s);
      break;
    }
    // -------------------------------------------------
    // DHT_EVENT_SEARCH_DONE
    // -------------------------------------------------
    case DHT_EVENT_SEARCH_DONE: {
      l_mgr.search_done(AF_INET);
      break;
    }
    // -------------------------------------------------
    // DHT_EVENT_SEARCH_DONE6
    // -------------------------------------------------
    case DHT_EVENT_SEARCH_DONE6: {
      l_mgr.search_done(AF_INET6);
      break;
    }
    // -------------------------------------------------
    // default
    // -------------------------------------------------
    default: {
      break;
    }
  }
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t dht_mgr::bootstrap_dq(void) {
  // -------------------------------------------------
  // dequeue
  // -------------------------------------------------
  int32_t l_s;
  l_s = m_dhsco->bootstrap_dq();
  if (l_s != NTRNT_STATUS_OK) {
    //TRC_ERROR("performing dht_bootstrap_dq");
  }
  // -------------------------------------------------
  // done bootstrapping -don't fire again
  // -------------------------------------------------
  if (!m_dhsco->bootstrap_size()) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // fire again
  // -------------------------------------------------
  void* l_timer = NULL;
  l_s = m_session.add_timer(_DHT_BOOTSTRAP_DEQUEUE_TIME_MS, _bootstrap,
                            (void*)this, &l_timer);
  // TODO Check status...
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t dht_mgr::announce(void) {
  int32_t l_s;
  l_s = maybe_search(AF_INET);
  UNUSED(l_s);
  l_s = maybe_search(AF_INET6);
  UNUSED(l_s);
  // -------------------------------------------------
  // check again
  // -------------------------------------------------
  void* l_timer = NULL;
  l_s = m_session.add_timer(_DHT_ANNOUNCE_TIME_MS, _announce, (void*)this,
                            &l_timer);
  UNUSED(l_s);
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: start a get_peers search (+announce on completion) for the
//!           session info hash if one is due for this family -never restarts
//!           a search that is still running.
//! \return:  NTRNT_STATUS_OK on success (incl. nothing to do)
//! \param:   a_af: AF_INET or AF_INET6
//! ----------------------------------------------------------------------------
int32_t dht_mgr::maybe_search(int a_af) {
  int l_i = (a_af == AF_INET) ? 0 : 1;
  uint64_t l_now_s = get_time_s();
  // -------------------------------------------------
  // running -leave it alone unless it looks lost
  // -------------------------------------------------
  if (m_search_active[l_i]) {
    if (l_now_s < (m_search_start_s[l_i] + _DHT_SEARCH_TIMEOUT_S)) {
      return NTRNT_STATUS_OK;
    }
    TRC_WARN("dht search (af: %d) timed out -restarting", a_af);
    m_search_active[l_i] = false;
  }
  // -------------------------------------------------
  // not due yet
  // -------------------------------------------------
  if (l_now_s < m_next_search_s[l_i]) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // wait for a usable routing table (or give up
  // waiting after _DHT_SEARCH_MAX_WAIT_S)
  // -------------------------------------------------
  int l_good = 0;
  int l_dubious = 0;
  int l_cached = 0;
  int l_incoming = 0;
  m_dhsco->status(a_af, &l_good, &l_dubious, &l_cached, &l_incoming);
  if (!m_search_start_s[l_i]) {
    // first search: record when we started waiting
    m_search_start_s[l_i] = l_now_s;
  }
  if ((l_good < _DHT_SEARCH_MIN_GOOD_NODES) &&
      (l_now_s < (m_search_start_s[l_i] + _DHT_SEARCH_MAX_WAIT_S)) &&
      (m_next_search_s[l_i] == 0)) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // port to announce: our listen port, or 0 (search
  // only, no announce) if not accepting connections
  // -------------------------------------------------
  int l_port = m_session.get_ext_port();
  if (m_session.get_peer_mgr().get_no_accept()) {
    l_port = 0;
  }
  int l_fs;
  l_fs = m_dhsco->search(m_session.get_info_hash(), l_port, a_af, dht_cb, this);
  if (l_fs != NTRNT_STATUS_OK) {
    // eg no buckets for family -retry later
    m_next_search_s[l_i] = l_now_s + _DHT_RESEARCH_NEED_PEERS_S;
    return NTRNT_STATUS_OK;
  }
  TRC_DEBUG("dht search started (af: %d) [good nodes: %d] [port: %d]", a_af,
            l_good, l_port);
  m_search_active[l_i] = true;
  m_search_start_s[l_i] = l_now_s;
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: search completed -schedule the next one: soon while short of
//!           peers, otherwise at the healthy re-announce interval.
//! \return:  NA
//! \param:   a_af: AF_INET or AF_INET6
//! ----------------------------------------------------------------------------
void dht_mgr::search_done(int a_af) {
  int l_i = (a_af == AF_INET) ? 0 : 1;
  uint64_t l_now_s = get_time_s();
  m_search_active[l_i] = false;
  size_t l_conn = m_session.get_peer_mgr().get_stat_num_connected();
  uint64_t l_wait = _DHT_RESEARCH_HEALTHY_S;
  if (l_conn < (NTRNT_SESSION_MAX_CONNS / 2)) {
    l_wait = _DHT_RESEARCH_NEED_PEERS_S;
  }
  m_next_search_s[l_i] = l_now_s + l_wait;
  TRC_DEBUG("dht search done (af: %d) -next in %lu s", a_af,
            (unsigned long)l_wait);
}
//! ----------------------------------------------------------------------------
//! \details: persist routing table for faster bootstrap next run.  Skipped
//!           if the table is empty (don't clobber good state after a short or
//!           failed run).  Written to a temp file then renamed into place so a
//!           crash mid-write can't leave a truncated file.
//! \return:  NTRNT_STATUS_OK on success or nothing to do
//! \param:   NA
//! ----------------------------------------------------------------------------
int32_t dht_mgr::save_state(void) {
  if (!m_dhsco || m_state_file.empty()) {
    return NTRNT_STATUS_OK;
  }
  int l_nodes = 0;
  for (int l_af : {AF_INET, AF_INET6}) {
    int l_good = 0;
    int l_dubious = 0;
    int l_cached = 0;
    int l_incoming = 0;
    m_dhsco->status(l_af, &l_good, &l_dubious, &l_cached, &l_incoming);
    l_nodes += l_good + l_dubious;
  }
  if (!l_nodes) {
    TRC_DEBUG("dht routing table empty -not saving state");
    return NTRNT_STATUS_OK;
  }
  std::string l_dir = m_state_file.substr(0, m_state_file.rfind('/'));
  if (_mkdir_p(l_dir) != NTRNT_STATUS_OK) {
    return NTRNT_STATUS_ERROR;
  }
  std::string l_tmp = m_state_file + ".tmp." + std::to_string(::getpid());
  int32_t l_s;
  l_s = m_dhsco->save(l_tmp);
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("saving dht state to: %s", l_tmp.c_str());
    ::unlink(l_tmp.c_str());
    return NTRNT_STATUS_ERROR;
  }
  if (::rename(l_tmp.c_str(), m_state_file.c_str()) != 0) {
    TRC_ERROR("renaming %s -> %s. Reason: %s", l_tmp.c_str(),
              m_state_file.c_str(), strerror(errno));
    ::unlink(l_tmp.c_str());
    return NTRNT_STATUS_ERROR;
  }
  TRC_DEBUG("saved dht state to: %s [NODES: %d]", m_state_file.c_str(),
            l_nodes);
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t dht_mgr::periodic(void) {
  int32_t l_s;
  // -------------------------------------------------
  // call periodic
  // -------------------------------------------------
  time_t l_to_sleep;
  l_s = m_dhsco->periodic((const void*)nullptr, (size_t)0,
                          (const struct sockaddr*)nullptr, 0, &l_to_sleep,
                          dht_cb, this);
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("performing dht_periodic.");
    return NTRNT_STATUS_ERROR;
  }
  // -------------------------------------------------
  // fire again
  // -------------------------------------------------
  void* l_timer = NULL;
  l_s = m_session.add_timer((uint32_t)(l_to_sleep * 1000), _periodic,
                            (void*)this, &l_timer);
  UNUSED(l_s);
  // TODO Check status...
  return NTRNT_STATUS_OK;
}
}  // namespace ns_ntrnt
