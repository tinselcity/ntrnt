//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
#include "core/pickr.h"
#include <string.h>
#include <algorithm>
#include "core/info_pickr.h"
#include "core/peer.h"
#include "core/session.h"
#include "ntrnt/def.h"
#include "support/btfield.h"
#include "support/nbq.h"
#include "support/ndebug.h"
#include "support/sha1.h"
#include "support/time_util.h"
#include "support/trace.h"
#include "support/util.h"
namespace ns_ntrnt {
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
pickr::pickr(session& a_session)
    : m_init(false),
      m_session(a_session),
      m_mode(MODE_RANDOM),
      //m_inflight_map(),
      m_block_rqst_map(),
      m_blocks_missing(0),
      m_info_length(0),
      m_info_piece_length(0),
      m_info_pieces(nullptr),
      m_pieces(),
      m_blocks_vec(),
      m_complete(false),
      m_stub(),
      m_stat_rm_br_expired(0),
      m_stat_rm_br_ctx(0),
      m_stat_rm_br_block(0),
      m_stat_num_blocks_rqstd(0),
      m_stat_num_blocks_recvd(0),
      m_stat_endgame_rqsts(0),
      m_stat_cancels(0) {}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
pickr::~pickr(void) {
  // -------------------------------------------------
  // cleanup blocks
  // -------------------------------------------------
  for (auto&& i_b : m_blocks_vec) {
    if (i_b) {
      delete i_b;
      i_b = nullptr;
    }
  }
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t pickr::init(info_pickr& a_info_pickr) {
  if (m_init) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // set blocks bitfields
  // -------------------------------------------------
  m_info_pieces = &(a_info_pickr.get_info_pieces());
  m_info_length = (size_t)a_info_pickr.get_info_length();
  m_info_piece_length = (size_t)a_info_pickr.get_info_piece_length();
  m_pieces.set_size(m_info_pieces->size());
  for (size_t i_idx = 0; i_idx < m_pieces.get_size(); ++i_idx) {
    size_t l_len = m_info_piece_length;
    if (i_idx == (m_pieces.get_size() - 1)) {
      size_t l_t_pmod = m_info_length % m_info_piece_length;
      if (l_t_pmod) {
        l_len = l_t_pmod;
      }
    }
    blocks_t* l_bs = new blocks_t(l_len);
    m_blocks_vec.push_back(l_bs);
  }
  // -------------------------------------------------
  // init stub
  // -------------------------------------------------
  int32_t l_s;
  l_s = m_stub.init(a_info_pickr.get_info_name(), m_info_length,
                    a_info_pickr.get_info_files());
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("performing files init");
    return NTRNT_STATUS_ERROR;
  }
  m_init = true;
  // -------------------------------------------------
  // validate
  // -------------------------------------------------
  // -------------------------------------------------
  // progress reporting: only once the check has run
  // long enough to be noticeable (fresh downloads hit
  // EOF immediately and report nothing), then at most
  // every _CHECK_PROGRESS_INTERVAL_MS
  // -------------------------------------------------
#define _CHECK_PROGRESS_DELAY_MS 250
#define _CHECK_PROGRESS_INTERVAL_MS 200
  check_progress_cb_t l_cb = m_session.get_check_progress_cb();
  void* l_cb_ctx = m_session.get_check_progress_ctx();
  uint64_t l_start_ms = get_time_ms();
  uint64_t l_last_ms = 0;
  bool l_reported = false;
  size_t l_total = m_pieces.get_size();
  size_t l_valid = 0;
  size_t l_done = 0;
  for (size_t i_idx = 0; i_idx < l_total; ++i_idx) {
    // -----------------------------------------
    // abort promptly on stop (ctrl-c) -hashing
    // a large existing download can take a while
    // -----------------------------------------
    if (m_session.get_stop_requested()) {
      TRC_DEBUG("stop requested -aborting piece validation");
      if (l_cb && l_reported) {
        l_cb(l_cb_ctx, l_done, l_total, l_valid, true);
      }
      return NTRNT_STATUS_OK;
    }
    bool l_f = false;
    l_f = validate_piece(i_idx);
    if (l_f) {
      m_pieces.set(i_idx, true);
      ++l_valid;
    }
    l_done = i_idx + 1;
    if (l_cb) {
      uint64_t l_now_ms = get_time_ms();
      if ((l_now_ms >= (l_start_ms + _CHECK_PROGRESS_DELAY_MS)) &&
          (l_now_ms >= (l_last_ms + _CHECK_PROGRESS_INTERVAL_MS))) {
        l_cb(l_cb_ctx, l_done, l_total, l_valid, false);
        l_last_ms = l_now_ms;
        l_reported = true;
      }
    }
  }
  if (l_cb && l_reported) {
    l_cb(l_cb_ctx, l_done, l_total, l_valid, true);
  }
  // -------------------------------------------------
  // count blocks still to fetch
  // -------------------------------------------------
  m_blocks_missing = 0;
  for (size_t i_idx = 0; i_idx < l_total; ++i_idx) {
    if (!m_pieces.test(i_idx)) {
      btfield& l_bf = m_blocks_vec[i_idx]->m_btfield;
      m_blocks_missing += l_bf.get_size() - l_bf.get_count();
    }
  }
  if (m_pieces.has_all()) {
    TRC_DEBUG("has all pieces");
    m_complete = true;
  }
  // -------------------------------------------------
  // done
  // -------------------------------------------------
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
void pickr::set_mode(mode_t a_mode) {
  m_mode = a_mode;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t pickr::write(nbq& a_nbq, uint32_t a_idx, uint32_t a_off,
                     uint32_t a_len) {
  // -------------------------------------------------
  // block reading from nbq -up to length
  // -------------------------------------------------
  if (!a_len) {
    return NTRNT_STATUS_OK;
  }
  size_t l_off = (size_t)(a_idx) * (size_t)m_info_piece_length + a_off;
  size_t l_read = 0;
  size_t l_total_read_avail = a_nbq.read_avail();
  size_t l_left = (a_len > l_total_read_avail) ? l_total_read_avail : a_len;
  while (l_left) {
    size_t l_read_avail = a_nbq.b_read_avail();
    size_t l_read_size = (l_left > l_read_avail) ? l_read_avail : l_left;
    int32_t l_s;
    l_s = m_stub.write((const uint8_t*)a_nbq.b_read_ptr(), l_off, l_read_size);
    if (l_s != NTRNT_STATUS_OK) {
      TRC_ERROR("performing stub write");
      return NTRNT_STATUS_ERROR;
    }
    l_off += l_read_size;
    a_nbq.b_read_incr(l_read_size);
    l_left -= l_read_size;
    l_read += l_read_size;
  }
  a_nbq.shrink();
  UNUSED(l_read);
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
bool pickr::validate_piece(uint32_t a_piece) {
  if (!m_init) {
    return false;
  }
  if (!m_info_pieces) {
    TRC_ERROR("info pieces == null");
    return false;
  }
  // -------------------------------------------------
  // sanity check len
  // -------------------------------------------------
  const id_vector_t& l_ids = (*m_info_pieces);
  uint32_t l_num_pieces = l_ids.size();
  size_t l_size = (size_t)m_info_length;
  if (a_piece >= l_num_pieces) {
    TRC_ERROR("piece[%u] > number of pieces[%u]", a_piece, l_num_pieces);
    return false;
  }
  // -------------------------------------------------
  // calculate offset/length of piece
  // -------------------------------------------------
  size_t l_off = (size_t)(m_info_piece_length * (size_t)a_piece);
  size_t l_len = (size_t)m_info_piece_length;
  // -------------------------------------------------
  // last piece
  // -------------------------------------------------
  if (a_piece == (l_num_pieces - 1)) {
    size_t l_mod = l_size % m_info_piece_length;
    if (l_mod) {
      l_len = l_mod;
    }
  }
  // -------------------------------------------------
  // calc sha1
  // -------------------------------------------------
  const id_t& l_sha1_exp = l_ids[a_piece];
  id_t l_sha1_act;
  if (m_stub.calc_sha1(l_sha1_act, l_off, l_len) != NTRNT_STATUS_OK) {
    // short / missing data -piece not present
    return false;
  }
  // -------------------------------------------------
  // compare
  // -------------------------------------------------
  int l_s;
  l_s = memcmp(l_sha1_act.m_data, l_sha1_exp.m_data, sizeof(l_sha1_exp));
  // -------------------------------------------------
  // invalid
  // -------------------------------------------------
  if (l_s != 0) {
    //TRC_ERROR("invalid sha1[piece: %u] actual: %s != expected: %s",
    //          a_piece,
    //          id2str(l_sha1_act).c_str(),
    //          id2str(l_sha1_exp).c_str());
    return false;
  }
  return true;
}
//! ----------------------------------------------------------------------------
//! \details: rm all of a peer's requests -ie if peer choked or was deleted.
//!           Other peers' requests for the same blocks (endgame) are kept.
//! \return:  NTRNT_STATUS_OK on success
//! \param:   a_ctx:  peer
//! \param:   ao_vec: removed requests
//! ----------------------------------------------------------------------------
int32_t pickr::rm_ctx(void* a_ctx, block_rqst_vec_t& ao_vec) {
  if (!a_ctx) {
    TRC_ERROR("ctx == null");
    return NTRNT_STATUS_ERROR;
  }
  peer* l_p = (peer*)a_ctx;
  uint32_t l_cnt = 0;
  auto i_br = m_block_rqst_map.begin();
  while (i_br != m_block_rqst_map.end()) {
    block_rqst_list_t& l_list = i_br->second;
    auto i_r = l_list.begin();
    while (i_r != l_list.end()) {
      if (i_r->m_ctx == a_ctx) {
        ++m_stat_rm_br_ctx;
        ao_vec.push_back(*i_r);
        i_r = l_list.erase(i_r);
        if (l_p->m_num_block_rqst_inflight > 0) {
          --(l_p->m_num_block_rqst_inflight);
        }
        ++l_cnt;
      } else {
        ++i_r;
      }
    }
    if (l_list.empty()) {
      i_br = m_block_rqst_map.erase(i_br);
    } else {
      ++i_br;
    }
  }
  if (l_cnt) {
    TRC_WARN("[PEER: %p] REMOVE [BLOCK_REQUESTS: %d]", a_ctx, l_cnt);
  }
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: rm requests older than NTRNT_SESSION_PEER_INFLIGHT_EXPIRES_MS
//! \return:  NTRNT_STATUS_OK on success
//! \param:   ao_vec: removed requests
//! ----------------------------------------------------------------------------
int32_t pickr::rm_expired(block_rqst_vec_t& ao_vec) {
  uint64_t l_now_ms = get_time_ms();
  uint32_t l_cnt = 0;
  auto i_br = m_block_rqst_map.begin();
  while (i_br != m_block_rqst_map.end()) {
    block_rqst_list_t& l_list = i_br->second;
    auto i_r = l_list.begin();
    while (i_r != l_list.end()) {
      if (l_now_ms >
          (i_r->m_time_ms + NTRNT_SESSION_PEER_INFLIGHT_EXPIRES_MS)) {
        peer* l_peer = (peer*)(i_r->m_ctx);
        if (l_peer) {
          l_peer->stat_add_br_expired(1);
          if (l_peer->m_num_block_rqst_inflight > 0) {
            --(l_peer->m_num_block_rqst_inflight);
          }
        }
        ++m_stat_rm_br_expired;
        ao_vec.push_back(*i_r);
        i_r = l_list.erase(i_r);
        ++l_cnt;
      } else {
        ++i_r;
      }
    }
    if (l_list.empty()) {
      i_br = m_block_rqst_map.erase(i_br);
    } else {
      ++i_br;
    }
  }
  if (l_cnt) {
    TRC_WARN("[PEER: %p] EXPIRE [BLOCK_REQUESTS: %d]", nullptr, l_cnt);
  }
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
#if 0
void pickr::display(void)
{
        size_t i_br_idx = 0;
        for (auto && i_br : m_block_rqst_map)
        {
                block_rqst_t& l_br = i_br.second;
                NDBG_OUTPUT("BLOCK_REQUEST [%8lu] [key: 0x%16lX] (inflight):\n",
                            i_br_idx,
                            i_br.first);
                NDBG_OUTPUT(": ctx:  %p\n",  l_br.m_ctx);
                NDBG_OUTPUT(": idx:  %u\n",  l_br.m_idx);
                NDBG_OUTPUT(": off:  %u\n",  l_br.m_off);
                NDBG_OUTPUT(": len:  %u\n",  l_br.m_len);
                NDBG_OUTPUT(": time: %lu\n", l_br.m_time_ms);
                ++i_br_idx;
        }
}
#endif
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
#if 0
void pickr::display_pending(void* a_ctx)
{
        uint64_t l_now_ms = get_time_ms();
        for (auto && i_br : m_block_rqst_map)
        {
                block_rqst_t& l_br = i_br.second;
                if (l_br.m_ctx == a_ctx)
                {
                        NDBG_OUTPUT("PENDING BLOCK_REQUEST [PIECE: %6u] [BLOCK: %4u] [LEFT: %6ld ms]\n",
                                    l_br.m_idx,
                                    l_br.m_off/NTRNT_TORRENT_BLOCK_SIZE,
                                    (int64_t)(l_br.m_time_ms+NTRNT_SESSION_PEER_INFLIGHT_EXPIRES_MS) - (int64_t)l_now_ms);
                }
        }
}
#endif
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
#if 0
void pickr::display_stats(void)
{
        NDBG_OUTPUT("[PICKR] removed by: [EXPIRED: %6lu] [CTX: %6lu] [BLOCK: %6lu]\n",
                    m_stat_rm_br_expired,
                    m_stat_rm_br_ctx,
                    m_stat_rm_br_block);
}
#endif
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t pickr::request_blocks(void) {
  if (!m_init) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // expire old block requests
  // -------------------------------------------------
  int32_t l_s;
  block_rqst_vec_t l_brv;
  l_s = rm_expired(l_brv);
  UNUSED(l_s);
  UNUSED(l_brv);
  // -------------------------------------------------
  // if done...
  // -------------------------------------------------
  if (m_complete) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  //  for each active
  // -------------------------------------------------
  peer_vec_t& l_swarm = m_session.get_peer_mgr().get_peer_connected_vec();
  for (auto&& i_p : l_swarm) {
    if (!i_p) {
      continue;
    }
    peer* l_peer = i_p;
    // -----------------------------------------
    // request more
    // -----------------------------------------
    l_s = peer_request_more(*l_peer);
    if (l_s != NTRNT_STATUS_OK) {
      TRC_ERROR("performing peer_request_more");
      continue;
    }
  }
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
bool pickr::peer_is_interesting(peer& a_peer) {
  btfield& l_ph = a_peer.get_btp_pieces_have();
  for (size_t i_p = 0; i_p < m_pieces.get_size(); ++i_p) {
    if (!m_pieces.test(i_p) && l_ph.test(i_p)) {
      return true;
    }
  }
  return false;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t pickr::peer_request_more(peer& a_peer) {
  int32_t l_s;
  // -------------------------------------------------
  // check is connected
  // -------------------------------------------------
  if (a_peer.get_state() != peer::STATE_CONNECTED) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // get is interesting
  // -------------------------------------------------
  bool l_is_interesting = peer_is_interesting(a_peer);
  // -------------------------------------------------
  // if empty peer doesn't appear to have anything
  // of interest so relay
  // -------------------------------------------------
  if (!l_is_interesting && a_peer.get_btp_am_interested()) {
    a_peer.m_btp_am_interested = false;
    l_s = a_peer.btp_send_not_interested();
    if (l_s != NTRNT_STATUS_OK) {
      TRC_ERROR("performing btp_send_interested");
      return NTRNT_STATUS_ERROR;
    }
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // skip if choking
  // -------------------------------------------------
  if (a_peer.get_btp_peer_choking() || !a_peer.get_btp_am_interested()) {
    // -----------------------------------------
    // if is interesting and haven't already
    // expressed interest -send interested
    // -----------------------------------------
    if (l_is_interesting && !a_peer.get_btp_am_interested()) {
      a_peer.m_btp_am_interested = true;
      l_s = a_peer.btp_send_interested();
      if (l_s != NTRNT_STATUS_OK) {
        TRC_ERROR("performing btp_send_interested");
        return NTRNT_STATUS_ERROR;
      }
      return NTRNT_STATUS_OK;
    }
    // -----------------------------------------
    // send keep-alive if nothing else
    // -----------------------------------------
    a_peer.btp_send_keepalive();
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // calculate num blocks can request
  // -------------------------------------------------
  block_rqst_vec_t l_blk_rqst_vec;
  l_s = get_block_rqsts(l_blk_rqst_vec, a_peer, a_peer.get_btp_pieces_have());
  if (l_s == NTRNT_STATUS_ERROR) {
    TRC_ERROR("performing pickr get blocks");
    return NTRNT_STATUS_ERROR;
  }
  // -------------------------------------------------
  // make requests
  // -------------------------------------------------
  for (auto&& i_b : l_blk_rqst_vec) {
    ++m_stat_num_blocks_rqstd;
    l_s = a_peer.btp_send_request(i_b.m_idx, i_b.m_off, i_b.m_len);
    if (l_s != NTRNT_STATUS_OK) {
      TRC_ERROR("performing peer btp_send_request");
      return NTRNT_STATUS_ERROR;
    }
  }
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t pickr::get_block_rqsts(block_rqst_vec_t& ao_vec, peer& a_peer,
                               const btfield& a_btfield) {
  // -------------------------------------------------
  // pipeline depth from peer's measured rate (capped by
  // peer's advertised reqq) -slow peers hold few blocks
  // -------------------------------------------------
  uint32_t l_target = a_peer.m_rqst_window.target(a_peer.get_ltep_reqq());
  if (a_peer.m_num_block_rqst_inflight >= l_target) {
    // at/over target (eg peer lowered reqq) -nothing to add
    return NTRNT_STATUS_OK;
  }
  uint32_t l_max = l_target - (uint32_t)a_peer.m_num_block_rqst_inflight;
  // -------------------------------------------------
  // - find list of candidate pieces from intersection
  //   of torrent need and peer have (vector)
  // - shuffle vector
  // - loop over vector of pieces until populated max
  //   block requests
  //   - log rqsts created
  //   - increment inflight
  // -------------------------------------------------
  // -------------------------------------------------
  // find candidate list
  // -------------------------------------------------
  typedef struct _pb {
    uint32_t m_piece;
    uint32_t m_need;
    _pb() : m_piece(0), m_need(0) {}
    bool operator<(const _pb& that) const { return m_need < that.m_need; }
  } _pb_t;
  typedef std::vector<_pb_t> _piece_vec_t;
  _piece_vec_t l_pv;
  // -------------------------------------------------
  // sanity check size
  // -------------------------------------------------
  if (m_pieces.get_size() != a_btfield.get_size()) {
    TRC_ERROR("torrent peer bitfield size mismatch");
    return NTRNT_STATUS_ERROR;
  }
  for (size_t i_p = 0; i_p < m_pieces.get_size(); ++i_p) {
    // if don't have locally but peer does...
    if (!m_pieces.test(i_p) && a_btfield.test(i_p)) {
      // TODO len check!!!
      blocks_t& l_blks = *(m_blocks_vec[i_p]);
      _pb_t l_pb;
      l_pb.m_piece = i_p;
      l_pb.m_need = l_blks.m_btfield.get_size() - l_blks.m_btfield.get_count();
      l_pv.push_back(l_pb);
    }
  }
  // -------------------------------------------------
  // check if empty
  // -------------------------------------------------
  if (l_pv.empty()) {
    return NTRNT_STATUS_OK;
  }
  // -------------------------------------------------
  // shuffle
  // -------------------------------------------------
  std::random_shuffle(l_pv.begin(), l_pv.end());
  std::sort(l_pv.begin(), l_pv.end());
  // -------------------------------------------------
  // TODO consider sorting by blocks needed???
  // -------------------------------------------------
  // -------------------------------------------------
  // loop over vector of pieces until populated max
  // block requests
  // -------------------------------------------------
  for (auto&& i_p : l_pv) {
    // -----------------------------------------
    // get blocks for piece
    // -----------------------------------------
    // TODO len check!!!
    blocks_t& l_bs = *(m_blocks_vec[i_p.m_piece]);
    if (!l_bs.m_btfield.get_size()) {
      TRC_ERROR("empty bitfield");
      return NTRNT_STATUS_ERROR;
    }
    btfield& l_bf = l_bs.m_btfield;
    // -----------------------------------------
    // for each block
    // -----------------------------------------
    for (size_t i_b = 0; i_b < l_bf.get_size(); ++i_b) {
      uint32_t l_idx = i_p.m_piece;
      // ---------------------------------
      // skip has
      // ---------------------------------
      if (l_bf.test(i_b)) {
        continue;
      }
      // ---------------------------------
      // generate key
      // ---------------------------------
      uint64_t l_key = (((uint64_t)l_idx << 32)) | ((uint64_t)(i_b));
      // ---------------------------------
      // check for  inflight
      // ---------------------------------
      // TODO adjust for endgame
      // ---------------------------------
      auto i_brl = m_block_rqst_map.find(l_key);
      if (i_brl != m_block_rqst_map.end()) {
        continue;
      }
      // ---------------------------------
      // new entry
      // ---------------------------------
      block_rqst_t l_br;
      l_br.m_ctx = &a_peer;
      l_br.m_idx = l_idx;
      l_br.m_off = i_b * NTRNT_TORRENT_BLOCK_SIZE;
      l_br.m_len = block_len(l_idx, i_b);
      l_br.m_time_ms = get_time_ms();
      // ---------------------------------
      // append to output
      // ---------------------------------
      ao_vec.push_back(l_br);
      // ---------------------------------
      // insert into map for tracking
      // ---------------------------------
      m_block_rqst_map[l_key].push_back(l_br);
      ++a_peer.m_num_block_rqst_inflight;
      // ---------------------------------
      // bookeeping
      // ---------------------------------
      --l_max;
      if (l_max <= 0) {
        return NTRNT_STATUS_OK;
      }
    }
  }
  // -------------------------------------------------
  // endgame: every missing block is already requested
  // -double up on the longest outstanding ones
  // -------------------------------------------------
  if (in_endgame()) {
    get_endgame_rqsts(ao_vec, a_peer, a_btfield, l_max);
  }
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: in endgame when every missing block has at least one request
//! \return:  true if in endgame
//! ----------------------------------------------------------------------------
bool pickr::in_endgame(void) {
  return (m_blocks_missing > 0) &&
         (m_block_rqst_map.size() >= m_blocks_missing);
}
//! ----------------------------------------------------------------------------
//! \details: length of block (last block of piece may be short)
//! \return:  length in bytes
//! \param:   a_idx: piece, a_blk: block in piece
//! ----------------------------------------------------------------------------
uint32_t pickr::block_len(uint32_t a_idx, uint32_t a_blk) {
  blocks_t& l_bs = *(m_blocks_vec[a_idx]);
  if (a_blk == (l_bs.m_btfield.get_size() - 1)) {
    uint32_t l_mod = l_bs.m_len % NTRNT_TORRENT_BLOCK_SIZE;
    if (l_mod) {
      return l_mod;
    }
  }
  return NTRNT_TORRENT_BLOCK_SIZE;
}
//! ----------------------------------------------------------------------------
//! \details: endgame -request blocks already outstanding to other peers.
//!           Oldest outstanding first (most likely stuck), never to a peer
//!           already asked, at most NTRNT_SESSION_ENDGAME_MAX_RQSTRS peers
//!           per block.
//! \return:  number of requests added
//! \param:   TODO
//! ----------------------------------------------------------------------------
uint32_t pickr::get_endgame_rqsts(block_rqst_vec_t& ao_vec, peer& a_peer,
                                  const btfield& a_btfield, uint32_t a_max) {
  typedef std::pair<uint64_t, key_t> _cand_t;
  std::vector<_cand_t> l_cands;
  for (auto&& i_br : m_block_rqst_map) {
    const block_rqst_list_t& l_list = i_br.second;
    if (l_list.size() >= NTRNT_SESSION_ENDGAME_MAX_RQSTRS) {
      continue;
    }
    uint32_t l_idx = (uint32_t)(i_br.first >> 32);
    if (!a_btfield.test(l_idx)) {
      continue;
    }
    bool l_mine = false;
    uint64_t l_oldest = UINT64_MAX;
    for (auto&& i_r : l_list) {
      if (i_r.m_ctx == (void*)&a_peer) {
        l_mine = true;
        break;
      }
      l_oldest = std::min(l_oldest, i_r.m_time_ms);
    }
    if (l_mine) {
      continue;
    }
    l_cands.push_back(_cand_t(l_oldest, i_br.first));
  }
  std::sort(l_cands.begin(), l_cands.end());
  uint32_t l_added = 0;
  for (auto&& i_c : l_cands) {
    if (l_added >= a_max) {
      break;
    }
    uint32_t l_idx = (uint32_t)(i_c.second >> 32);
    uint32_t l_blk = (uint32_t)(i_c.second & 0xFFFFFFFF);
    block_rqst_t l_br;
    l_br.m_ctx = &a_peer;
    l_br.m_idx = l_idx;
    l_br.m_off = l_blk * NTRNT_TORRENT_BLOCK_SIZE;
    l_br.m_len = block_len(l_idx, l_blk);
    l_br.m_time_ms = get_time_ms();
    ao_vec.push_back(l_br);
    m_block_rqst_map[i_c.second].push_back(l_br);
    ++a_peer.m_num_block_rqst_inflight;
    ++m_stat_endgame_rqsts;
    ++l_added;
  }
  if (l_added) {
    m_mode = MODE_ENDGAME;
  }
  return l_added;
}
//! ----------------------------------------------------------------------------
//! \details: piece failed hash check -forget its blocks so it is fetched
//!           again
//! \return:  none
//! \param:   a_idx: piece
//! ----------------------------------------------------------------------------
void pickr::reset_piece(uint32_t a_idx) {
  btfield& l_bf = m_blocks_vec[a_idx]->m_btfield;
  m_blocks_missing += l_bf.get_count();
  l_bf.clear_all();
}
//! ----------------------------------------------------------------------------
//! \details: TODO
//! \return:  TODO
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t pickr::get_piece(peer* a_peer, uint32_t a_idx, uint32_t a_off,
                         uint32_t a_len, nbq* a_q) {
  // -------------------------------------------------
  // check if has
  // -------------------------------------------------
  if (!m_pieces.test(a_idx)) {
    return NTRNT_STATUS_ERROR;
  }
  // -------------------------------------------------
  // get offset
  // -------------------------------------------------
  size_t l_off = a_idx * m_info_piece_length + a_off;
  if ((l_off + a_len) > m_info_length) {
    TRC_ERROR("requested piece+offset+len > size of torrent");
    return NTRNT_STATUS_ERROR;
  }
  // -------------------------------------------------
  // return ptr to data
  // TODO fix for multifile
  // -------------------------------------------------
  int32_t l_s;
  l_s = m_stub.read(a_q, l_off, a_len);
  if (l_s != NTRNT_STATUS_OK) {
    TRC_ERROR("performing stub read: [Q: %p] [OFF: %u] [LEN: %u]", a_q,
              (unsigned int)l_off, a_len);
    return NTRNT_STATUS_ERROR;
  }
  return NTRNT_STATUS_OK;
}
//! ----------------------------------------------------------------------------
//! \details: block received from peer
//! \return:  NTRNT_STATUS_OK on success, NTRNT_STATUS_ERROR on bad message
//!           (caller drops peer)
//! \param:   TODO
//! ----------------------------------------------------------------------------
int32_t pickr::recv_piece(peer* a_peer, nbq& a_q, uint32_t a_idx,
                          uint32_t a_off, uint32_t a_len) {
  ++m_stat_num_blocks_recvd;
  if (a_q.read_avail() < a_len) {
    TRC_ERROR("read avail < len");
    return NTRNT_STATUS_ERROR;
  }
  // -------------------------------------------------
  // validate index/offset/length from network before
  // using them -a bad one would index past the piece
  // table or write over other (verified) pieces
  // -------------------------------------------------
  if (a_idx >= m_blocks_vec.size()) {
    TRC_ERROR("piece index out of range: %u", a_idx);
    return NTRNT_STATUS_ERROR;
  }
  blocks_t& l_bs = *(m_blocks_vec[a_idx]);
  uint32_t l_block = a_off / NTRNT_TORRENT_BLOCK_SIZE;
  if (((a_off % NTRNT_TORRENT_BLOCK_SIZE) != 0) ||
      (l_block >= l_bs.m_btfield.get_size()) ||
      (a_len != block_len(a_idx, l_block))) {
    TRC_ERROR("bad block: [PIECE: %u] [OFF: %u] [LEN: %u]", a_idx, a_off,
              a_len);
    return NTRNT_STATUS_ERROR;
  }
  int32_t l_s;
  bool l_new_piece = false;
  uint64_t l_key = (((uint64_t)a_idx << 32)) | ((uint64_t)(l_block));
  // -------------------------------------------------
  // block accepting/recv strategy is a:
  // "liberal in what is accepted and strict in what
  //  is tracked" approach.
  // This is due to observed behavior in peers that
  // send a choke but then respond with the previous
  // block requests.
  // -------------------------------------------------
  // -------------------------------------------------
  // discard if already have block (or whole piece,
  // eg verified from disk at startup)
  // -------------------------------------------------
  if (m_pieces.test(a_idx) || l_bs.m_btfield.test(l_block)) {
    a_q.discard(a_len);
  }
  // -------------------------------------------------
  // write
  // -------------------------------------------------
  else {
    l_s = write(a_q, a_idx, a_off, a_len);
    if (l_s != NTRNT_STATUS_OK) {
      TRC_ERROR("performing torrent write");
      return NTRNT_STATUS_ERROR;
    }
    l_bs.m_btfield.set(l_block, true);
    if (m_blocks_missing > 0) {
      --m_blocks_missing;
    }
    // -----------------------------------------
    // piece complete -validate
    // -----------------------------------------
    if (l_bs.m_btfield.has_all()) {
      if (!validate_piece(a_idx)) {
        // -----------------------------
        // bad data from some peer -fetch
        // the piece again rather than
        // leaving it stuck forever
        // -----------------------------
        TRC_WARN("piece %u failed hash check -re-requesting", a_idx);
        reset_piece(a_idx);
      } else {
        m_pieces.set(a_idx, true);
        if (m_pieces.has_all()) {
          m_complete = true;
        }
        l_new_piece = true;
      }
    }
  }
  // -------------------------------------------------
  // broadcast have to swarm if got new piece
  // -------------------------------------------------
  if (l_new_piece) {
    peer_vec_t& l_pc = m_session.get_peer_mgr().get_peer_connected_vec();
    for (auto&& i_p : l_pc) {
      if (!i_p) {
        continue;
      }
      peer* l_peer = i_p;
      if (l_peer->get_state() != peer::STATE_CONNECTED) {
        continue;
      }
      l_s = l_peer->btp_send_have(a_idx);
      if (l_s != NTRNT_STATUS_OK) {
        TRC_ERROR("performing peer btp send have");
        return NTRNT_STATUS_ERROR;
      }
    }
  }
  // -------------------------------------------------
  // br tracking -block is no longer missing, so drop
  // every request for it. Only count against a peer
  // if it was that peer's outstanding request (late
  // blocks were uncounted when request was dropped).
  // Cancel the other peers' (endgame) duplicates.
  // -------------------------------------------------
  auto i_br = m_block_rqst_map.find(l_key);
  if (i_br != m_block_rqst_map.end()) {
    for (auto&& i_r : i_br->second) {
      peer* l_rp = (peer*)i_r.m_ctx;
      if (!l_rp) {
        continue;
      }
      if (l_rp->m_num_block_rqst_inflight > 0) {
        --(l_rp->m_num_block_rqst_inflight);
      }
      if ((l_rp != a_peer) && (l_rp->get_state() == peer::STATE_CONNECTED)) {
        l_s = l_rp->btp_send_cancel(i_r.m_idx, i_r.m_off, i_r.m_len);
        UNUSED(l_s);
        ++m_stat_cancels;
      }
    }
    m_block_rqst_map.erase(i_br);
  }
  a_peer->m_rqst_window.on_block();
  // -------------------------------------------------
  // if inflight < low water -request more
  // -------------------------------------------------
  if (!m_complete && (a_peer->m_num_block_rqst_inflight <
                      NTRNT_SESSION_PEER_INFLIGHT_LOW_WATER)) {
    l_s = peer_request_more(*a_peer);
    if (l_s != NTRNT_STATUS_OK) {
      TRC_ERROR("performing peer_request_more");
      return NTRNT_STATUS_ERROR;
    }
  }
  return NTRNT_STATUS_OK;
}
}  // namespace ns_ntrnt
