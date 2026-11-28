#ifndef _NTRNT_PICKR_H
#define _NTRNT_PICKR_H
//! ----------------------------------------------------------------------------
//! includes
//! ----------------------------------------------------------------------------
#include <core/stub.h>
#include <stdint.h>
#include <support/btfield.h>
#include <list>
#include <unordered_map>
#include <vector>
#include "ntrnt/def.h"
namespace ns_ntrnt {
//! ----------------------------------------------------------------------------
//! internal fwd decl's
//! ----------------------------------------------------------------------------
class info_pickr;
class nbq;
class peer;
class session;
class stub;
//! ----------------------------------------------------------------------------
//! blocks
//! ----------------------------------------------------------------------------
typedef struct _blocks {
  size_t m_len;
  btfield m_btfield;
  _blocks(size_t a_len) : m_len(a_len), m_btfield() {
    size_t l_nb = (size_t)(m_len / NTRNT_TORRENT_BLOCK_SIZE) +
                  ((m_len % NTRNT_TORRENT_BLOCK_SIZE) != 0);
    m_btfield.set_size(l_nb);
  }
} blocks_t;
typedef std::vector<blocks_t*> blocks_vec_t;
//! ----------------------------------------------------------------------------
//! \block_rqst
//! ----------------------------------------------------------------------------
typedef struct _block_rqst {
  void* m_ctx;
  uint32_t m_idx;
  uint32_t m_off;
  uint32_t m_len;
  uint64_t m_time_ms;
  _block_rqst() : m_ctx(nullptr), m_idx(0), m_off(0), m_len(0), m_time_ms(0) {}
} block_rqst_t;
typedef std::vector<block_rqst_t> block_rqst_vec_t;
// outstanding requests for one block -more than one only in endgame
typedef std::vector<block_rqst_t> block_rqst_list_t;
//! ----------------------------------------------------------------------------
//! \class pickr
//! ----------------------------------------------------------------------------
class pickr {
 public:
  // -------------------------------------------------
  // key <piece(uint32) << 32 | block(uint32)
  // -------------------------------------------------
  typedef uint64_t key_t;
  // -------------------------------------------------
  // types
  // -------------------------------------------------
  typedef enum {
    MODE_RANDOM = 0,  // default
    MODE_SEQUENTIAL,
    MODE_ENDGAME
  } mode_t;
  // -------------------------------------------------
  // counts
  // -------------------------------------------------
  typedef std::unordered_map<key_t, block_rqst_list_t> block_rqst_map_t;
  // -------------------------------------------------
  // public methods
  // -------------------------------------------------
  pickr(session& a_session);
  ~pickr(void);
  int32_t init(info_pickr& a_info_pickr);
  // -------------------------------------------------
  // settings
  // -------------------------------------------------
  void set_mode(mode_t a_mode);
  // -------------------------------------------------
  // operations
  // -------------------------------------------------
  int32_t request_blocks(void);
  int32_t get_piece(peer* a_peer, uint32_t a_idx, uint32_t a_off,
                    uint32_t a_len, nbq* a_q);
  int32_t recv_piece(peer* a_peer, nbq& a_q, uint32_t a_idx, uint32_t a_off,
                     uint32_t l_len);
  // -------------------------------------------------
  // housekeeping
  // -------------------------------------------------
  // drop all outstanding block requests (teardown) -O(n) once, vs
  // rm_ctx which scans the whole map per peer
  void clear_block_rqsts(void) { m_block_rqst_map.clear(); }
  int32_t rm_ctx(void* a_ctx, block_rqst_vec_t& ao_vec);
  int32_t rm_expired(block_rqst_vec_t& ao_vec);
  // -------------------------------------------------
  // debug/display
  // -------------------------------------------------
  uint64_t get_stat_rm_br_expired(void) { return m_stat_rm_br_expired; }
  uint64_t get_stat_rm_br_ctx(void) { return m_stat_rm_br_ctx; }
  uint64_t get_stat_rm_br_block(void) { return m_stat_rm_br_block; }
  uint64_t get_stat_endgame_rqsts(void) { return m_stat_endgame_rqsts; }
  uint64_t get_stat_cancels(void) { return m_stat_cancels; }
  size_t get_blocks_missing(void) { return m_blocks_missing; }
  bool in_endgame(void);
  btfield& get_pieces(void) { return m_pieces; }
  bool complete(void) { return m_complete; }
  size_t get_stat_num_blocks_rqstd(void) { return m_stat_num_blocks_rqstd; }
  size_t get_stat_num_blocks_recvd(void) { return m_stat_num_blocks_recvd; }

 private:
  // -------------------------------------------------
  // private methods
  // -------------------------------------------------
  // -------------------------------------------------
  // disallow copy/assign
  // -------------------------------------------------
  pickr(const pickr&);
  pickr& operator=(const pickr&);
  friend struct pickr_test_access;
  bool peer_is_interesting(peer& a_peer);
  int32_t peer_request_more(peer& a_peer);
  int32_t get_block_rqsts(block_rqst_vec_t& ao_vec, peer& a_peer,
                          const btfield& a_btfield);
  uint32_t get_endgame_rqsts(block_rqst_vec_t& ao_vec, peer& a_peer,
                             const btfield& a_btfield, uint32_t a_max);
  uint32_t block_len(uint32_t a_idx, uint32_t a_blk);
  void reset_piece(uint32_t a_idx);
  // -------------------------------------------------
  // writing/reading/validating
  // -------------------------------------------------
  int32_t write(nbq& a_nbq, uint32_t a_idx, uint32_t a_off, uint32_t a_len);
  bool validate_piece(uint32_t a_piece);
  // -------------------------------------------------
  // private members
  // -------------------------------------------------
  bool m_init;
  session& m_session;
  mode_t m_mode;
  // -------------------------------------------------
  // rqst tracking
  // -------------------------------------------------
  // invariant: only holds blocks still missing, and
  // each list is non-empty
  block_rqst_map_t m_block_rqst_map;
  // blocks not yet received (in pieces not yet had)
  size_t m_blocks_missing;
  size_t m_info_length;
  size_t m_info_piece_length;
  const id_vector_t* m_info_pieces;
  btfield m_pieces;
  blocks_vec_t m_blocks_vec;
  bool m_complete;
  stub m_stub;
  // -------------------------------------------------
  // stats
  // -------------------------------------------------
  size_t m_stat_rm_br_expired;
  size_t m_stat_rm_br_ctx;
  size_t m_stat_rm_br_block;
  size_t m_stat_num_blocks_rqstd;
  size_t m_stat_num_blocks_recvd;
  size_t m_stat_endgame_rqsts;
  size_t m_stat_cancels;
};
}  // namespace ns_ntrnt
#endif
