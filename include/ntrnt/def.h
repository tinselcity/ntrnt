#ifndef _NTRNT_DEF_H_
#define _NTRNT_DEF_H_
//! ----------------------------------------------------------------------------
//! constants
//! ----------------------------------------------------------------------------
#ifndef NTRNT_STATUS_OK
#define NTRNT_STATUS_OK 0
#endif
#ifndef NTRNT_STATUS_ERROR
#define NTRNT_STATUS_ERROR -1
#endif
#ifndef NTRNT_STATUS_AGAIN
#define NTRNT_STATUS_AGAIN -2
#endif
#ifndef NTRNT_STATUS_BUSY
#define NTRNT_STATUS_BUSY -3
#endif
#ifndef NTRNT_STATUS_DONE
#define NTRNT_STATUS_DONE -4
#endif
#ifndef NTRNT_ERR_LEN
#define NTRNT_ERR_LEN 4096
#endif
#ifndef CONFIG_DATE_FORMAT
#if defined(__APPLE__) || defined(__darwin__)
#define CONFIG_DATE_FORMAT "%Y-%m-%dT%H:%M:%S"
#else
#define CONFIG_DATE_FORMAT "%Y-%m-%dT%H:%M:%S%Z"
#endif
#endif
//! ----------------------------------------------------------------------------
//! constants
//! ----------------------------------------------------------------------------
#define NTRNT_TORRENT_BLOCK_SIZE (16 * 1024)
#define NTRNT_DEFAULT_PORT 51413
#define NTRNT_METADATA_PIECE_SIZE 16384
#define NTRNT_SESSION_UTP_RECV_BUF_SIZE (1024 * 1024)
#define NTRNT_SESSION_MAX_CONNS 40
#define NTRNT_SESSION_MAX_HALF_OPEN 25
#define NTRNT_SESSION_PEER_MAX_INFLIGHT 512
#define NTRNT_SESSION_PEER_INFLIGHT_LOW_WATER 32
#define NTRNT_SESSION_PEER_INFLIGHT_EXPIRES_MS 60000
// ---------------------------------------------------------
// per-peer request pipeline sizing (see core/rqst_window.h)
// ---------------------------------------------------------
// seconds of data (at peer's measured rate) to keep requested
#define NTRNT_SESSION_RQST_WINDOW_S 3
// pipeline floor -lets a slow peer still show it can go faster
#define NTRNT_SESSION_RQST_MIN 4
// starting pipeline before rate is known (+1 per block received)
#define NTRNT_SESSION_RQST_INITIAL 16
// smoothing factor for rate average (higher == faster to shrink)
#define NTRNT_SESSION_RQST_RATE_ALPHA 0.3
// endgame: max peers asked for the same block at once
#define NTRNT_SESSION_ENDGAME_MAX_RQSTRS 2
#define NTRNT_SESSION_PEER_MAX_IDLE_S 150
#define NTRNT_SESSION_PEER_KEEPALIVE_S 90
#define NTRNT_SESSION_PEER_RECONNECT_BACKOFF_S 30
#define NTRNT_SESSION_PEER_RECONNECT_BACKOFF_MAX_S 900
#define NTRNT_SESSION_UDP_SOCK_BUF_SIZE (8 * 1024 * 1024)
#define NTRNT_SESSION_NUMWANT 80
#define NTRNT_SESSION_TRACKER_ANNOUNCE_RETRY_S 30
#define NTRNT_SESSION_TRACKER_ANNOUNCE_S 1200
#define NTRNT_SESSION_TRACKER_SCRAPE_RETRY_S 10
#define NTRNT_SESSION_TRACKER_SCRAPE_S 10
// ---------------------------------------------------------
// periodic tasks
// ---------------------------------------------------------
#define NTRNT_SESSION_T_REQUEST_BLOCKS_MS 100
#define NTRNT_SESSION_T_CONNECT_PEERS_MS 1000
#define NTRNT_SESSION_T_FILL_PEERS_MS 200
#define NTRNT_SESSION_T_CHECK_TIMEOUTS_MS 50
#define NTRNT_SESSION_T_TRACKERS_MS 30000
//! ----------------------------------------------------------------------------
//! strings
//! ----------------------------------------------------------------------------
#define NTRNT_MAGNET_PREFIX "magnet:?"
//! ----------------------------------------------------------------------------
//! macros
//! ----------------------------------------------------------------------------
#ifndef NTRNT_PERROR
#define NTRNT_PERROR(...)                                  \
  do {                                                     \
    TRC_ERROR(__VA_ARGS__);                                \
    snprintf(g_ntrnt_err_msg, NTRNT_ERR_LEN, __VA_ARGS__); \
  } while (0)
#endif
//! ----------------------------------------------------------------------------
//! global extern
//! ----------------------------------------------------------------------------
extern char g_ntrnt_err_msg[NTRNT_ERR_LEN];
#endif
