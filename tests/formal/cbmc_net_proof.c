// File: /home/kami/net-guard/tests/formal/cbmc_net_proof.c
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__CPROVER__) || defined(CB_FORMAL_CBMC)
extern uint8_t nondet_uint8(void);
extern uint16_t nondet_uint16(void);
extern uint32_t nondet_uint32(void);
extern size_t nondet_size_t(void);
extern bool nondet_bool(void);
#else
#include <assert.h>
#define __CPROVER_assume(x) do { if (!(x)) return 0; } while (0)
#define __CPROVER_assert(x, msg) assert(x)
static uint8_t nondet_uint8(void) { return 0; }
static uint16_t nondet_uint16(void) { return 0; }
static uint32_t nondet_uint32(void) { return 0; }
static size_t nondet_size_t(void) { return 64; }
static bool nondet_bool(void) { return false; }
#endif

typedef enum {
    NET_PASS = 0,
    NET_REJECT_MALFORMED = 1,
    NET_REJECT_GTPU_UNAUTH_TEID = 2,
    NET_REJECT_GTPU_SLICE_HOP = 3,
    NET_REJECT_GOOSE_SPOOF_ST = 4,
    NET_REJECT_GOOSE_BAD_APPID = 5,
    NET_REJECT_ORAN_ROGUE_XAPP = 6,
    NET_REJECT_ITCH_QTY = 7,
    NET_REJECT_ITCH_PRICE = 8,
    NET_REJECT_PQC_DOWNGRADE = 9
} net_status_t;

static inline uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint32_t)p[0] << 8U) | (uint32_t)p[1]);
}

static inline uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  | (uint32_t)p[3];
}

static inline bool is_critical_ot_port(uint16_t port) {
    return (port == 502U || port == 102U || port == 2404U ||
            port == 20000U || port == 44818U);
}

// Faithful C11 model of GtpuPfcpValidator::decapsulate_and_validate
static net_status_t verify_gtpu_bounds(const uint8_t *buf, size_t len, bool *out_is_embb, uint16_t *out_port) {
    *out_is_embb = false;
    *out_port = 0U;
    if (buf == NULL || len < 8U) {
        return NET_REJECT_MALFORMED;
    }

    const uint8_t flags = buf[0];
    const uint8_t version = (uint8_t)((flags >> 5U) & 0x07U);
    const uint8_t pt = (uint8_t)((flags >> 4U) & 0x01U);
    const uint8_t msg_type = buf[1];
    const uint16_t payload_len = be16(&buf[2]);
    const uint32_t teid = be32(&buf[4]);

    if (version != 1U || pt != 1U || (8U + (size_t)payload_len) > len) {
        return NET_REJECT_MALFORMED;
    }
    if (msg_type == 1U || msg_type == 2U) {
        return NET_PASS;
    }

    const bool is_urllc = (teid >= 0x00000100U && teid <= 0x000001FFU);
    const bool is_embb  = (teid >= 0x00000200U && teid <= 0x000002FFU);
    *out_is_embb = is_embb;
    if (!is_urllc && !is_embb) {
        return NET_REJECT_GTPU_UNAUTH_TEID;
    }

    size_t cursor = 8U;
    if ((flags & 0x07U) != 0U) {
        if (cursor + 4U > len) {
            return NET_REJECT_MALFORMED;
        }
        uint8_t next_ext = buf[cursor + 3U];
        cursor += 4U;

        if ((flags & 0x04U) != 0U) {
            for (int ext_idx = 0; ext_idx < 8 && next_ext != 0U; ++ext_idx) {
                if (cursor + 4U > len) {
                    return NET_REJECT_MALFORMED;
                }
                const uint8_t ext_units = buf[cursor];
                if (ext_units == 0U) {
                    return NET_REJECT_MALFORMED;
                }
                const size_t ext_bytes = (size_t)ext_units * 4U;
                if (cursor + ext_bytes > len) {
                    return NET_REJECT_MALFORMED;
                }
                next_ext = buf[cursor + ext_bytes - 1U];
                cursor += ext_bytes;
            }
            if (next_ext != 0U) {
                return NET_REJECT_MALFORMED;
            }
        }
    }

    if (msg_type == 0xFFU && cursor < len) {
        const uint8_t *ip = &buf[cursor];
        const uint8_t ip_ver = (uint8_t)(ip[0] >> 4U);
        if (ip_ver == 4U && len >= cursor + 20U) {
            const size_t ihl = (size_t)(ip[0] & 0x0FU) * 4U;
            const uint8_t proto = ip[9];
            if (ihl >= 20U && len >= cursor + ihl + 4U && (proto == 6U || proto == 17U)) {
                const uint16_t dst_port = be16(ip + ihl + 2U);
                *out_port = dst_port;
                if (is_embb && is_critical_ot_port(dst_port)) {
                    return NET_REJECT_GTPU_SLICE_HOP;
                }
            }
        } else if (ip_ver == 6U && len >= cursor + 44U) {
            const uint8_t next_hdr = ip[6];
            if (next_hdr == 6U || next_hdr == 17U) {
                const uint16_t dst_port = be16(ip + 42U);
                *out_port = dst_port;
                if (is_embb && is_critical_ot_port(dst_port)) {
                    return NET_REJECT_GTPU_SLICE_HOP;
                }
            }
        }
    }

    return NET_PASS;
}

typedef struct {
    uint32_t last_st;
    uint32_t last_sq;
    bool init;
} goose_state_t;

// Faithful C11 model of GooseSvL2Validator::validate_pdu
static net_status_t verify_goose_sv(goose_state_t *gs, const uint8_t *buf, size_t len, uint16_t ethertype) {
    if (buf == NULL || len < 12U) {
        return NET_REJECT_MALFORMED;
    }
    const uint16_t appid = be16(&buf[0]);
    const uint16_t apdu_len = be16(&buf[2]);
    if (apdu_len < 8U || (size_t)apdu_len > len) {
        return NET_REJECT_MALFORMED;
    }
    if (ethertype == 0x88B8U && appid > 0x3FFFU) {
        return NET_REJECT_GOOSE_BAD_APPID;
    }
    if (ethertype == 0x88BAU && (appid < 0x4000U || appid > 0x7FFFU)) {
        return NET_REJECT_GOOSE_BAD_APPID;
    }
    if (len >= 16U) {
        const uint32_t st_num = be32(&buf[8]);
        const uint32_t sq_num = be32(&buf[12]);
        if (!gs->init) {
            gs->last_st = st_num;
            gs->last_sq = sq_num;
            gs->init = true;
            return NET_PASS;
        }
        if (st_num < gs->last_st || (st_num == gs->last_st && sq_num <= gs->last_sq)) {
            return NET_REJECT_GOOSE_SPOOF_ST;
        }
        if ((st_num - gs->last_st) > 64U) {
            return NET_REJECT_GOOSE_SPOOF_ST;
        }
        gs->last_st = st_num;
        gs->last_sq = sq_num;
    }
    return NET_PASS;
}

// Faithful C11 model of ItchMdpValidator::validate_order
static net_status_t verify_itch(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 36U) {
        return NET_REJECT_MALFORMED;
    }
    const uint8_t m = buf[0];
    if (m != 'A' && m != 'F' && m != 'O') {
        return NET_PASS;
    }
    const uint32_t shares = be32(&buf[20]);
    const uint32_t price  = be32(&buf[32]);
    if (shares == 0U || shares > 10000U) {
        return NET_REJECT_ITCH_QTY;
    }
    if (price < 10000U || price > 50000000U) {
        return NET_REJECT_ITCH_PRICE;
    }
    return NET_PASS;
}

// Faithful C11 model of OranE2Validator::validate_e2ap
static net_status_t verify_oran_e2(const uint8_t *buf, size_t len, bool allow_ric_control) {
    if (buf == NULL || len < 8U) {
        return NET_REJECT_MALFORMED;
    }
    if (buf[0] == 0x00U && (buf[1] == 4U || buf[1] == 10U) && !allow_ric_control) {
        return NET_REJECT_ORAN_ROGUE_XAPP;
    }
    return NET_PASS;
}

// Faithful C11 model of PqcTlsValidator::validate_client_hello
static net_status_t verify_pqc_tls(const uint8_t *buf, size_t len, bool require_pqc) {
    if (buf == NULL || len < 12U || buf[0] != 0x16U || buf[1] != 0x03U) {
        return NET_REJECT_MALFORMED;
    }
    if (buf[5] != 0x01U || !require_pqc) {
        return NET_PASS;
    }
    for (size_t i = 6U; i + 1U < len; ++i) {
        const uint16_t grp = be16(&buf[i]);
        if (grp == 0x0201U || grp == 0x11ECU || grp == 0x0202U) {
            return NET_PASS;
        }
    }
    return NET_REJECT_PQC_DOWNGRADE;
}

int main(void) {
    size_t len = nondet_size_t();
    __CPROVER_assume(len <= 64U);

    uint8_t buf[64];
    for (size_t i = 0; i < 64U; ++i) {
        buf[i] = nondet_uint8();
    }

    // 1. GTP-U bounds & slice-hopping check
    bool is_embb = false;
    uint16_t inner_port = 0U;
    net_status_t gst = verify_gtpu_bounds(buf, len, &is_embb, &inner_port);
    if (len < 8U) {
        __CPROVER_assert(gst == NET_REJECT_MALFORMED, "Short GTP-U frame must reject");
    }
    if (gst == NET_PASS && is_embb && is_critical_ot_port(inner_port)) {
        __CPROVER_assert(false, "eMBB slice must never pass critical OT destination port");
    }

    // 2. IEC 61850 GOOSE/SV APPID & monotonic stNum/sqNum check
    goose_state_t gs = {0U, 0U, false};
    uint16_t eth = nondet_bool() ? 0x88B8U : 0x88BAU;
    net_status_t g1 = verify_goose_sv(&gs, buf, len, eth);
    if (len >= 16U && g1 == NET_PASS) {
        uint32_t st0 = gs.last_st;
        uint8_t buf2[64];
        for (size_t i = 0; i < 64U; ++i) {
            buf2[i] = nondet_uint8();
        }
        size_t len2 = nondet_size_t();
        __CPROVER_assume(len2 >= 16U && len2 <= 64U);
        net_status_t g2 = verify_goose_sv(&gs, buf2, len2, eth);
        if (g2 == NET_PASS) {
            __CPROVER_assert(gs.last_st >= st0 && (gs.last_st - st0) <= 64U,
                             "Accepted GOOSE stNum must advance monotonically within +64");
        }
    }

    // 3. ITCH pre-trade risk bounds
    net_status_t ist = verify_itch(buf, len);
    if (len >= 36U && ist == NET_PASS && (buf[0] == 'A' || buf[0] == 'F' || buf[0] == 'O')) {
        uint32_t sh = be32(&buf[20]);
        uint32_t pr = be32(&buf[32]);
        __CPROVER_assert(sh >= 1U && sh <= 10000U, "Accepted ITCH shares within [1, 10000]");
        __CPROVER_assert(pr >= 10000U && pr <= 50000000U, "Accepted ITCH price within collar");
    }

    // 4. O-RAN E2AP rogue xApp guard
    bool allow_ric = nondet_bool();
    net_status_t ost = verify_oran_e2(buf, len, allow_ric);
    if (len >= 8U && !allow_ric && buf[0] == 0x00U && (buf[1] == 4U || buf[1] == 10U)) {
        __CPROVER_assert(ost == NET_REJECT_ORAN_ROGUE_XAPP, "Rogue xApp RICcontrol must reject");
    }

    // 5. PQC TLS ClientHello downgrade guard
    bool req_pqc = nondet_bool();
    net_status_t pst = verify_pqc_tls(buf, len, req_pqc);
    if (len < 12U) {
        __CPROVER_assert(pst == NET_REJECT_MALFORMED, "Short TLS record must reject");
    }

    return 0;
}