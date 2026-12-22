// File: /home/kami/net-guard/src/protocols/gtpu_pfcp.cpp

#include "net_guard/protocols/gtpu_pfcp.hpp"

namespace net_guard::protocols {

namespace {
    inline uint32_t read_be32(const uint8_t* p) noexcept {
        return (static_cast<uint32_t>(p[0]) << 24U) |
               (static_cast<uint32_t>(p[1]) << 16U) |
               (static_cast<uint32_t>(p[2]) << 8U)  |
               static_cast<uint32_t>(p[3]);
    }

    inline uint16_t read_be16(const uint8_t* p) noexcept {
        return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8U) | p[1]);
    }

    inline bool is_critical_ot_port(uint16_t port) noexcept {
        return (port == 502U || port == 102U || port == 2404U ||
                port == 20000U || port == 44818U);
    }
} // namespace

GuardStatus GtpuPfcpValidator::decapsulate_and_validate(
    std::span<const uint8_t> udp_payload,
    GtpuDecodedView& out_view,
    const SlicePolicy& policy) noexcept
{
    out_view = GtpuDecodedView{};

    if (udp_payload.size() < MIN_GTPU_HDR_LEN) {
        return GuardStatus::REJECT_MALFORMED_FRAME;
    }

    const uint8_t flags = udp_payload[0];
    const uint8_t version = static_cast<uint8_t>((flags >> 5U) & 0x07U);
    const uint8_t pt = static_cast<uint8_t>((flags >> 4U) & 0x01U);
    const uint8_t msg_type = udp_payload[1];
    const uint16_t payload_len = read_be16(&udp_payload[2]);
    const uint32_t teid = read_be32(&udp_payload[4]);

    if (version != 1U || pt != 1U) {
        return GuardStatus::REJECT_MALFORMED_FRAME;
    }

    if ((MIN_GTPU_HDR_LEN + static_cast<size_t>(payload_len)) > udp_payload.size()) {
        return GuardStatus::REJECT_MALFORMED_FRAME;
    }

    out_view.version = version;
    out_view.flags = flags;
    out_view.msg_type = msg_type;
    out_view.payload_len = payload_len;
    out_view.teid = teid;

    // Echo Request/Response pass
    if (msg_type == 1U || msg_type == 2U) {
        return GuardStatus::PASS;
    }

    const bool is_urllc = (teid >= policy.urllc_teid_min && teid <= policy.urllc_teid_max);
    const bool is_embb  = (teid >= policy.embb_teid_min && teid <= policy.embb_teid_max);
    out_view.is_urllc = is_urllc;
    out_view.is_embb = is_embb;

    if (!is_urllc && !is_embb) {
        return GuardStatus::REJECT_GTPU_UNAUTHORIZED_TEID;
    }

    // Parse optional 4-byte GTP-U header (Seq, N-PDU, Next Extension Header Type)
    size_t cursor = MIN_GTPU_HDR_LEN;
    if ((flags & 0x07U) != 0U) {
        if (cursor + 4U > udp_payload.size()) {
            return GuardStatus::REJECT_MALFORMED_FRAME;
        }
        uint8_t next_ext = udp_payload[cursor + 3U];
        cursor += 4U;

        // Bounded walk over 3GPP TS 29.281 extension header chain (max 8 headers)
        if ((flags & GTPU_FLAG_EXT) != 0U) {
            for (int ext_idx = 0; ext_idx < 8 && next_ext != 0U; ++ext_idx) {
                if (cursor + 4U > udp_payload.size()) {
                    return GuardStatus::REJECT_MALFORMED_FRAME;
                }
                const uint8_t ext_len_units = udp_payload[cursor];
                if (ext_len_units == 0U) {
                    return GuardStatus::REJECT_MALFORMED_FRAME;
                }
                const size_t ext_bytes = static_cast<size_t>(ext_len_units) * 4U;
                if (cursor + ext_bytes > udp_payload.size()) {
                    return GuardStatus::REJECT_MALFORMED_FRAME;
                }

                // Extract 6-bit QFI from 5G PDU Session Container (Extension Header Type 0x85)
                if (next_ext == GTPU_EXT_PDU_SESSION && ext_bytes >= 4U) {
                    out_view.has_qfi = true;
                    out_view.qfi = static_cast<uint8_t>(udp_payload[cursor + 2U] & 0x3FU);
                }

                next_ext = udp_payload[cursor + ext_bytes - 1U];
                cursor += ext_bytes;
            }
            if (next_ext != 0U) {
                return GuardStatus::REJECT_MALFORMED_FRAME;
            }
        }
    }

    out_view.inner_ip_offset = cursor;

    // Decapsulate inner IPv4 or IPv6 packet inside G-PDU (msg_type == 0xFF)
    if (msg_type == 0xFFU && cursor < udp_payload.size()) {
        const uint8_t* ip = &udp_payload[cursor];
        const uint8_t ip_ver = static_cast<uint8_t>(ip[0] >> 4U);
        out_view.inner_ip_version = ip_ver;

        if (ip_ver == 4U && udp_payload.size() >= cursor + 20U) {
            const size_t ihl = static_cast<size_t>(ip[0] & 0x0FU) * 4U;
            const uint8_t proto = ip[9];
            out_view.inner_l4_proto = proto;
            if (ihl >= 20U && udp_payload.size() >= cursor + ihl + 4U && (proto == 6U || proto == 17U)) {
                const uint16_t dst_port = read_be16(ip + ihl + 2U);
                out_view.inner_dst_port = dst_port;
                if (is_embb && is_critical_ot_port(dst_port)) {
                    return GuardStatus::REJECT_GTPU_SLICE_HOPPING;
                }
            }
        } else if (ip_ver == 6U && udp_payload.size() >= cursor + 44U) {
            const uint8_t next_hdr = ip[6];
            out_view.inner_l4_proto = next_hdr;
            if (next_hdr == 6U || next_hdr == 17U) {
                const uint16_t dst_port = read_be16(ip + 40U + 2U);
                out_view.inner_dst_port = dst_port;
                if (is_embb && is_critical_ot_port(dst_port)) {
                    return GuardStatus::REJECT_GTPU_SLICE_HOPPING;
                }
            }
        }
    }

    return GuardStatus::PASS;
}

GuardStatus GtpuPfcpValidator::validate_gtpu(
    std::span<const uint8_t> udp_payload,
    const SlicePolicy& policy) noexcept
{
    GtpuDecodedView view{};
    return decapsulate_and_validate(udp_payload, view, policy);
}

} // namespace net_guard::protocols