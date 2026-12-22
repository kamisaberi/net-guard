// File: /home/kami/net-guard/include/net_guard/protocols/gtpu_pfcp.hpp

#pragma once

#include "net_guard/core/types.hpp"
#include <cstdint>
#include <span>

namespace net_guard::protocols {

struct SlicePolicy {
    uint32_t urllc_teid_min{0x00000100};
    uint32_t urllc_teid_max{0x000001FF};
    uint32_t embb_teid_min{0x00000200};
    uint32_t embb_teid_max{0x000002FF};
};

struct GtpuDecodedView {
    uint8_t  version{0};
    uint8_t  flags{0};
    uint8_t  msg_type{0};
    uint16_t payload_len{0};
    uint32_t teid{0};
    bool     is_urllc{false};
    bool     is_embb{false};
    bool     has_qfi{false};
    uint8_t  qfi{0};                 // 6-bit 5G QoS Flow Identifier (PDU Session Container 0x85)
    size_t   inner_ip_offset{0};
    uint8_t  inner_ip_version{0};    // 4 or 6 when decapsulated
    uint8_t  inner_l4_proto{0};      // 6 = TCP, 17 = UDP
    uint16_t inner_dst_port{0};
};

class GtpuPfcpValidator {
public:
    static constexpr size_t MIN_GTPU_HDR_LEN = 8;
    static constexpr uint8_t GTPU_FLAG_EXT = 0x04;
    static constexpr uint8_t GTPU_EXT_PDU_SESSION = 0x85;

    [[nodiscard]] static GuardStatus validate_gtpu(
        std::span<const uint8_t> udp_payload,
        const SlicePolicy& policy = {}) noexcept;

    // Purely additive 3GPP TS 29.281 dual-header decapsulator (extension chains + IPv4/IPv6)
    [[nodiscard]] static GuardStatus decapsulate_and_validate(
        std::span<const uint8_t> udp_payload,
        GtpuDecodedView& out_view,
        const SlicePolicy& policy = {}) noexcept;
};

} // namespace net_guard::protocols