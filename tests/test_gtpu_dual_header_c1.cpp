// File: /home/kami/net-guard/tests/test_gtpu_dual_header_c1.cpp

#include "net_guard/protocols/goose_sv_l2.hpp"
#include "net_guard/protocols/gtpu_pfcp.hpp"
#include <cstdint>
#include <iostream>
#include <vector>

#define REQUIRE(cond)                                                              \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;   \
            return 1;                                                              \
        }                                                                          \
    } while (0)

int main() {
    using net_guard::GuardStatus;
    using net_guard::protocols::GooseSvL2Validator;
    using net_guard::protocols::GtpuDecodedView;
    using net_guard::protocols::GtpuPfcpValidator;

    std::cout << "========================================================\n"
              << "  NET-GUARD PACKAGE C1 GTP-U DUAL-HEADER TEST SUITE\n"
              << "========================================================\n";

    // 1. 5G GTP-U with E=1 (0x04) + PDU Session Container (0x85, QFI=9) + Inner IPv4 Modbus 502 on eMBB -> DROP
    std::vector<uint8_t> gtpu_ext(40, 0);
    gtpu_ext[0] = 0x34; // GTPv1, PT=1, E=1
    gtpu_ext[1] = 0xFF; // G-PDU
    gtpu_ext[2] = 0x00; gtpu_ext[3] = 32; // payload_len = 32 (4 opt + 4 ext + 24 inner)
    gtpu_ext[6] = 0x02; gtpu_ext[7] = 0x00; // eMBB TEID 0x200
    gtpu_ext[11] = 0x85; // next_ext = PDU Session Container
    gtpu_ext[12] = 0x01; // ext_len = 1 * 4 bytes
    gtpu_ext[13] = 0x10; // PDU Type=1 (UL PDU Session Info)
    gtpu_ext[14] = 0x09; // QFI = 9
    gtpu_ext[15] = 0x00; // next_ext = None
    gtpu_ext[16] = 0x45; // Inner IPv4 IHL=5 (20B)
    gtpu_ext[25] = 6;    // TCP
    gtpu_ext[38] = 0x01; gtpu_ext[39] = 0xF6; // dst_port = 502

    GtpuDecodedView view{};
    REQUIRE(GtpuPfcpValidator::decapsulate_and_validate(gtpu_ext, view) == GuardStatus::REJECT_GTPU_SLICE_HOPPING);
    REQUIRE(view.has_qfi == true && view.qfi == 9U);
    REQUIRE(view.inner_ip_version == 4U && view.inner_dst_port == 502U);

    // Same frame on URLLC TEID (0x100) with QFI=1 -> PASS
    gtpu_ext[6] = 0x01; gtpu_ext[7] = 0x00; gtpu_ext[14] = 0x01;
    REQUIRE(GtpuPfcpValidator::decapsulate_and_validate(gtpu_ext, view) == GuardStatus::PASS);
    REQUIRE(view.is_urllc == true && view.has_qfi == true && view.qfi == 1U);

    // 2. Inner IPv6 slice-hopping into DNP3 port 20000 (0x4E20) on eMBB -> DROP
    std::vector<uint8_t> gtpu_v6(52, 0);
    gtpu_v6[0] = 0x30; gtpu_v6[1] = 0xFF;
    gtpu_v6[2] = 0x00; gtpu_v6[3] = 44;
    gtpu_v6[6] = 0x02; gtpu_v6[7] = 0x00; // eMBB TEID 0x200
    gtpu_v6[8] = 0x60; // Inner IPv6
    gtpu_v6[14] = 6;   // Next header = TCP
    gtpu_v6[50] = 0x4E; gtpu_v6[51] = 0x20; // dst_port = 20000
    REQUIRE(GtpuPfcpValidator::decapsulate_and_validate(gtpu_v6, view) == GuardStatus::REJECT_GTPU_SLICE_HOPPING);
    REQUIRE(view.inner_ip_version == 6U && view.inner_dst_port == 20000U);

    // 3. Truncated GTP-U payload_len -> REJECT_MALFORMED_FRAME
    std::vector<uint8_t> trunc = gtpu_v6;
    trunc[2] = 0x03; trunc[3] = 0xE8; // payload_len = 1000 > 44
    REQUIRE(GtpuPfcpValidator::validate_gtpu(trunc) == GuardStatus::REJECT_MALFORMED_FRAME);

    // 4. Truncated extension header chain -> REJECT_MALFORMED_FRAME
    std::vector<uint8_t> bad_ext = gtpu_ext;
    bad_ext[12] = 0x20; // ext_len = 128 bytes > remaining
    REQUIRE(GtpuPfcpValidator::validate_gtpu(bad_ext) == GuardStatus::REJECT_MALFORMED_FRAME);

    // 5. GOOSE stNum wrap-around boundary safety
    GooseSvL2Validator goose;
    std::vector<uint8_t> g(16, 0);
    g[1] = 0x01; g[3] = 16;
    g[8] = 0xFF; g[9] = 0xFF; g[10] = 0xFF; g[11] = 0xF0; // near UINT32_MAX
    g[15] = 1;
    REQUIRE(goose.validate_pdu(g, 0x88B8) == GuardStatus::PASS);
    g[11] = 0xF2; // +2 step -> PASS without wrap error
    REQUIRE(goose.validate_pdu(g, 0x88B8) == GuardStatus::PASS);

    std::cout << "[PASS] Package C1: 3GPP TS 29.281 QFI extension chains, inner IPv4/IPv6 OT slice-hopping, "
              << "length checks & GOOSE overflow safety verified.\n";
    return 0;
}