// File: /home/kami/net-guard/benchmarks/bench_apples_to_apples.cpp

#include "net_guard/net_guard.hpp"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <span>
#include <vector>

namespace {

inline void escape_u64(uint64_t val) noexcept {
    asm volatile("" : : "r"(val) : "memory");
}

inline uint16_t be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8U) | p[1]);
}

inline uint32_t be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24U) |
           (static_cast<uint32_t>(p[1]) << 16U) |
           (static_cast<uint32_t>(p[2]) << 8U)  |
           static_cast<uint32_t>(p[3]);
}

// Minimal syntax/bounds GTP-U reference parser (no TEID whitelist or OT slice-hopping policy)
__attribute__((noinline)) uint8_t minimal_gtpu_syntax_parse(
    std::span<const uint8_t> udp_payload,
    uint32_t& out_teid) noexcept
{
    if (udp_payload.size() < 8U) return 1U;
    const uint8_t flags = udp_payload[0];
    const uint8_t ver = static_cast<uint8_t>((flags >> 5U) & 0x07U);
    const uint8_t pt  = static_cast<uint8_t>((flags >> 4U) & 0x01U);
    const uint16_t len = be16(&udp_payload[2]);
    if (ver != 1U || pt != 1U || (8U + static_cast<size_t>(len)) > udp_payload.size()) {
        return 1U;
    }
    out_teid = be32(&udp_payload[4]);
    return 0U;
}

// Minimal syntax/bounds GOOSE reference parser (no APPID partitioning or stNum monotonicity)
__attribute__((noinline)) uint8_t minimal_goose_syntax_parse(
    std::span<const uint8_t> l2_payload,
    uint16_t& out_appid) noexcept
{
    if (l2_payload.size() < 12U) return 1U;
    out_appid = be16(&l2_payload[0]);
    const uint16_t apdu_len = be16(&l2_payload[2]);
    if (apdu_len < 8U || static_cast<size_t>(apdu_len) > l2_payload.size()) return 1U;
    return 0U;
}

// Minimal syntax/bounds ITCH reference parser (no fat-finger share or price collar)
__attribute__((noinline)) uint8_t minimal_itch_syntax_parse(
    std::span<const uint8_t> payload,
    uint32_t& out_shares,
    uint32_t& out_price) noexcept
{
    if (payload.size() < 36U) return 1U;
    out_shares = be32(&payload[20]);
    out_price  = be32(&payload[32]);
    return 0U;
}

struct BenchStats {
    double wall_ms{0.0};
    double mean_ns{0.0};
    double mpps{0.0};
    double p50_ns{0.0};
    double p95_ns{0.0};
    double p99_ns{0.0};
    uint64_t rejects{0};
};

template <typename Fn>
BenchStats run_bench(const std::vector<std::vector<uint8_t>>& corpus, Fn&& fn) {
    constexpr size_t WARMUP = 10'000;
    constexpr size_t WALL_ITERS = 1'000'000;
    constexpr size_t PCT_ITERS = 100'000;
    const size_t n = corpus.size();

    for (size_t i = 0; i < WARMUP; ++i) {
        escape_u64(fn(corpus[i & (n - 1U)], i));
    }

    uint64_t rejects = 0;
    const auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < WALL_ITERS; ++i) {
        const uint64_t r = fn(corpus[i & (n - 1U)], i);
        if (r != 0ULL) ++rejects;
        escape_u64(r);
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double wall_ns = static_cast<double>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());

    std::vector<double> samples;
    samples.reserve(PCT_ITERS);
    for (size_t i = 0; i < PCT_ITERS; ++i) {
        const uint64_t c0 = net_guard::core::TscClock::rdtsc();
        const uint64_t r = fn(corpus[i & (n - 1U)], i);
        const uint64_t c1 = net_guard::core::TscClock::rdtsc();
        escape_u64(r);
        samples.push_back(net_guard::core::TscClock::cycles_to_nanoseconds(c1 - c0));
    }
    std::sort(samples.begin(), samples.end());

    BenchStats st{};
    st.wall_ms = wall_ns / 1e6;
    st.mean_ns = wall_ns / static_cast<double>(WALL_ITERS);
    st.mpps = (static_cast<double>(WALL_ITERS) / (wall_ns / 1e9)) / 1e6;
    st.p50_ns = samples[(samples.size() * 50U) / 100U];
    st.p95_ns = samples[(samples.size() * 95U) / 100U];
    st.p99_ns = samples[(samples.size() * 99U) / 100U];
    st.rejects = rejects;
    return st;
}

std::vector<uint8_t> make_gtpu(uint32_t teid, uint8_t msg_type, uint16_t dst_port, bool bad_len = false) {
    std::vector<uint8_t> p(32U, 0U);
    p[0] = 0x30U;
    p[1] = msg_type;
    const uint16_t plen = bad_len ? 200U : 24U;
    p[2] = static_cast<uint8_t>((plen >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(plen & 0xFFU);
    p[4] = static_cast<uint8_t>((teid >> 24U) & 0xFFU);
    p[5] = static_cast<uint8_t>((teid >> 16U) & 0xFFU);
    p[6] = static_cast<uint8_t>((teid >> 8U) & 0xFFU);
    p[7] = static_cast<uint8_t>(teid & 0xFFU);
    p[8] = 0x45U;
    p[17] = 6U;
    p[30] = static_cast<uint8_t>((dst_port >> 8U) & 0xFFU);
    p[31] = static_cast<uint8_t>(dst_port & 0xFFU);
    return p;
}

std::vector<uint8_t> make_goose(uint16_t appid, uint32_t st_num, uint32_t sq_num) {
    std::vector<uint8_t> g(16U, 0U);
    g[0] = static_cast<uint8_t>((appid >> 8U) & 0xFFU);
    g[1] = static_cast<uint8_t>(appid & 0xFFU);
    g[2] = 0U; g[3] = 16U;
    g[8] = static_cast<uint8_t>((st_num >> 24U) & 0xFFU);
    g[9] = static_cast<uint8_t>((st_num >> 16U) & 0xFFU);
    g[10] = static_cast<uint8_t>((st_num >> 8U) & 0xFFU);
    g[11] = static_cast<uint8_t>(st_num & 0xFFU);
    g[12] = static_cast<uint8_t>((sq_num >> 24U) & 0xFFU);
    g[13] = static_cast<uint8_t>((sq_num >> 16U) & 0xFFU);
    g[14] = static_cast<uint8_t>((sq_num >> 8U) & 0xFFU);
    g[15] = static_cast<uint8_t>(sq_num & 0xFFU);
    return g;
}

std::vector<uint8_t> make_itch(uint8_t msg, uint32_t shares, uint32_t price, size_t len = 36U) {
    std::vector<uint8_t> b(len, 0U);
    if (len >= 36U) {
        b[0] = msg;
        b[20] = static_cast<uint8_t>((shares >> 24U) & 0xFFU);
        b[21] = static_cast<uint8_t>((shares >> 16U) & 0xFFU);
        b[22] = static_cast<uint8_t>((shares >> 8U) & 0xFFU);
        b[23] = static_cast<uint8_t>(shares & 0xFFU);
        b[32] = static_cast<uint8_t>((price >> 24U) & 0xFFU);
        b[33] = static_cast<uint8_t>((price >> 16U) & 0xFFU);
        b[34] = static_cast<uint8_t>((price >> 8U) & 0xFFU);
        b[35] = static_cast<uint8_t>(price & 0xFFU);
    }
    return b;
}

void print_row(const char* name, const BenchStats& st) {
    std::cout << "  " << std::left << std::setw(42) << name
              << std::right << std::fixed
              << std::setw(8) << std::setprecision(3) << st.wall_ms << " ms | "
              << std::setw(6) << std::setprecision(2) << st.mean_ns << " ns | "
              << std::setw(7) << std::setprecision(2) << st.mpps << " Mpps | "
              << std::setw(5) << std::setprecision(1) << st.p50_ns << " / "
              << std::setw(5) << std::setprecision(1) << st.p95_ns << " / "
              << std::setw(5) << std::setprecision(1) << st.p99_ns << " ns | "
              << "rej=" << st.rejects << "\n";
}

} // namespace

int main() {
    using net_guard::GuardStatus;
    using net_guard::pipeline::GuardEngine;
    using net_guard::protocols::GooseSvL2Validator;
    using net_guard::protocols::GtpuPfcpValidator;
    using net_guard::protocols::ItchMdpValidator;

    net_guard::core::TscClock::calibrate();

    const std::vector<std::vector<uint8_t>> gtpu_corpus = {
        make_gtpu(0x110U, 0xFFU, 502U),        // valid URLLC -> OT
        make_gtpu(0x120U, 0xFFU, 102U),        // valid URLLC
        make_gtpu(0x210U, 0xFFU, 443U),        // valid eMBB -> web
        make_gtpu(0x220U, 0xFFU, 502U),        // slice hop eMBB -> Modbus 502
        make_gtpu(0x230U, 0xFFU, 2404U),       // slice hop eMBB -> IEC-104 2404
        make_gtpu(0x999U, 0xFFU, 443U),        // unauthorized TEID
        make_gtpu(0x110U, 0xFFU, 443U, true),  // declared length lie
        std::vector<uint8_t>{0x30U, 0xFFU},    // truncated < 8B
        make_gtpu(0x101U, 0x01U, 0U),          // valid Echo Request
        make_gtpu(0x150U, 0xFFU, 80U),         // valid URLLC
        make_gtpu(0x250U, 0xFFU, 8080U),       // valid eMBB
        make_gtpu(0x1FFU, 0xFFU, 502U),        // valid URLLC boundary
        make_gtpu(0x200U, 0xFFU, 44818U),      // slice hop eMBB -> ENIP 44818
        make_gtpu(0x130U, 0xFFU, 20000U),      // valid URLLC
        make_gtpu(0x211U, 0xFFU, 53U),         // valid eMBB
        make_gtpu(0x140U, 0xFFU, 443U)         // valid URLLC
    };

    const std::vector<std::vector<uint8_t>> goose_corpus = {
        make_goose(0x0100U, 1U, 1U),
        make_goose(0x0100U, 1U, 2U),
        make_goose(0x5000U, 1U, 3U),  // invalid APPID for GOOSE
        make_goose(0x0100U, 1U, 4U),
        make_goose(0x0100U, 1U, 1U),  // duplicate/regressed sqNum
        make_goose(0x0100U, 999U, 1U),// jump > 64 stNum
        std::vector<uint8_t>{0x01U, 0x00U, 0x00U, 0x04U}, // short < 12B
        make_goose(0x0100U, 2U, 0U),
        make_goose(0x0100U, 2U, 1U),
        make_goose(0x0100U, 2U, 2U),
        make_goose(0x0100U, 2U, 3U),
        make_goose(0x0100U, 2U, 4U),
        make_goose(0x0100U, 2U, 5U),
        make_goose(0x0100U, 2U, 6U),
        make_goose(0x0100U, 2U, 7U),
        make_goose(0x0100U, 2U, 8U)
    };

    const std::vector<std::vector<uint8_t>> itch_corpus = {
        make_itch('A', 100U, 150000U),
        make_itch('F', 500U, 250000U),
        make_itch('O', 1000U, 1000000U),
        make_itch('A', 0U, 150000U),          // invalid zero qty
        make_itch('A', 50000U, 150000U),      // fat-finger qty > 10000
        make_itch('A', 100U, 500U),           // price below collar
        make_itch('A', 100U, 90000000U),      // price above collar
        make_itch('A', 0U, 0U, 16U),          // truncated < 36B
        make_itch('X', 0U, 0U),               // non-order passthrough
        make_itch('A', 250U, 10000U),
        make_itch('A', 10000U, 50000000U),
        make_itch('F', 750U, 300000U),
        make_itch('O', 100U, 500000U),
        make_itch('A', 50U, 125000U),
        make_itch('A', 2000U, 750000U),
        make_itch('F', 150U, 420000U)
    };

    const auto gtpu_min = run_bench(gtpu_corpus, [](const std::vector<uint8_t>& p, size_t) noexcept -> uint64_t {
        uint32_t teid = 0U;
        const uint8_t st = minimal_gtpu_syntax_parse(p, teid);
        escape_u64(teid);
        return st;
    });
    const auto gtpu_val = run_bench(gtpu_corpus, [](const std::vector<uint8_t>& p, size_t) noexcept -> uint64_t {
        const GuardStatus st = GtpuPfcpValidator::validate_gtpu(p);
        return (st == GuardStatus::PASS) ? 0ULL : static_cast<uint64_t>(st);
    });
    GuardEngine geng;
    const auto gtpu_eng = run_bench(gtpu_corpus, [&geng](const std::vector<uint8_t>& p, size_t) noexcept -> uint64_t {
        const GuardStatus st = geng.process_gtpu(p);
        if (st != GuardStatus::PASS) {
            geng.reset_airgap();
            return static_cast<uint64_t>(st);
        }
        return 0ULL;
    });

    const auto goose_min = run_bench(goose_corpus, [](const std::vector<uint8_t>& p, size_t) noexcept -> uint64_t {
        uint16_t appid = 0U;
        const uint8_t st = minimal_goose_syntax_parse(p, appid);
        escape_u64(appid);
        return st;
    });
    GooseSvL2Validator gval;
    const auto goose_val = run_bench(goose_corpus, [&gval](const std::vector<uint8_t>& p, size_t idx) noexcept -> uint64_t {
        if ((idx & 15U) == 0U) gval.reset();
        const GuardStatus st = gval.validate_pdu(p, GooseSvL2Validator::ETHERTYPE_GOOSE);
        return (st == GuardStatus::PASS) ? 0ULL : static_cast<uint64_t>(st);
    });

    const auto itch_min = run_bench(itch_corpus, [](const std::vector<uint8_t>& p, size_t) noexcept -> uint64_t {
        uint32_t sh = 0U, pr = 0U;
        const uint8_t st = minimal_itch_syntax_parse(p, sh, pr);
        escape_u64(static_cast<uint64_t>(sh) ^ pr);
        return st;
    });
    const auto itch_val = run_bench(itch_corpus, [](const std::vector<uint8_t>& p, size_t) noexcept -> uint64_t {
        const GuardStatus st = ItchMdpValidator::validate_order(p);
        return (st == GuardStatus::PASS) ? 0ULL : static_cast<uint64_t>(st);
    });

    std::cout << "======================================================================================================\n";
    std::cout << "  NET-GUARD APPLES-TO-APPLES IN-MEMORY MICROBENCHMARK (1,000,000 MIXED CALLS @ -O3 -march=native)\n";
    std::cout << "  TSC Frequency: " << std::fixed << std::setprecision(3) << net_guard::core::TscClock::ghz() << " GHz\n";
    std::cout << "  Note: Minimal C baselines perform syntax/bounds decode only (no policy/state);\n";
    std::cout << "        net-guard validators execute full policies across libnet_guard.so.\n";
    std::cout << "======================================================================================================\n";
    print_row("GTP-U Minimal Syntax-Only (noinline)", gtpu_min);
    print_row("net-guard GtpuPfcpValidator::validate", gtpu_val);
    print_row("net-guard GuardEngine::process_gtpu", gtpu_eng);
    std::cout << "------------------------------------------------------------------------------------------------------\n";
    print_row("GOOSE Minimal Syntax-Only (noinline)", goose_min);
    print_row("net-guard GooseSvL2Validator::validate", goose_val);
    std::cout << "------------------------------------------------------------------------------------------------------\n";
    print_row("ITCH Minimal Syntax-Only (noinline)", itch_min);
    print_row("net-guard ItchMdpValidator::validate", itch_val);
    std::cout << "======================================================================================================\n";
    return 0;
}