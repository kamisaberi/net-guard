// File: /home/kami/net-guard/tools/aryo_net/main.cpp

#include "net_guard/net_guard.hpp"
#include "century/industrial_rk4_twins.hpp"
#include "xinfer/engine.hpp"

#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <sentinel/fs/PathResolver.hpp>
#include <string>
#include <vector>

static void print_help()
{
    std::cout << R"(================================================================================
ARYO NET: 5G UPF, O-RAN, RAW L2 GOOSE, FINTECH ITCH & PQC DEFENSE (net-guard)
================================================================================
Usage:
  aryo net <action>

Actions:
  bench           Run 100,000-sample GTP-U slice decapsulation benchmark (< 120 ns)
  verify-gtpu     Verify 3GPP GTP-U URLLC vs eMBB slice-hopping enforcement
  verify-goose    Verify Non-IP L2 IEC 61850 GOOSE (0x88B8) stNum anti-spoof
  verify-itch     Verify NASDAQ ITCH pre-trade fat-finger order drop
  verify-oran     Verify O-RAN E2AP rogue xApp control blocking
  verify-pqc      Verify TLS 1.3 ML-KEM post-quantum enforcement
  verify-century  Verify P12 LIF SNN RK4 vs analytical exactness (< 1e-9)
  verify-onnx     Run live xInfer/OpenVINO RMSE verification on Net L3 ONNX models
  airgap-status   Inspect real-time slice air-gap latch state
  telco-up        Deploy telco_5g_fintech_grid simulation mesh
  telco-down      Teardown telco_5g_fintech_grid simulation mesh
  telco-status    Show running telco_5g_fintech_grid containers
  --plugin-desc   Print single-line extension metadata for master CLI
)" << std::endl;
}

static std::string locate_scenario_engine()
{
    namespace fs = std::filesystem;
    if (const char *m_root = std::getenv("MATRIX_ROOT"); m_root && *m_root)
    {
        fs::path p = fs::path(m_root) / "tools" / "scenario_engine.py";
        if (fs::exists(p))
            return p.string();
    }
    if (const char *home = std::getenv("HOME"); home && *home)
    {
        fs::path p = fs::path(home) / "sentinel-matrix" / "tools" / "scenario_engine.py";
        if (fs::exists(p))
            return p.string();
    }
    if (fs::exists("/opt/sentinel-matrix/tools/scenario_engine.py"))
        return "/opt/sentinel-matrix/tools/scenario_engine.py";
    return "scenario_engine.py";
}

static std::string resolve_cartridge_scenario(const std::string &cartridge, const std::string &slug)
{
    namespace fs = std::filesystem;
    fs::path cat_dir = sentinel::fs::PathResolver::resolve_dir(sentinel::fs::ObjectClass::ScenarioCatalog) / slug;
    if (fs::exists(cat_dir))
        return cat_dir.string();

    fs::path pack_dir = sentinel::fs::PathResolver::resolve_pack_uri("pack://" + cartridge + "/scenarios/" + slug);
    if (fs::exists(pack_dir))
        return pack_dir.string();

    return slug;
}

static bool verify_onnx_ae_model(const std::string &filename, float freq)
{
    namespace fs = std::filesystem;
    fs::path model_path = sentinel::fs::PathResolver::resolve_dir(sentinel::fs::ObjectClass::ModelCalibrated) / filename;
    if (!fs::exists(model_path))
    {
        model_path = fs::path("/home/kami/.sentinel/models/calibrated") / filename;
    }
    if (!fs::exists(model_path))
    {
        std::cerr << "[-] Missing L3 ONNX model: " << model_path << "\n";
        return false;
    }

    try
    {
        xinfer::Engine engine(xinfer::Target::OpenVINO);
        engine.load_model(model_path.string());
        const auto in_names = engine.input_names();
        const auto out_names = engine.output_names();
        if (in_names.empty() || out_names.empty()) return false;

        xinfer::Tensor &in_t = engine.get_input_tensor(in_names.front());
        xinfer::Tensor &out_t = engine.get_output_tensor(out_names.front());
        if (in_t.element_count() != 32 || out_t.element_count() != 32) return false;

        auto eval_rmse = [&](bool fault) -> float {
            std::vector<float> sample(32, 0.0f);
            constexpr float kTwoPi = 6.28318530718f;
            for (size_t i = 0; i < 32; ++i)
            {
                const float u = static_cast<float>(i) / 32.0f;
                sample[i] = 0.85f * std::sin(kTwoPi * freq * u) + 0.30f * std::cos(2.0f * kTwoPi * freq * u);
                if (fault && i >= 6 && i < 20) sample[i] += 1.8f;
            }
            if (float *dst = in_t.data<float>())
            {
                for (size_t i = 0; i < 32; ++i) dst[i] = sample[i];
            }
            else
            {
                in_t.copy_from_host(sample.data(), sample.size() * sizeof(float));
            }
            engine.infer();
            const float *recon = out_t.data<const float>();
            if (!recon) return -1.0f;
            double mse = 0.0;
            for (size_t i = 0; i < 32; ++i)
            {
                const double d = static_cast<double>(sample[i]) - static_cast<double>(recon[i]);
                mse += d * d;
            }
            return static_cast<float>(std::sqrt(mse / 32.0));
        };

        const float rmse_clean = eval_rmse(false);
        const float rmse_fault = eval_rmse(true);
        const bool ok = (std::isfinite(rmse_clean) && std::isfinite(rmse_fault) &&
                         rmse_clean >= 0.0f && rmse_clean < 0.35f &&
                         rmse_fault > rmse_clean * 1.5f);
        std::cout << "[aryo-net] ONNX " << filename
                  << " | rmse_clean=" << rmse_clean
                  << " rmse_fault=" << rmse_fault
                  << " -> " << (ok ? "PASS" : "FAIL") << "\n";
        return ok;
    }
    catch (const std::exception &ex)
    {
        std::cerr << "[-] xInfer OpenVINO error on " << filename << ": " << ex.what() << "\n";
        return false;
    }
}

int main(int argc, char *argv[])
{
    if (argc < 2)
    {
        print_help();
        return 0;
    }

    const std::string action = argv[1];

    if (action == "--plugin-desc")
    {
        std::cout << "[ext. net]              aryo net (bench, verify-gtpu, verify-goose, verify-itch, telco-up) [5G UPF, Raw L2 & FinTech Guard]";
        return 0;
    }

    if (action == "-h" || action == "--help" || action == "help")
    {
        print_help();
        return 0;
    }

    if (action == "telco-up")
    {
        const std::string cmd = "python3 \"" + locate_scenario_engine() + "\" load \"" +
                                resolve_cartridge_scenario("net-guard", "telco_5g_fintech_grid") + "\"";
        return std::system(cmd.c_str());
    }
    if (action == "telco-down")
    {
        const std::string cmd = "python3 \"" + locate_scenario_engine() + "\" down --name telco_5g_fintech_grid";
        return std::system(cmd.c_str());
    }
    if (action == "telco-status")
    {
        const std::string cmd = "python3 \"" + locate_scenario_engine() + "\" status --name telco_5g_fintech_grid";
        return std::system(cmd.c_str());
    }

    if (action == "verify-century")
    {
        const double err = sentinel::century::twins::verify_p12_rk4_vs_analytical();
        const bool ok = std::isfinite(err) && (err < 1e-9);
        std::cout << "[aryo-net] Century P12 RK4-vs-Analytical err=" << err << " -> " << (ok ? "PASS" : "FAIL") << "\n";
        return ok ? 0 : 1;
    }

    if (action == "verify-onnx")
    {
        struct Spec { const char *name; float freq; };
        const Spec specs[] = {
            {"ixp_backbone_ae.onnx", 1.8f},
            {"telecom_vaccine_ae.onnx", 2.1f},
            {"rtgs_pqc_ae.onnx", 1.9f},
            {"p12_ptp_jitter_ae.onnx", 1.25f},
        };
        bool all_ok = true;
        for (const auto &s : specs)
        {
            if (!verify_onnx_ae_model(s.name, s.freq)) all_ok = false;
        }
        return all_ok ? 0 : 1;
    }

    net_guard::core::TscClock::calibrate();
    net_guard::pipeline::GuardEngine engine;

    if (action == "bench")
    {
        constexpr size_t ITERATIONS = 100'000;
        std::vector<double> lat_ns;
        lat_ns.reserve(ITERATIONS);

        std::vector<uint8_t> gtpu(32, 0);
        gtpu[0] = 0x30;
        gtpu[1] = 0xFF;
        gtpu[3] = 24;
        gtpu[6] = 0x01;
        gtpu[7] = 0x00;
        gtpu[8] = 0x45;
        gtpu[17] = 6;
        gtpu[30] = 0x01;
        gtpu[31] = 0xF6;

        for (size_t i = 0; i < ITERATIONS; ++i)
        {
            const uint64_t t0 = net_guard::core::TscClock::rdtsc();
            const auto st = engine.process_gtpu(gtpu);
            const uint64_t t1 = net_guard::core::TscClock::rdtsc();
            if (st == net_guard::GuardStatus::PASS)
            {
                lat_ns.push_back(net_guard::core::TscClock::cycles_to_nanoseconds(t1 - t0));
            }
        }
        double total = 0.0;
        for (double v : lat_ns)
            total += v;
        std::cout << "[aryo-net] Mean Latency (100k GTP-U frames): " << (total / lat_ns.size()) << " ns\n";
        return 0;
    }

    if (action == "verify-gtpu")
    {
        std::vector<uint8_t> embb_hop(32, 0);
        embb_hop[0] = 0x30;
        embb_hop[1] = 0xFF;
        embb_hop[3] = 24;
        embb_hop[6] = 0x02;
        embb_hop[7] = 0x00;
        embb_hop[8] = 0x45;
        embb_hop[17] = 6;
        embb_hop[30] = 0x01;
        embb_hop[31] = 0xF6;
        const auto st = engine.process_gtpu(embb_hop);
        std::cout << "[aryo-net] eMBB Slice-Hopping Result: " << net_guard::status_to_string(st) << "\n";
        return (st == net_guard::GuardStatus::REJECT_GTPU_SLICE_HOPPING) ? 0 : 1;
    }

    if (action == "verify-goose")
    {
        std::vector<uint8_t> g1(16, 0);
        g1[1] = 0x01;
        g1[3] = 16;
        g1[11] = 5;
        g1[15] = 1;
        auto st1 = engine.process_goose_l2(g1, 0x88B8);
        std::vector<uint8_t> g_spoof(16, 0);
        g_spoof[1] = 0x01;
        g_spoof[3] = 16;
        g_spoof[11] = 3;
        g_spoof[15] = 1;
        auto st2 = engine.process_goose_l2(g_spoof, 0x88B8);
        std::cout << "[aryo-net] GOOSE Nominal: " << net_guard::status_to_string(st1)
                  << " | Spoofed stNum: " << net_guard::status_to_string(st2) << "\n";
        return (st1 == net_guard::GuardStatus::PASS && st2 == net_guard::GuardStatus::REJECT_GOOSE_SPOOFED_STNUM) ? 0 : 1;
    }

    if (action == "verify-itch")
    {
        std::vector<uint8_t> itch(36, 0);
        itch[0] = 'A';
        itch[21] = 0x07;
        itch[22] = 0xA1;
        itch[23] = 0x20;
        itch[33] = 0x0F;
        itch[34] = 0x42;
        itch[35] = 0x40;
        const auto st = engine.process_itch_order(itch);
        std::cout << "[aryo-net] ITCH Fat-Finger (500k shares): " << net_guard::status_to_string(st) << "\n";
        return (st == net_guard::GuardStatus::REJECT_ITCH_FAT_FINGER_QTY) ? 0 : 1;
    }

    if (action == "verify-oran")
    {
        const std::vector<uint8_t> e2_ctrl = {0x00, 0x04, 0x00, 0x10, 0x01, 0x02, 0x03, 0x04};
        const auto st = engine.process_oran_e2(e2_ctrl);
        std::cout << "[aryo-net] O-RAN Rogue xApp Control: " << net_guard::status_to_string(st) << "\n";
        return (st == net_guard::GuardStatus::REJECT_ORAN_ROGUE_XAPP_CONTROL) ? 0 : 1;
    }

    if (action == "verify-pqc")
    {
        std::vector<uint8_t> ch(16, 0);
        ch[0] = 0x16;
        ch[1] = 0x03;
        ch[2] = 0x03;
        ch[5] = 0x01;
        const auto st = engine.process_pqc_tls(ch);
        std::cout << "[aryo-net] TLS Classical Downgrade: " << net_guard::status_to_string(st) << "\n";
        return (st == net_guard::GuardStatus::REJECT_PQC_CLASSICAL_DOWNGRADE) ? 0 : 1;
    }

    if (action == "airgap-status")
    {
        std::cout << "[aryo-net] Slice Air-Gap Tripped: " << (engine.is_airgap_tripped() ? "YES" : "NO") << "\n";
        return 0;
    }

    std::cerr << "[-] Unknown action: " << action << "\n";
    return 1;
}