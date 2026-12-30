# CMake generated Testfile for 
# Source directory: /home/kami/net-guard
# Build directory: /home/kami/net-guard/build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test([=[TestGtpuSlice]=] "/home/kami/net-guard/build/test_gtpu_slice")
set_tests_properties([=[TestGtpuSlice]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;149;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestGtpuDualHeaderC1]=] "/home/kami/net-guard/build/test_gtpu_dual_header_c1")
set_tests_properties([=[TestGtpuDualHeaderC1]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;153;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestGooseL2]=] "/home/kami/net-guard/build/test_goose_l2")
set_tests_properties([=[TestGooseL2]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;157;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestItchOranPqc]=] "/home/kami/net-guard/build/test_itch_oran_pqc")
set_tests_properties([=[TestItchOranPqc]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;161;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestPqcMlKem]=] "/home/kami/net-guard/build/test_pqc_mlkem")
set_tests_properties([=[TestPqcMlKem]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;165;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestSentinelPlugin]=] "/home/kami/net-guard/build/test_plugin")
set_tests_properties([=[TestSentinelPlugin]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;176;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestNetTier1Tier2Pipeline]=] "/home/kami/net-guard/build/test_net_tier1_tier2_pipeline")
set_tests_properties([=[TestNetTier1Tier2Pipeline]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;187;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestCenturyDispatchNet]=] "/home/kami/net-guard/build/test_century_dispatch")
set_tests_properties([=[TestCenturyDispatchNet]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;200;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestAryoNetCentury]=] "/home/kami/net-guard/build/aryo-net" "verify-century")
set_tests_properties([=[TestAryoNetCentury]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;249;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestAryoNetOnnx]=] "/home/kami/net-guard/build/aryo-net" "verify-onnx")
set_tests_properties([=[TestAryoNetOnnx]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;250;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestCbmcNetFormal]=] "/usr/bin/cbmc" "-DCB_FORMAL_CBMC=1" "/home/kami/net-guard/tests/formal/cbmc_net_proof.c" "--bounds-check" "--pointer-check" "--signed-overflow-check" "--unsigned-overflow-check" "--undefined-shift-check" "--unwind" "66" "--unwinding-assertions")
set_tests_properties([=[TestCbmcNetFormal]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;259;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
add_test([=[TestZ3NetFormal]=] "/home/kami/sentinel-docs/.docs_venv/bin/python3" "/home/kami/net-guard/tests/formal/z3_net_proof.py")
set_tests_properties([=[TestZ3NetFormal]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/kami/net-guard/CMakeLists.txt;275;add_test;/home/kami/net-guard/CMakeLists.txt;0;")
