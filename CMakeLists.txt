# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.22)
# The release version. Tags must match it (vX.Y.Z); the release workflows check this.
project(finalis_core VERSION 2.3.14 LANGUAGES CXX)
add_compile_definitions(FINALIS_RELEASE_VERSION="${PROJECT_VERSION}")

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "MinSizeRel" "RelWithDebInfo")
endif()

include(GNUInstallDirs)
if(WIN32)
  set(CMAKE_INSTALL_SYSTEM_RUNTIME_DESTINATION ${CMAKE_INSTALL_BINDIR})
  set(CMAKE_INSTALL_UCRT_LIBRARIES TRUE)
  include(InstallRequiredSystemLibraries)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
option(FINALIS_SANITIZE "Enable ASan/UBSan instrumentation" OFF)
option(FINALIS_SANITIZE_THREAD "Enable TSan instead of ASan/UBSan (implies FINALIS_SANITIZE)" OFF)
option(FINALIS_BUILD_FUZZ "Build fuzz harness executables" ON)
# Link flags of a fuzzing engine (e.g. $LIB_FUZZING_ENGINE or -fsanitize=fuzzer); empty builds the
# fuzz harnesses as standalone smoke binaries.
set(FINALIS_LIB_FUZZING_ENGINE "" CACHE STRING "Fuzzing engine link flags for the fuzz harnesses")
option(FINALIS_STRICT_WARNINGS "Enable strict warning flags" OFF)
option(FINALIS_CHAOS_BYZANTINE "Chaos-test builds only: compile Byzantine validator behaviour (enabled by FINALIS_CHAOS_BYZANTINE=1). Never ship." OFF)
option(FINALIS_USE_VENDORED_SECP256K1_ZKP "Prefer vendored secp256k1-zkp when available." ON)
option(FINALIS_REQUIRE_CONFIDENTIAL_BACKEND "Fail configure if secp256k1-zkp confidential backend is unavailable." ON)
option(FINALIS_AUTO_FETCH_DEPS "Allow CMake to fetch missing third-party dependencies." ON)
option(FINALIS_GENERATE_NGINX_CONFIG "Generate Nginx reverse-proxy config in build output." ON)
if(WIN32)
  set(_finalis_build_nginx_default OFF)
else()
  set(_finalis_build_nginx_default ON)
endif()
option(FINALIS_BUILD_NGINX "Build and install a local Nginx under build/third_party/nginx/install." ${_finalis_build_nginx_default})
option(FINALIS_NGINX_BUILD_IN_ALL "Include local Nginx bootstrap target in the default ALL build." ON)

find_package(OpenSSL REQUIRED)
find_package(Qt5 COMPONENTS Widgets QUIET)
if(MSVC AND TARGET Qt5::Core)
  set_property(TARGET Qt5::Core APPEND PROPERTY INTERFACE_COMPILE_OPTIONS
    "/FI${CMAKE_CURRENT_SOURCE_DIR}/cmake/msvc_qt5_stdext_compat.h")
endif()
find_package(ZLIB QUIET)

find_path(NLOHMANN_JSON_INCLUDE_DIR nlohmann/json.hpp)
if(NOT NLOHMANN_JSON_INCLUDE_DIR)
  message(FATAL_ERROR "nlohmann/json.hpp not found. Install nlohmann-json3-dev (Debian/Ubuntu) or nlohmann-json.")
endif()
# ordered_json (keystore.cpp) arrived in 3.9. The version macros sit in json.hpp up to 3.10 and in
# detail/abi_macros.hpp from 3.11.
set(FINALIS_NLOHMANN_VERSION_LINES "")
foreach(_finalis_json_hdr nlohmann/json.hpp nlohmann/detail/abi_macros.hpp)
  if(EXISTS "${NLOHMANN_JSON_INCLUDE_DIR}/${_finalis_json_hdr}")
    file(STRINGS "${NLOHMANN_JSON_INCLUDE_DIR}/${_finalis_json_hdr}" _finalis_json_lines
         REGEX "^#define NLOHMANN_JSON_VERSION_(MAJOR|MINOR) +[0-9]+")
    list(APPEND FINALIS_NLOHMANN_VERSION_LINES ${_finalis_json_lines})
  endif()
endforeach()
if(FINALIS_NLOHMANN_VERSION_LINES MATCHES "MAJOR +([0-9]+)")
  set(FINALIS_NLOHMANN_VERSION "${CMAKE_MATCH_1}")
  if(FINALIS_NLOHMANN_VERSION_LINES MATCHES "MINOR +([0-9]+)")
    string(APPEND FINALIS_NLOHMANN_VERSION ".${CMAKE_MATCH_1}")
  endif()
  if(FINALIS_NLOHMANN_VERSION VERSION_LESS "3.9")
    message(FATAL_ERROR "nlohmann-json >= 3.9 required (found ${FINALIS_NLOHMANN_VERSION}).")
  endif()
  message(STATUS "Using nlohmann-json ${FINALIS_NLOHMANN_VERSION}")
endif()
include_directories(${NLOHMANN_JSON_INCLUDE_DIR})

# libsodium is required: consensus verifies the leader's VRF (src/crypto/vrf.cpp) with it.
find_library(SODIUM_LIB NAMES sodium libsodium)
find_path(SODIUM_INCLUDE_DIR sodium.h)
if(NOT SODIUM_LIB OR NOT SODIUM_INCLUDE_DIR)
  message(FATAL_ERROR "libsodium not found. Install libsodium-dev (Debian/Ubuntu), libsodium (brew/vcpkg).")
endif()
file(STRINGS "${SODIUM_INCLUDE_DIR}/sodium/version.h" FINALIS_SODIUM_VERSION_LINE
     REGEX "^#define SODIUM_VERSION_STRING \"[0-9.]+\"")
string(REGEX REPLACE ".*\"([0-9.]+)\".*" "\\1" FINALIS_SODIUM_VERSION "${FINALIS_SODIUM_VERSION_LINE}")
if(FINALIS_SODIUM_VERSION VERSION_LESS "1.0.18")
  message(FATAL_ERROR "libsodium >= 1.0.18 required (found ${FINALIS_SODIUM_VERSION}).")
endif()
message(STATUS "Using libsodium ${FINALIS_SODIUM_VERSION}")
add_compile_definitions(SC_HAS_LIBSODIUM=1)

set(FINALIS_SECP256K1_TARGET "")
set(FINALIS_SECP256K1_INCLUDE_DIR "")
set(FINALIS_USE_SECP256K1_ZKP_BACKEND OFF)

set(FINALIS_SECP256K1_ZKP_SOURCE "")
if(FINALIS_USE_VENDORED_SECP256K1_ZKP AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/secp256k1-zkp/CMakeLists.txt")
  set(FINALIS_SECP256K1_ZKP_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/secp256k1-zkp")
  message(STATUS "Using vendored secp256k1-zkp")
elseif(FINALIS_AUTO_FETCH_DEPS)
  include(FetchContent)
  message(STATUS "Vendored secp256k1-zkp not found; fetching from upstream")
  FetchContent_Declare(
    secp256k1_zkp
    GIT_REPOSITORY https://github.com/ElementsProject/secp256k1-zkp.git
    GIT_TAG 08d1cd0c9c35a5a151ba80c226d49ea949e90374
  )
  FetchContent_Populate(secp256k1_zkp)
  set(FINALIS_SECP256K1_ZKP_SOURCE "${secp256k1_zkp_SOURCE_DIR}")
endif()

if(FINALIS_SECP256K1_ZKP_SOURCE)
  set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
  set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
  set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
  set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(SECP256K1_INSTALL OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_ECDH OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_RECOVERY OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_EXTRAKEYS ON CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_SCHNORRSIG ON CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_MUSIG OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_ELLSWIFT OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_GENERATOR ON CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_RANGEPROOF ON CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_SURJECTIONPROOF OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_WHITELIST OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_ECDSA_ADAPTOR OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_ECDSA_S2C OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_BPPP OFF CACHE BOOL "" FORCE)
  set(SECP256K1_ENABLE_MODULE_SCHNORRSIG_HALFAGG OFF CACHE BOOL "" FORCE)
  add_subdirectory(${FINALIS_SECP256K1_ZKP_SOURCE} ${CMAKE_BINARY_DIR}/secp256k1-zkp EXCLUDE_FROM_ALL)
  set(FINALIS_SECP256K1_TARGET secp256k1)
  set(FINALIS_SECP256K1_INCLUDE_DIR "${FINALIS_SECP256K1_ZKP_SOURCE}/include")
  set(FINALIS_USE_SECP256K1_ZKP_BACKEND ON)
  add_compile_definitions(SC_HAS_SECP256K1=1 SC_HAS_SECP256K1_ZKP=1)
else()
  find_library(SECP256K1_LIB secp256k1)
  find_path(SECP256K1_INCLUDE_DIR secp256k1.h)
  if(SECP256K1_LIB AND SECP256K1_INCLUDE_DIR)
    message(STATUS "Using libsecp256k1")
    add_compile_definitions(SC_HAS_SECP256K1=1)
    set(FINALIS_SECP256K1_INCLUDE_DIR "${SECP256K1_INCLUDE_DIR}")
  endif()
  find_path(SECP256K1_ZKP_INCLUDE_DIR
    NAMES
      secp256k1_rangeproof.h
    PATHS
      ${SECP256K1_INCLUDE_DIR}
      /usr/local/include
      /usr/include
  )
  if(SECP256K1_LIB AND SECP256K1_ZKP_INCLUDE_DIR
     AND EXISTS "${SECP256K1_ZKP_INCLUDE_DIR}/secp256k1_generator.h"
     AND EXISTS "${SECP256K1_ZKP_INCLUDE_DIR}/secp256k1_extrakeys.h"
     AND EXISTS "${SECP256K1_ZKP_INCLUDE_DIR}/secp256k1_schnorrsig.h")
    message(STATUS "Using system secp256k1-zkp headers")
    add_compile_definitions(SC_HAS_SECP256K1_ZKP=1)
    set(FINALIS_USE_SECP256K1_ZKP_BACKEND ON)
  endif()
endif()

if(FINALIS_REQUIRE_CONFIDENTIAL_BACKEND AND NOT FINALIS_USE_SECP256K1_ZKP_BACKEND)
  message(FATAL_ERROR
    "Confidential backend unavailable: secp256k1-zkp support was not enabled. "
    "Ensure third_party/secp256k1-zkp is present or provide a compatible system secp256k1-zkp installation.")
endif()

# blst (BLS12-381, Apache-2.0): validator time signatures and McFly signature-based witness
# encryption (src/crypto/bls12_381.*). Required: consensus verifies time signatures with it.
# third_party/blst if present, else fetched at a pinned commit (tag v0.3.17). blst has no CMake
# build; its two amalgamation units are compiled directly, as its build.sh does.
set(FINALIS_BLST_SOURCE "")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/blst/bindings/blst.h")
  set(FINALIS_BLST_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/blst")
  message(STATUS "Using vendored blst")
elseif(FINALIS_AUTO_FETCH_DEPS)
  include(FetchContent)
  message(STATUS "Vendored blst not found; fetching from upstream")
  FetchContent_Declare(
    blst
    GIT_REPOSITORY https://github.com/supranational/blst.git
    GIT_TAG 54e6e55674722fc2797ebb4bbb71b26d881eb4b8  # v0.3.17
  )
  FetchContent_Populate(blst)
  set(FINALIS_BLST_SOURCE "${blst_SOURCE_DIR}")
else()
  message(FATAL_ERROR "blst not found: place it in third_party/blst or enable FINALIS_AUTO_FETCH_DEPS.")
endif()
# Portable (runtime CPU dispatch) by default: release binaries run on hosts other than the build host.
option(FINALIS_BLST_PORTABLE "Build blst with -D__BLST_PORTABLE__" ON)
enable_language(C)
set(FINALIS_BLST_SOURCES "${FINALIS_BLST_SOURCE}/src/server.c")
set(FINALIS_BLST_DEFINES "")
# Assembly everywhere: blst v0.3.17's no-asm C path does not build with 64-bit limbs (no llimb_t on
# x86_64/aarch64) and needs C99 VLAs, which MSVC lacks. Under MSVC it is the MASM files blst's own
# build.bat assembles (build/win64/*-x86_64.asm, ml64). Fuzz and ASan/UBSan builds keep it too;
# only MSan, not run here, needs the no-asm path.
if(MSVC)
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|x86_64|x64)$")
    message(FATAL_ERROR "blst under MSVC is wired for x86_64 only (got ${CMAKE_SYSTEM_PROCESSOR})")
  endif()
  enable_language(ASM_MASM)
  file(GLOB FINALIS_BLST_MASM_SOURCES "${FINALIS_BLST_SOURCE}/build/win64/*-x86_64.asm")
  if(NOT FINALIS_BLST_MASM_SOURCES)
    message(FATAL_ERROR "blst win64 assembly not found under ${FINALIS_BLST_SOURCE}/build/win64")
  endif()
  list(APPEND FINALIS_BLST_SOURCES ${FINALIS_BLST_MASM_SOURCES})
else()
  enable_language(ASM)
  list(APPEND FINALIS_BLST_SOURCES "${FINALIS_BLST_SOURCE}/build/assembly.S")
  if(FINALIS_BLST_PORTABLE)
    list(APPEND FINALIS_BLST_DEFINES __BLST_PORTABLE__)
  endif()
endif()
add_library(finalis_blst STATIC ${FINALIS_BLST_SOURCES})
target_include_directories(finalis_blst PUBLIC "${FINALIS_BLST_SOURCE}/bindings")
target_compile_definitions(finalis_blst PRIVATE ${FINALIS_BLST_DEFINES})
if(MSVC)
  # As build.bat: keep symbol case, so the C side's lower-case names resolve.
  target_compile_options(finalis_blst PRIVATE "$<$<COMPILE_LANGUAGE:ASM_MASM>:/Cp;/Cx>")
else()
  target_compile_options(finalis_blst PRIVATE -O2 -fno-builtin -fPIC)
endif()

# Storage. RocksDB is required: without it storage::DB uses a file backend that rewrites kv.bin in
# place (no fsync, no atomic rename), so a "durable" write is not durable and a crash mid-write can
# lose all state. That backend is for fuzzing and tests only (ClusterFuzzLite has no RocksDB), and
# finalis-node built on it refuses to start.
option(FINALIS_ALLOW_FILE_BACKEND "Allow building without RocksDB on the non-durable file backend (fuzz/test only)" OFF)
find_library(ROCKSDB_LIB rocksdb)
find_path(ROCKSDB_INCLUDE_DIR rocksdb/db.h)
if(ROCKSDB_LIB AND ROCKSDB_INCLUDE_DIR)
  message(STATUS "Using RocksDB: ${ROCKSDB_LIB}")
  add_compile_definitions(SC_HAS_ROCKSDB=1)
  # Distro packages (Ubuntu/Debian librocksdb8.9) are built without NDEBUG: RocksDB's internal
  # asserts are live and abort the process where a release build returns an error. storage::DB
  # never writes again after a failed write (its write fence), which closes the observed abort
  # (KNOWN_DEFECTS.md E1), but other asserts stay reachable in principle. Reported, not fatal.
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    execute_process(COMMAND nm -D "${ROCKSDB_LIB}" OUTPUT_VARIABLE _rocksdb_syms ERROR_QUIET RESULT_VARIABLE _rocksdb_nm_rc)
    if(_rocksdb_nm_rc EQUAL 0 AND _rocksdb_syms MATCHES "U __assert_fail")
      message(WARNING "${ROCKSDB_LIB} is built with assertions enabled (no NDEBUG): an internal RocksDB "
                      "assertion aborts the node instead of returning an error. Prefer a release (NDEBUG) "
                      "RocksDB build for validators; see tests/KNOWN_DEFECTS.md E1.")
    endif()
  endif()
elseif(FINALIS_ALLOW_FILE_BACKEND)
  message(WARNING "RocksDB not found: building on the NON-DURABLE file backend (FINALIS_ALLOW_FILE_BACKEND=ON). "
                  "For fuzzing and tests only; finalis-node built this way refuses to start.")
else()
  message(FATAL_ERROR "RocksDB not found (librocksdb-dev / rocksdb-devel / vcpkg rocksdb). Node storage needs it: "
                      "the fallback file backend is not crash-durable. For fuzz or test builds only, configure with "
                      "-DFINALIS_ALLOW_FILE_BACKEND=ON.")
endif()

add_library(finalis_core
  src/common/types.cpp
  src/common/network.cpp
  src/common/trusted_proxy.cpp
  src/common/chain_id.cpp
  src/common/paths.cpp
  src/codec/bytes.cpp
  src/codec/varint.cpp
  src/crypto/hash.cpp
  src/crypto/ed25519.cpp
  src/crypto/vrf.cpp
  src/crypto/bls12_381.cpp
  src/crypto/swe.cpp
  src/crypto/swe_proofs.cpp
  src/crypto/secure_memory.cpp
  src/crypto/smt.cpp
  src/crypto/confidential.cpp
  src/common/keystore.cpp
  src/onboarding/validator_onboarding.cpp
  src/genesis/genesis.cpp
  src/genesis/embedded.cpp
  src/genesis/embedded_mainnet.cpp
  src/genesis/embedded_testnet.cpp
  src/common/merkle.cpp
  src/common/release_manifest.cpp
  src/common/signed_message.cpp
  src/common/address.cpp
  src/consensus/availability_retention.cpp
  src/wallet/utxo_selection.cpp
  src/wallet/confidential_builder.cpp
  src/wallet/confidential_keys.cpp
  src/wallet/light_verifier.cpp
  src/wallet/verified_balance.cpp
  src/wallet/amount.cpp
  src/wallet/pending_sends.cpp
  src/wallet/send_flow.cpp
  src/utxo/tx.cpp
  src/utxo/confidential_tx.cpp
  src/utxo/validate.cpp
  src/utxo/signing.cpp
  src/consensus/policy_hashcash.cpp
  src/mempool/mempool.cpp
  src/consensus/monetary.cpp
  src/consensus/committee_schedule.cpp
  src/consensus/canonical_derivation.cpp
  src/consensus/light_client.cpp
  src/consensus/confidential_supply.cpp
  src/consensus/frontier_execution.cpp
  src/consensus/ingress.cpp
  src/consensus/epoch_tickets.cpp
  src/consensus/epoch_committee.cpp
  src/consensus/randomness.cpp
  src/consensus/state_commitment.cpp
  src/consensus/validator_registry.cpp
  src/consensus/finalized_committee.cpp
  src/consensus/votes.cpp
  src/consensus/upgrade_activation.cpp
  src/storage/db.cpp
  src/storage/snapshot.cpp
  src/p2p/framing.cpp
  src/p2p/addrman.cpp
  src/p2p/dialback.cpp
  src/p2p/endpoints.cpp
  src/p2p/hardening.cpp
  src/p2p/messages.cpp
  src/p2p/pcp.cpp
  src/p2p/peer_manager.cpp
  src/node/node.cpp
  src/node/node_internal.cpp
  src/node/reachability_advice.cpp
  src/node/node_test_hooks.cpp
  src/node/node_args.cpp
  src/node/node_state.cpp
  src/node/node_consensus.cpp
  src/node/node_ingress.cpp
  src/node/node_network.cpp
  src/node/node_endpoints.cpp
  src/node/node_validator_ops.cpp
  src/lightserver/client.cpp
  src/lightserver/server.cpp
  src/lightserver/http_proxy.cpp
  src/lightserver/noise_nk.cpp
)

target_include_directories(finalis_core PUBLIC src)
target_link_libraries(finalis_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
target_include_directories(finalis_core PUBLIC ${SODIUM_INCLUDE_DIR})
target_link_libraries(finalis_core PUBLIC ${SODIUM_LIB})
if(FINALIS_SECP256K1_INCLUDE_DIR)
  target_include_directories(finalis_core PUBLIC ${FINALIS_SECP256K1_INCLUDE_DIR})
endif()
target_link_libraries(finalis_core PUBLIC finalis_blst)
if(FINALIS_SECP256K1_TARGET)
  target_link_libraries(finalis_core PUBLIC ${FINALIS_SECP256K1_TARGET})
elseif(SECP256K1_LIB AND SECP256K1_INCLUDE_DIR)
  target_link_libraries(finalis_core PUBLIC ${SECP256K1_LIB})
endif()
if(ROCKSDB_LIB AND ROCKSDB_INCLUDE_DIR)
  target_include_directories(finalis_core PUBLIC ${ROCKSDB_INCLUDE_DIR})
  target_link_libraries(finalis_core PUBLIC ${ROCKSDB_LIB})
endif()
if(ZLIB_FOUND)
  target_link_libraries(finalis_core PUBLIC ZLIB::ZLIB)
endif()
if(WIN32)
  target_link_libraries(finalis_core PUBLIC ws2_32 rpcrt4 shlwapi crypt32)
endif()

if(FINALIS_STRICT_WARNINGS)
  target_compile_options(finalis_core PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(FINALIS_CHAOS_BYZANTINE)
  target_compile_definitions(finalis_core PUBLIC FINALIS_CHAOS_BYZANTINE=1)
endif()
set(SC_SAN_KINDS address,undefined)
if(FINALIS_SANITIZE_THREAD)
  set(FINALIS_SANITIZE ON)
  set(SC_SAN_KINDS thread)
endif()
set(SC_SAN_FLAGS "")
if(FINALIS_SANITIZE)
  set(SC_SAN_FLAGS -fsanitize=${SC_SAN_KINDS} -fno-omit-frame-pointer)
  target_compile_options(finalis_core PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis_core PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()

add_executable(finalis-node apps/finalis-node/main.cpp)
target_link_libraries(finalis-node PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  target_compile_options(finalis-node PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis-node PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()
install(TARGETS finalis-node
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

add_executable(finalis-cli apps/finalis-cli/main.cpp)
target_link_libraries(finalis-cli PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  target_compile_options(finalis-cli PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis-cli PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()
install(TARGETS finalis-cli
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

add_executable(finalis-updater apps/finalis-updater/main.cpp)
target_link_libraries(finalis-updater PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  target_compile_options(finalis-updater PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis-updater PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()
install(TARGETS finalis-updater
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

add_executable(finalis-lightserver apps/finalis-lightserver/main.cpp)
target_link_libraries(finalis-lightserver PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  target_compile_options(finalis-lightserver PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis-lightserver PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()
install(TARGETS finalis-lightserver
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

add_executable(checkpoint-fixture-export tools/checkpoint_fixture_export.cpp)
target_link_libraries(checkpoint-fixture-export PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  target_compile_options(checkpoint-fixture-export PRIVATE ${SC_SAN_FLAGS})
  target_link_options(checkpoint-fixture-export PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()

# Confidential verify-weight calibration (not a test; run manually from a Release build).
add_executable(finalis-bench-confidential tools/bench_confidential_verify.cpp)
target_link_libraries(finalis-bench-confidential PRIVATE finalis_core)
# Time-lock (McFly SWE) cost per committee size and per worst-case block (not a test; Release build).
add_executable(finalis-bench-swe tools/bench_swe.cpp)
target_link_libraries(finalis-bench-swe PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  foreach(bench_target finalis-bench-confidential finalis-bench-swe)
    target_compile_options(${bench_target} PRIVATE ${SC_SAN_FLAGS})
    target_link_options(${bench_target} PRIVATE -fsanitize=${SC_SAN_KINDS})
  endforeach()
endif()

# Testnet traffic tool for validators (own throwaway wallet; refuses mainnet). apps/finalis-nodetest/README.md
add_executable(finalis-nodetest
  apps/finalis-nodetest/main.cpp
  apps/finalis-nodetest/nodetest_core.cpp
  apps/finalis-wallet/confidential_memo.cpp
)
target_include_directories(finalis-nodetest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(finalis-nodetest PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  target_compile_options(finalis-nodetest PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis-nodetest PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()
install(TARGETS finalis-nodetest
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

add_executable(finalis-explorer apps/finalis-explorer/main.cpp)
target_link_libraries(finalis-explorer PRIVATE finalis_core)
if(FINALIS_SANITIZE)
  target_compile_options(finalis-explorer PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis-explorer PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()
install(TARGETS finalis-explorer
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

if(Qt5Widgets_FOUND)
  add_executable(finalis-wallet
    apps/finalis-wallet/main.cpp
    apps/finalis-wallet/history_merge.cpp
    apps/finalis-wallet/refresh_gate.cpp
    apps/finalis-wallet/wallet_network.cpp
    apps/finalis-wallet/wallet_window.cpp
    apps/finalis-wallet/wallet_store.cpp
    apps/finalis-wallet/confidential_memo.cpp
    apps/finalis-wallet/confidential_receive.cpp
    apps/finalis-wallet/confidential_send.cpp
    apps/finalis-wallet/widgets/activity_page.cpp
    apps/finalis-wallet/widgets/advanced_page.cpp
    apps/finalis-wallet/widgets/overview_page.cpp
    apps/finalis-wallet/widgets/receive_page.cpp
    apps/finalis-wallet/widgets/send_page.cpp
    apps/finalis-wallet/widgets/settings_page.cpp
    apps/finalis-wallet/resources.qrc
  )
  target_link_libraries(finalis-wallet PRIVATE finalis_core Qt5::Widgets)
  if(FINALIS_SANITIZE)
    target_compile_options(finalis-wallet PRIVATE ${SC_SAN_FLAGS})
    target_link_options(finalis-wallet PRIVATE -fsanitize=${SC_SAN_KINDS})
  endif()

  set(FINALIS_WALLET_DESKTOP_DIR "${CMAKE_INSTALL_DATAROOTDIR}/applications")
  set(FINALIS_WALLET_DOC_DIR "${CMAKE_INSTALL_DATAROOTDIR}/doc/finalis-wallet")
  set(FINALIS_WALLET_ICON_DIR "${CMAKE_INSTALL_DATAROOTDIR}/icons/hicolor/scalable/apps")
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/finalis-wallet.desktop.in
    ${CMAKE_CURRENT_BINARY_DIR}/finalis-wallet.desktop
    @ONLY
  )

  install(TARGETS finalis-wallet
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  )
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/finalis-wallet.desktop
    DESTINATION ${FINALIS_WALLET_DESKTOP_DIR}
  )
  install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/finalis-wallet.svg
    DESTINATION ${FINALIS_WALLET_ICON_DIR}
    RENAME finalis-wallet.svg
  )
  install(FILES
    ${CMAKE_CURRENT_SOURCE_DIR}/README.md
    ${CMAKE_CURRENT_SOURCE_DIR}/apps/finalis-wallet/README.md
    ${CMAKE_CURRENT_SOURCE_DIR}/docs/LIVE_PROTOCOL.md
    ${CMAKE_CURRENT_SOURCE_DIR}/docs/ADDRESSES.md
    DESTINATION ${FINALIS_WALLET_DOC_DIR}
  )

  add_executable(finalis-wallet-widget-tests
    tests/test_wallet_widgets.cpp
    apps/finalis-wallet/history_merge.cpp
    apps/finalis-wallet/refresh_gate.cpp
    apps/finalis-wallet/wallet_network.cpp
    apps/finalis-wallet/wallet_window.cpp
    apps/finalis-wallet/wallet_store.cpp
    apps/finalis-wallet/confidential_memo.cpp
    apps/finalis-wallet/confidential_receive.cpp
    apps/finalis-wallet/confidential_send.cpp
    apps/finalis-wallet/widgets/activity_page.cpp
    apps/finalis-wallet/widgets/advanced_page.cpp
    apps/finalis-wallet/widgets/overview_page.cpp
    apps/finalis-wallet/widgets/receive_page.cpp
    apps/finalis-wallet/widgets/send_page.cpp
    apps/finalis-wallet/widgets/settings_page.cpp
    apps/finalis-wallet/resources.qrc
  )
  target_link_libraries(finalis-wallet-widget-tests PRIVATE finalis_core Qt5::Widgets)
  target_include_directories(finalis-wallet-widget-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  if(FINALIS_SANITIZE)
    target_compile_options(finalis-wallet-widget-tests PRIVATE ${SC_SAN_FLAGS})
    target_link_options(finalis-wallet-widget-tests PRIVATE -fsanitize=${SC_SAN_KINDS})
  endif()
else()
  message(STATUS "Qt5 Widgets not found; skipping finalis-wallet target")
endif()

set(FINALIS_INSTALL_DOC_DIR "${CMAKE_INSTALL_DATAROOTDIR}/doc/finalis-core")
install(FILES
  ${CMAKE_CURRENT_SOURCE_DIR}/README.md
  ${CMAKE_CURRENT_SOURCE_DIR}/apps/finalis-explorer/README.md
  ${CMAKE_CURRENT_SOURCE_DIR}/apps/finalis-wallet/README.md
  ${CMAKE_CURRENT_SOURCE_DIR}/docs/LIVE_PROTOCOL.md
  ${CMAKE_CURRENT_SOURCE_DIR}/docs/ADDRESSES.md
  DESTINATION ${FINALIS_INSTALL_DOC_DIR}
)
install(FILES
  ${CMAKE_CURRENT_SOURCE_DIR}/branding/finalis-app-icon.png
  ${CMAKE_CURRENT_SOURCE_DIR}/branding/finalis-logo-horizontal.png
  DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/finalis-core/branding
)
if(WIN32 AND CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS)
  install(PROGRAMS ${CMAKE_INSTALL_SYSTEM_RUNTIME_LIBS}
    DESTINATION ${CMAKE_INSTALL_BINDIR}
  )
endif()

add_executable(finalis-tests
  apps/finalis-nodetest/nodetest_core.cpp
  apps/finalis-wallet/history_merge.cpp
  apps/finalis-wallet/refresh_gate.cpp
  apps/finalis-wallet/wallet_network.cpp
  apps/finalis-wallet/wallet_store.cpp
  apps/finalis-wallet/confidential_memo.cpp
  apps/finalis-wallet/confidential_receive.cpp
  apps/finalis-wallet/confidential_send.cpp
  tests/test_main.cpp
  tests/test_codec.cpp
  tests/test_release_manifest.cpp
  tests/test_signed_message.cpp
  tests/test_pcp.cpp
  tests/test_reachability_advice.cpp
  tests/test_chain_id.cpp
  tests/test_crypto.cpp
  tests/test_confidential_tx.cpp
  tests/test_address.cpp
  tests/test_p2p.cpp
  tests/test_addrman.cpp
  tests/test_endpoints.cpp
  tests/test_join_queue.cpp
  tests/test_monetary.cpp
  tests/test_wallet_amount.cpp
  tests/test_wide_arith.cpp
  tests/test_committee_schedule.cpp
  tests/test_upgrade_activation.cpp
  tests/test_state_commitment.cpp
  tests/test_smt.cpp
  tests/test_bonding.cpp
  tests/test_finality_certificate.cpp
  tests/test_vrf.cpp
  tests/test_bls12_381.cpp
  tests/test_swe.cpp
  tests/test_swe_proofs.cpp
  tests/test_timed_tx.cpp
  tests/test_height_lock.cpp
  tests/test_availability.cpp
  tests/test_snapshot.cpp
  tests/test_validator_lifecycle.cpp
  tests/test_mempool.cpp
  tests/test_frontier_execution.cpp
  tests/test_frontier_replay.cpp
  tests/test_ingress.cpp
  tests/test_hardening.cpp
  tests/test_node_hardening.cpp
  tests/test_protocol_scope.cpp
  tests/test_genesis.cpp
  tests/test_paths.cpp
  tests/test_keystore.cpp
  tests/test_wallet_send_policy.cpp
  tests/test_pending_sends.cpp
  tests/test_validator_onboarding.cpp
  tests/test_wallet_store.cpp
  tests/test_wallet_confidential_memo.cpp
  tests/test_wallet_confidential_keys.cpp
  tests/test_wallet_confidential_transfer.cpp
  tests/test_wallet_confidential_send.cpp
  tests/test_wallet_confidential_receive.cpp
  tests/test_mainnet_characterization.cpp
  tests/test_integration.cpp
  tests/test_storage_faults.cpp
  tests/test_storage_options.cpp
  tests/support/storage_fault_injection.cpp
  tests/test_lightserver.cpp
  tests/test_http_proxy.cpp
  tests/test_lightserver_noise.cpp
  tests/test_explorer.cpp
  tests/test_nodetest.cpp
)
add_dependencies(finalis-tests finalis-cli)  # tests run the real CLI, so it is never missing or old
target_link_libraries(finalis-tests PRIVATE finalis_core)
target_include_directories(finalis-tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
# Tests that check files shipped in the repo (e.g. testnet/NODETEST_SCHEDULE.json) find them here.
target_compile_definitions(finalis-tests PRIVATE FINALIS_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
if(FINALIS_SANITIZE)
  target_compile_options(finalis-tests PRIVATE ${SC_SAN_FLAGS})
  target_link_options(finalis-tests PRIVATE -fsanitize=${SC_SAN_KINDS})
endif()

if(FINALIS_BUILD_FUZZ)
  foreach(fuzz_target fuzz_p2p_frame fuzz_consensus_msgs fuzz_consensus_node fuzz_tx_parse fuzz_smt
                      fuzz_confidential fuzz_wire_codecs fuzz_sync fuzz_consensus_persistence
                      fuzz_timed_execution)
    add_executable(${fuzz_target} fuzz/${fuzz_target}.cpp)
    target_link_libraries(${fuzz_target} PRIVATE finalis_core)
    if(FINALIS_SANITIZE)
      target_compile_options(${fuzz_target} PRIVATE ${SC_SAN_FLAGS})
      target_link_options(${fuzz_target} PRIVATE -fsanitize=${SC_SAN_KINDS})
    endif()
    if(FINALIS_LIB_FUZZING_ENGINE)
      # libFuzzer/ClusterFuzzLite build: the engine supplies main(); sanitizers come from CXXFLAGS.
      target_compile_definitions(${fuzz_target} PRIVATE FINALIS_LIBFUZZER)
      separate_arguments(finalis_fuzz_engine_flags UNIX_COMMAND "${FINALIS_LIB_FUZZING_ENGINE}")
      target_link_options(${fuzz_target} PRIVATE ${finalis_fuzz_engine_flags})
    endif()
  endforeach()
  # fuzz_sync builds its reference chain with the header-only test helpers.
  target_include_directories(fuzz_sync PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
  # fuzz_consensus_persistence injects storage faults with the test-only WAL interposer (a no-op
  # without RocksDB, e.g. in the ClusterFuzzLite build).
  target_sources(fuzz_consensus_persistence PRIVATE tests/support/storage_fault_injection.cpp)
  target_include_directories(fuzz_consensus_persistence PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
endif()

enable_testing()
add_test(NAME configure-rejects-file-backend
         COMMAND ${CMAKE_COMMAND} -DSRC=${CMAKE_CURRENT_SOURCE_DIR} -DBIN=${CMAKE_CURRENT_BINARY_DIR}/configure-probe-file-backend
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_file_backend_rejected.cmake)
add_test(NAME finalis-tests COMMAND finalis-tests)
set_tests_properties(finalis-tests PROPERTIES RESOURCE_LOCK ports)
# Regression tests for open production defects (tests/KNOWN_DEFECTS.md). They fail until fixed, so
# they run as their own ctest entry: `ctest -LE known-defect` is the gate, `ctest -L known-defect`
# (or the run-known-defect-tests target) reports them.
add_test(NAME finalis-known-defects COMMAND finalis-tests)
set_tests_properties(finalis-known-defects PROPERTIES RESOURCE_LOCK ports LABELS known-defect
                     ENVIRONMENT FINALIS_TEST_KNOWN_DEFECTS=only WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
add_custom_target(run-known-defect-tests
  COMMAND ${CMAKE_COMMAND} -E env FINALIS_TEST_KNOWN_DEFECTS=only $<TARGET_FILE:finalis-tests>
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  DEPENDS finalis-tests
  USES_TERMINAL)
if(TARGET finalis-wallet-widget-tests)
  add_test(NAME finalis-wallet-widget-tests COMMAND finalis-wallet-widget-tests)
  set_tests_properties(finalis-wallet-widget-tests PROPERTIES ENVIRONMENT
    "QT_QPA_PLATFORM=offscreen;LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/tests/lsan.supp")
endif()

set(CPACK_PACKAGE_NAME "finalis-wallet")
set(CPACK_PACKAGE_VENDOR "reikagitakashi-bot")
set(CPACK_PACKAGE_CONTACT "reikagitakashi-bot")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Finalis reference desktop wallet")
set(CPACK_PACKAGE_VERSION "0.1.0")
set(CPACK_GENERATOR "TGZ;ZIP")
set(CPACK_PACKAGE_FILE_NAME "${CPACK_PACKAGE_NAME}-${CPACK_PACKAGE_VERSION}-${CMAKE_SYSTEM_NAME}")
include(CPack)

if(FINALIS_GENERATE_NGINX_CONFIG)
  set(FINALIS_NGINX_EXPLORER_SERVER_NAME "explorer.example.com" CACHE STRING "Public hostname for explorer HTTPS endpoint.")
  set(FINALIS_NGINX_RPC_SERVER_NAME "rpc.example.com" CACHE STRING "Public hostname for lightserver HTTPS RPC endpoint.")
  set(FINALIS_NGINX_EXPLORER_UPSTREAM "127.0.0.1:18080" CACHE STRING "Explorer upstream host:port.")
  set(FINALIS_NGINX_RPC_UPSTREAM "127.0.0.1:19444" CACHE STRING "Lightserver RPC upstream host:port.")
  set(FINALIS_NGINX_CORS_ORIGIN "https://www.finaliscore.org" CACHE STRING "Allowed CORS origin for explorer /api.")
  set(FINALIS_NGINX_RPC_ALLOWLIST "127.0.0.1" CACHE STRING "Semicolon-delimited allowlist IPs for /rpc.")

  string(REPLACE ";" "\n        allow " FINALIS_NGINX_RPC_ALLOW_RULES "${FINALIS_NGINX_RPC_ALLOWLIST}")
  if(FINALIS_NGINX_RPC_ALLOW_RULES)
    set(FINALIS_NGINX_RPC_ALLOW_RULES "allow ${FINALIS_NGINX_RPC_ALLOW_RULES};")
  else()
    set(FINALIS_NGINX_RPC_ALLOW_RULES "allow 127.0.0.1;")
  endif()

  set(FINALIS_NGINX_OUTPUT_DIR "${CMAKE_BINARY_DIR}/ops/nginx")
  file(MAKE_DIRECTORY "${FINALIS_NGINX_OUTPUT_DIR}")
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/packaging/nginx/finalis.conf.in
    ${FINALIS_NGINX_OUTPUT_DIR}/finalis.conf
    @ONLY
  )

  add_custom_target(finalis-nginx-config ALL
    DEPENDS ${FINALIS_NGINX_OUTPUT_DIR}/finalis.conf
  )

  install(FILES
    ${FINALIS_NGINX_OUTPUT_DIR}/finalis.conf
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/finalis-core/nginx
  )
endif()

if(FINALIS_BUILD_NGINX)
  if(WIN32)
    message(WARNING "FINALIS_BUILD_NGINX=ON is not supported on Windows in this CMake path; disabling.")
    set(FINALIS_BUILD_NGINX OFF CACHE BOOL "Build and install a local Nginx under build/third_party/nginx/install." FORCE)
  endif()
endif()

if(FINALIS_BUILD_NGINX)
  if(NOT FINALIS_GENERATE_NGINX_CONFIG)
    message(FATAL_ERROR "FINALIS_BUILD_NGINX=ON requires FINALIS_GENERATE_NGINX_CONFIG=ON.")
  endif()

  include(ExternalProject)
  set(FINALIS_NGINX_VERSION "1.28.0" CACHE STRING "Nginx version to build locally.")
  set(FINALIS_NGINX_URL "https://github.com/nginx/nginx/archive/refs/tags/release-${FINALIS_NGINX_VERSION}.tar.gz" CACHE STRING "Nginx source tarball URL.")
  set(FINALIS_NGINX_PREFIX "${CMAKE_BINARY_DIR}/third_party/nginx/install" CACHE PATH "Local install prefix for built Nginx.")

  # DOWNLOAD_EXTRACT_TIMESTAMP exists from CMake 3.24; older versions read it as a second URL and fail
  # to configure ("At least one entry of URL is a path").
  set(_finalis_nginx_download_args)
  if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.24")
    list(APPEND _finalis_nginx_download_args DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  endif()
  ExternalProject_Add(finalis_nginx_build
    URL ${FINALIS_NGINX_URL}
    ${_finalis_nginx_download_args}
    PREFIX ${CMAKE_BINARY_DIR}/third_party/nginx
    EXCLUDE_FROM_ALL TRUE
    BUILD_IN_SOURCE TRUE
    CONFIGURE_COMMAND /bin/sh ${CMAKE_CURRENT_SOURCE_DIR}/packaging/nginx/configure_nginx.sh <SOURCE_DIR> ${FINALIS_NGINX_PREFIX}
    BUILD_COMMAND make
    INSTALL_COMMAND make install
    BUILD_BYPRODUCTS ${FINALIS_NGINX_PREFIX}/sbin/nginx
  )

  add_custom_command(
    OUTPUT ${FINALIS_NGINX_PREFIX}/conf/conf.d/finalis.conf
    COMMAND ${CMAKE_COMMAND} -E make_directory ${FINALIS_NGINX_PREFIX}/conf/conf.d
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      ${FINALIS_NGINX_OUTPUT_DIR}/finalis.conf
      ${FINALIS_NGINX_PREFIX}/conf/conf.d/finalis.conf
    DEPENDS finalis_nginx_build ${FINALIS_NGINX_OUTPUT_DIR}/finalis.conf
  )

  set(_finalis_nginx_in_all ${FINALIS_NGINX_BUILD_IN_ALL})
  if(DEFINED ENV{CI} AND "$ENV{CI}" STREQUAL "true")
    set(_finalis_nginx_in_all OFF)
  endif()

  if(_finalis_nginx_in_all)
    add_custom_target(finalis-nginx ALL
      DEPENDS ${FINALIS_NGINX_PREFIX}/conf/conf.d/finalis.conf
    )
  else()
    add_custom_target(finalis-nginx
      DEPENDS ${FINALIS_NGINX_PREFIX}/conf/conf.d/finalis.conf
    )
  endif()
endif()
