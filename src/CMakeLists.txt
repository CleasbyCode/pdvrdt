cmake_minimum_required(VERSION 3.20)

# The release version lives in common.h (PDVRDT_VERSION) so there is exactly one
# place to bump it. Nothing here consumed PROJECT_VERSION, so it is not restated.
project(pdvrdt LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "pdvrdt requires Linux.")
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 14)
  message(FATAL_ERROR "pdvrdt requires GCC 14 or newer.")
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 18)
  message(FATAL_ERROR "pdvrdt requires Clang 18 or newer with libstdc++ 14 or newer.")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(PDVRDT_OPT_LEVEL "-O2" CACHE STRING "Optimization flag for pdvrdt")
set_property(CACHE PDVRDT_OPT_LEVEL PROPERTY STRINGS -O0 -O1 -O2 -O3 -Og -Os -Oz)
if(NOT PDVRDT_OPT_LEVEL MATCHES "^-O(0|1|2|3|g|s|z)$")
  message(FATAL_ERROR "Unsupported PDVRDT_OPT_LEVEL: ${PDVRDT_OPT_LEVEL}")
endif()

set(PDVRDT_FORTIFY_LEVEL "3" CACHE STRING "_FORTIFY_SOURCE level")
set_property(CACHE PDVRDT_FORTIFY_LEVEL PROPERTY STRINGS 2 3)
if(NOT PDVRDT_FORTIFY_LEVEL MATCHES "^[23]$")
  message(FATAL_ERROR "PDVRDT_FORTIFY_LEVEL must be 2 or 3.")
endif()

option(PDVRDT_ENABLE_LTO "Enable link-time optimization for the release binary" ON)

# release  -- the hardened, optimized binary users build and install.
# sanitize -- ASan + UBSan for fuzzing and regression triage. Kept in-tree so
#             that build is reproducible rather than a hand-rolled command line,
#             and so the hardening flags below (which conflict with the
#             sanitizers, or merely bury their reports) are applied only to the
#             release build.
set(PDVRDT_BUILD_MODE "release" CACHE STRING "pdvrdt build mode")
set_property(CACHE PDVRDT_BUILD_MODE PROPERTY STRINGS release sanitize)
if(NOT PDVRDT_BUILD_MODE MATCHES "^(release|sanitize)$")
  message(FATAL_ERROR "PDVRDT_BUILD_MODE must be release or sanitize.")
endif()

find_path(SODIUM_INCLUDE_DIR sodium.h REQUIRED)
find_library(SODIUM_LIBRARY NAMES sodium REQUIRED)
find_package(ZLIB REQUIRED)
# The Reddit carrier's embed, extract and PNG encode run on worker threads.
find_package(Threads REQUIRED)
find_path(LIBDEFLATE_INCLUDE_DIR libdeflate.h REQUIRED)
find_library(LIBDEFLATE_LIBRARY NAMES deflate REQUIRED)

# libdeflate floor. It was first set by level-0 (stored) compression, which
# arrived in 1.8; stored streams are now written by StoredZlibWriter in
# compression.cpp, so that reason no longer applies. The floor stays at 1.8 as the
# oldest release pdvrdt has been checked against: every libdeflate call it now
# makes (level-6 compressors, zlib_compress_bound, zlib_decompress_ex, adler32,
# crc32) predates it, but lowering it needs a build and test run against the
# older release first. compression.cpp carries the same floor as a #error, so a
# hand-rolled build cannot slip past this either.
set(PDVRDT_LIBDEFLATE_MIN_VERSION "1.8")
unset(LIBDEFLATE_VERSION)
if(EXISTS "${LIBDEFLATE_INCLUDE_DIR}/libdeflate.h")
  file(STRINGS "${LIBDEFLATE_INCLUDE_DIR}/libdeflate.h" PDVRDT_LIBDEFLATE_VERSION_LINE
       REGEX "^#define[ \t]+LIBDEFLATE_VERSION_STRING[ \t]+\"[0-9]+\\.[0-9]+")
  if(PDVRDT_LIBDEFLATE_VERSION_LINE MATCHES "\"([0-9]+\\.[0-9]+(\\.[0-9]+)?)\"")
    set(LIBDEFLATE_VERSION "${CMAKE_MATCH_1}")
  endif()
endif()
if(NOT LIBDEFLATE_VERSION)
  message(FATAL_ERROR
    "Unable to read LIBDEFLATE_VERSION_STRING from "
    "${LIBDEFLATE_INCLUDE_DIR}/libdeflate.h. pdvrdt requires libdeflate "
    ">= ${PDVRDT_LIBDEFLATE_MIN_VERSION}.")
elseif(LIBDEFLATE_VERSION VERSION_LESS PDVRDT_LIBDEFLATE_MIN_VERSION)
  message(FATAL_ERROR
    "pdvrdt requires libdeflate >= ${PDVRDT_LIBDEFLATE_MIN_VERSION}; "
    "found ${LIBDEFLATE_VERSION}.")
endif()
message(STATUS "Found libdeflate ${LIBDEFLATE_VERSION}")

add_executable(pdvrdt
  args.cpp
  compression.cpp
  conceal.cpp
  encryption.cpp
  image.cpp
  io_utils.cpp
  lodepng_crc32.cpp
  main.cpp
  key_codec.cpp
  png_decode.cpp
  png_utils.cpp
  recover.cpp
  reddit_steg.cpp
  lodepng/lodepng_build.cpp
)

target_include_directories(pdvrdt PRIVATE
  "${SODIUM_INCLUDE_DIR}"
  "${LIBDEFLATE_INCLUDE_DIR}"
)

target_compile_options(pdvrdt PRIVATE
  -Wall
  -Wextra
  -Wpedantic
  -Wshadow
  -Wconversion
  -Wformat
  -Wformat-security
)

# Control-flow protection and register scrubbing are architecture-specific.
set(PDVRDT_ARCH_HARDENING "")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64|i[3-6]86)$")
  set(PDVRDT_ARCH_HARDENING -fcf-protection=full -fzero-call-used-regs=used-gpr)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
  set(PDVRDT_ARCH_HARDENING -mbranch-protection=standard)
endif()

# GCC's -O2 defaults to -fvect-cost-model=very-cheap, which skips vectorizing
# the PNG filter/unfilter and activity-sum pixel loops; 'cheap' restores full
# SIMD parity with -O3 without its cold-path inlining and loop-unswitching bloat.
set(PDVRDT_VEC_FLAGS "")
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND PDVRDT_OPT_LEVEL STREQUAL "-O2")
  set(PDVRDT_VEC_FLAGS -fvect-cost-model=cheap)
endif()

if(PDVRDT_BUILD_MODE STREQUAL "release")
  target_compile_options(pdvrdt PRIVATE
    "${PDVRDT_OPT_LEVEL}"
    ${PDVRDT_VEC_FLAGS}
    -march=native
    -pipe
    -ffunction-sections
    -fdata-sections
    -fstack-protector-strong
    -fstack-clash-protection
    ${PDVRDT_ARCH_HARDENING}
    -fPIE
    -ftrivial-auto-var-init=zero
  )
  target_compile_definitions(pdvrdt PRIVATE
    NDEBUG
    _GLIBCXX_ASSERTIONS
    "_FORTIFY_SOURCE=${PDVRDT_FORTIFY_LEVEL}"
  )
  target_link_options(pdvrdt PRIVATE
    -s
    -pie
    -Wl,--gc-sections,-z,relro,-z,now,-z,noexecstack,-z,separate-code
  )
else()
  # -O1 keeps the sanitizers usable without making them unbearably slow.
  # No -s: stripping would throw away the symbols their reports are made of.
  # No _FORTIFY_SOURCE: it needs an optimizing build and duplicates what ASan
  # already checks, more precisely.
  target_compile_options(pdvrdt PRIVATE
    -O1
    -g3
    -fno-omit-frame-pointer
    -fsanitize=address,undefined
    -fno-sanitize-recover=all
    -fstack-protector-strong
  )
  target_compile_definitions(pdvrdt PRIVATE _GLIBCXX_ASSERTIONS)
  target_link_options(pdvrdt PRIVATE -fsanitize=address,undefined)
endif()

target_link_libraries(pdvrdt PRIVATE
  "${SODIUM_LIBRARY}"
  ZLIB::ZLIB
  "${LIBDEFLATE_LIBRARY}"
  Threads::Threads
)

# LTO is a release-only concern; it obscures sanitizer stack traces.
if(PDVRDT_ENABLE_LTO AND PDVRDT_BUILD_MODE STREQUAL "release")
  include(CheckIPOSupported)
  check_ipo_supported(RESULT PDVRDT_IPO_SUPPORTED OUTPUT PDVRDT_IPO_ERROR LANGUAGES CXX)
  if(NOT PDVRDT_IPO_SUPPORTED)
    message(FATAL_ERROR "The selected compiler does not support LTO: ${PDVRDT_IPO_ERROR}")
  endif()
  set_property(TARGET pdvrdt PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()
