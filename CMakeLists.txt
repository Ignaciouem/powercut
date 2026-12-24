cmake_minimum_required(VERSION 3.25)
project(powercut LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "powercut requires Linux: limactl shell linux-lab -- make verify")
endif()
if(NOT CMAKE_GENERATOR MATCHES "Ninja")
  message(FATAL_ERROR "Use Ninja: cmake -G Ninja -S . -B /tmp/powercut/build")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()
add_compile_options(-Wall -Wextra -Werror)
add_compile_definitions(_GNU_SOURCE _FILE_OFFSET_BITS=64)

find_package(SQLite3 REQUIRED)

# --- powercut. Everything but main() is a library, so the parser self-test runs the same objects.
file(GLOB POWERCUT_SOURCES CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/src/*.cpp")
list(REMOVE_ITEM POWERCUT_SOURCES "${PROJECT_SOURCE_DIR}/src/main.cpp")
add_library(powercut_core STATIC ${POWERCUT_SOURCES})
target_include_directories(powercut_core PUBLIC src)
add_executable(powercut src/main.cpp)
target_link_libraries(powercut PRIVATE powercut_core)

# --- Calibration targets
add_executable(mini_wal targets/mini_wal.cpp)
add_executable(sqlite_wal targets/sqlite_wal.cpp)
target_link_libraries(sqlite_wal PRIVATE SQLite::SQLite3)

# --- Harness
add_executable(checker_selftest tests/checker_selftest.cpp)
target_link_libraries(checker_selftest PRIVATE SQLite::SQLite3)
add_executable(parser_selftest tests/parser_selftest.cpp)
target_link_libraries(parser_selftest PRIVATE powercut_core)
add_executable(calibrate tests/calibrate.cpp)

enable_testing()

foreach(t mini_wal sqlite_wal)
  add_test(NAME selftest.${t} COMMAND checker_selftest ${t} $<TARGET_FILE:${t}>)
  set_tests_properties(selftest.${t} PROPERTIES LABELS selftest TIMEOUT 120)
endforeach()
add_test(NAME selftest.parser COMMAND parser_selftest)
set_tests_properties(selftest.parser PROPERTIES LABELS selftest TIMEOUT 120)

# One gate at a time: each powercut runs its own pool of worker processes, and /tmp is a
# 2 GiB tmpfs. RUN_SERIAL already excludes every other test; the lock names the resource.
# A Phase 2A gate passes the filesystem as an extra argument (SPEC §10).
function(add_gate name gate sector)
  add_test(NAME calibrate.${name}
    COMMAND calibrate ${gate} $<TARGET_FILE:powercut>
            $<TARGET_FILE:mini_wal> $<TARGET_FILE:sqlite_wal> ${sector} ${ARGN})
  set_tests_properties(calibrate.${name} PROPERTIES
    LABELS calibration RUN_SERIAL TRUE RESOURCE_LOCK powercut_dm TIMEOUT 1800)
endfunction()

add_gate(preflight preflight 512)
add_gate(teardown teardown 512)
foreach(ss 512 4096)
  foreach(gate
      replay_identity log_reject determinism repro
      mini_wal_clean mutant_no_fdatasync mutant_no_dir_fsync mutant_ack_before_sync
      sqlite_full sqlite_normal)
    add_gate(${gate}.${ss} ${gate} ${ss})
  endforeach()
endforeach()

# --- Phase 2A
add_gate(fs_preflight fs_preflight 512)
foreach(fs xfs btrfs)
  add_gate(teardown.${fs} teardown 512 ${fs})
  foreach(ss 512 4096)
    add_gate(replay_identity.${fs}.${ss} fs_replay_identity ${ss} ${fs})
    foreach(gate
        mini_wal_clean mutant_no_fdatasync mutant_no_dir_fsync mutant_ack_before_sync
        sqlite_full sqlite_normal)
      add_gate(${gate}.${fs}.${ss} ${gate} ${ss} ${fs})
    endforeach()
  endforeach()
endforeach()
foreach(fs ext4 xfs)
  add_gate(superblock.${fs}.512 superblock 512 ${fs})
endforeach()
foreach(fs ext4 xfs btrfs)
  add_gate(health.${fs} health 4096 ${fs})
  foreach(ss 512 4096)
    add_gate(bundle.${fs}.${ss} bundle ${ss} ${fs})
  endforeach()
endforeach()
add_gate(bundle_reject bundle_reject 512 ext4)
