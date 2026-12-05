cmake_minimum_required(VERSION 3.20)
project(bridgeanything VERSION 0.1.0 LANGUAGES CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(NFTABLES REQUIRED IMPORTED_TARGET libnftables)
find_package(yaml-cpp REQUIRED)
find_package(nlohmann_json 3.9 REQUIRED)

add_executable(bridgeanything
    src/main.cpp
    src/options.cpp
    src/daemon_process.cpp
    src/switch_config.cpp
    src/managed_network.cpp
    src/managed_switch.cpp
    src/linux_network.cpp
    src/protocol.cpp
    src/bridge_daemon.cpp
    src/bridge_manager.cpp)
target_include_directories(bridgeanything PRIVATE include)
target_link_libraries(bridgeanything PRIVATE PkgConfig::NFTABLES yaml-cpp nlohmann_json::nlohmann_json)
target_compile_options(bridgeanything PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

include(CTest)
if(BUILD_TESTING)
    add_executable(switch_config_tests tests/switch_config_tests.cpp
        src/switch_config.cpp src/linux_network.cpp)
    target_include_directories(switch_config_tests PRIVATE include)
    target_link_libraries(switch_config_tests PRIVATE PkgConfig::NFTABLES yaml-cpp nlohmann_json::nlohmann_json)
    target_compile_options(switch_config_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    add_test(NAME switch_config_tests COMMAND switch_config_tests)
    add_executable(packet_tests tests/packet_tests.cpp)
    target_include_directories(packet_tests PRIVATE include)
    target_compile_options(packet_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    add_test(NAME packet_tests COMMAND packet_tests)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME console_tests
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/console_tests.py)
        add_test(NAME config_cli
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/config_cli.py
                    $<TARGET_FILE:bridgeanything>)
    endif()
    find_program(UNSHARE_EXECUTABLE unshare)
    if(Python3_Interpreter_FOUND AND UNSHARE_EXECUTABLE)
        add_library(test_fast_clock SHARED tests/fast_clock.cpp)
        add_test(NAME nat_namespace
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nat_namespace.py
                    ${UNSHARE_EXECUTABLE} $<TARGET_FILE:bridgeanything>)
        set_tests_properties(nat_namespace PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 40)
        add_test(NAME multi_bridge_namespace
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/multi_bridge.py
                    ${UNSHARE_EXECUTABLE} $<TARGET_FILE:bridgeanything>
                    $<TARGET_FILE:test_fast_clock>)
        set_tests_properties(multi_bridge_namespace PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
        add_test(NAME routed_namespace
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/routed_namespace.py
                    ${UNSHARE_EXECUTABLE} $<TARGET_FILE:bridgeanything>)
        set_tests_properties(routed_namespace PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
        add_test(NAME managed_namespace
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/managed_namespace.py
                    ${UNSHARE_EXECUTABLE} $<TARGET_FILE:bridgeanything>)
        set_tests_properties(managed_namespace PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
        add_test(NAME console_namespace
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/managed_namespace.py
                    ${UNSHARE_EXECUTABLE} $<TARGET_FILE:bridgeanything>
                    ${CMAKE_CURRENT_SOURCE_DIR}/tools/bridgeanything-console.py)
        set_tests_properties(console_namespace PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
    endif()
endif()

install(TARGETS bridgeanything RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(PROGRAMS tools/bridgeanything-console.py DESTINATION ${CMAKE_INSTALL_BINDIR}
        RENAME bridgeanything-console)
install(FILES packaging/bridgeanything@.service
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/systemd/system)
install(FILES docs/bridgeanything.1 docs/bridgeanything-console.1
        DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
install(FILES debian/examples/switch.yaml
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/bridgeanything/examples)
