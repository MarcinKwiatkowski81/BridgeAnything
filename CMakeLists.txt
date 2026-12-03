cmake_minimum_required(VERSION 3.20)
project(bridgeanything VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(NFTABLES REQUIRED IMPORTED_TARGET libnftables)

add_executable(bridgeanything src/main.cpp)
target_include_directories(bridgeanything PRIVATE include)
target_link_libraries(bridgeanything PRIVATE PkgConfig::NFTABLES)
target_compile_options(bridgeanything PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

include(CTest)
if(BUILD_TESTING)
    add_executable(packet_tests tests/packet_tests.cpp)
    target_include_directories(packet_tests PRIVATE include)
    target_compile_options(packet_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    add_test(NAME packet_tests COMMAND packet_tests)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    find_program(UNSHARE_EXECUTABLE unshare)
    if(Python3_Interpreter_FOUND AND UNSHARE_EXECUTABLE)
        add_test(NAME nat_namespace
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nat_namespace.py
                    ${UNSHARE_EXECUTABLE} $<TARGET_FILE:bridgeanything>)
        set_tests_properties(nat_namespace PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 40)
    endif()
endif()

install(TARGETS bridgeanything RUNTIME DESTINATION bin)
