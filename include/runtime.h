#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace bridgeanything::app {

namespace ba = ::bridgeanything;
using Clock = std::chrono::steady_clock;

inline constexpr std::size_t max_frame_size = 65536;
inline constexpr std::size_t max_packets_per_event = 64;
inline constexpr std::uint32_t nat_broadcast_ip = 0xffffffffU;

}  // namespace bridgeanything::app
