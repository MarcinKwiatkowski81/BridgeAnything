#pragma once

#include "nat_config.h"
#include "packet.h"
#include "runtime.h"

#include <sys/types.h>

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace bridgeanything::app {

inline constexpr ba::MacAddress virtual_gateway_mac{0x02, 0x42, 0x41, 0x00, 0x00, 0x01};

enum class Mode { wifi_l2, ethernet_l2, nat, routed };

inline bool ip_mode(Mode mode) { return mode == Mode::nat || mode == Mode::routed; }

struct Options {
    std::string name;
    std::optional<std::string> group;
    ba::MacAddress gateway_mac{virtual_gateway_mac};
    Mode mode{Mode::wifi_l2};
    std::string uplink;
    std::optional<std::string> bridge;
    std::vector<std::string> taps;
    std::optional<uid_t> tap_owner;
    ba::NatConfig subnet{ba::make_nat_config("10.77.0.0/24", "1.1.1.1")};
    bool routed_dhcp{true};
    bool host_connectivity{false};
};

struct ProgramOptions {
    std::vector<Options> bridges;
    bool daemon{false};
    std::function<std::vector<Options>()> reload;
    std::optional<std::string> managed_config;
    std::optional<std::string> api_socket;
};

ProgramOptions parse_options(int argc, char** argv);

}  // namespace bridgeanything::app
