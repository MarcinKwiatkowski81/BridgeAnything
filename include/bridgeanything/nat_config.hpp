#pragma once

#include <arpa/inet.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

namespace bridgeanything {

inline std::uint32_t parse_ipv4_address(const std::string& value) {
    in_addr address{};
    if (inet_pton(AF_INET, value.c_str(), &address) != 1) {
        throw std::invalid_argument("invalid IPv4 address: " + value);
    }
    return ntohl(address.s_addr);
}

inline std::string format_ipv4_address(std::uint32_t value) {
    const in_addr address{htonl(value)};
    char buffer[INET_ADDRSTRLEN]{};
    if (inet_ntop(AF_INET, &address, buffer, sizeof(buffer)) == nullptr) {
        throw std::runtime_error("could not format IPv4 address");
    }
    return buffer;
}

struct NatConfig {
    std::uint32_t network{};
    std::uint32_t mask{};
    std::uint32_t gateway{};
    std::uint32_t pool_first{};
    std::uint32_t pool_last{};
    std::uint32_t dns{};
    unsigned int prefix{};

    std::string network_cidr() const {
        return format_ipv4_address(network) + "/" + std::to_string(prefix);
    }

    std::string gateway_cidr() const {
        return format_ipv4_address(gateway) + "/" + std::to_string(prefix);
    }
};

inline NatConfig make_nat_config(const std::string& cidr, const std::string& dns,
                                 std::string_view mode = "NAT") {
    const auto slash = cidr.find('/');
    if (slash == std::string::npos || slash == 0 || slash + 1 == cidr.size()) {
        throw std::invalid_argument(std::string(mode) + " network must be an IPv4 network in CIDR notation");
    }
    const std::string_view prefix_text(cidr.data() + slash + 1, cidr.size() - slash - 1);
    unsigned int prefix = 0;
    const auto result = std::from_chars(prefix_text.data(),
                                        prefix_text.data() + prefix_text.size(), prefix);
    if (result.ec != std::errc{} || result.ptr != prefix_text.data() + prefix_text.size() ||
        prefix < 1 || prefix > 30) {
        throw std::invalid_argument(std::string(mode) + " network prefix must be between /1 and /30");
    }

    const std::uint32_t network = parse_ipv4_address(cidr.substr(0, slash));
    const std::uint32_t mask = 0xffffffffU << (32U - prefix);
    const std::uint32_t broadcast = network | ~mask;
    if ((network & mask) != network) {
        throw std::invalid_argument(std::string(mode) + " network must not contain host bits: " + cidr);
    }
    if (network < 0x01000000U || broadcast >= 0xe0000000U ||
        (network <= 0x7fffffffU && broadcast >= 0x7f000000U)) {
        throw std::invalid_argument(std::string(mode) + " network must contain only unicast IPv4 addresses");
    }
    const std::uint32_t dns_ip = parse_ipv4_address(dns);
    if (dns_ip < 0x01000000U || (dns_ip >> 24U) == 127U ||
        dns_ip >= 0xe0000000U) {
        throw std::invalid_argument(std::string(mode) + " DNS must be a unicast IPv4 address: " + dns);
    }
    const std::uint32_t last = std::min(broadcast - 1U, network + 250U);
    const std::uint32_t first = last >= network + 10U ? network + 10U : network + 2U;
    return NatConfig{network, mask, network + 1U, first, last, dns_ip, prefix};
}

}  // namespace bridgeanything
