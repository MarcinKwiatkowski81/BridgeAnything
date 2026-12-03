#pragma once

#include "nat_config.h"
#include "packet.h"
#include "runtime.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

namespace bridgeanything::app {

struct DhcpPacketView {
    std::size_t udp_offset{};
    std::size_t dhcp_offset{};
    std::size_t ip_end{};
    std::uint8_t op{};
    std::uint8_t hlen{};
    std::uint32_t xid{};
    std::uint32_t offered_ip{};
    std::uint32_t client_address{};
    std::uint32_t requested_ip{};
    std::uint32_t server_identifier{};
    bool has_requested_ip{};
    bool has_server_identifier{};
    ba::MacAddress client_mac{};
    std::uint8_t message_type{};
};

std::optional<DhcpPacketView> parse_dhcp(std::span<const std::uint8_t> frame,
                                        const ba::EthernetView& ethernet,
                                        const ba::Ipv4View& ip);
std::optional<std::uint32_t> arp_protocol_address(std::span<const std::uint8_t> frame,
                                                  const ba::EthernetView& ethernet,
                                                  bool target);
void write_mac(std::uint8_t* destination, const ba::MacAddress& mac);
std::vector<std::uint8_t> make_arp_reply(const ba::MacAddress& guest_mac,
                                         std::uint32_t guest_ip, std::uint32_t gateway,
                                         const ba::MacAddress& gateway_mac);
std::vector<std::uint8_t> make_arp_request(std::uint32_t target, std::uint32_t gateway,
                                           const ba::MacAddress& gateway_mac);
std::vector<std::uint8_t> make_dhcp_reply(const ba::MacAddress& guest_mac,
                                           const DhcpPacketView& request,
                                           std::uint32_t offered_ip, std::uint8_t message_type,
                                           const ba::NatConfig& config,
                                           const ba::MacAddress& gateway_mac);

class LeasePool {
public:
    explicit LeasePool(const ba::NatConfig& config);
    std::optional<std::uint32_t> lease(const ba::MacAddress& mac);
    std::optional<ba::MacAddress> owner(std::uint32_t address);
    bool owns(const ba::MacAddress& mac, std::uint32_t address);

private:
    struct Lease {
        std::uint32_t address{};
        Clock::time_point expires{};
    };

    void expire(Clock::time_point now);

    const std::uint32_t first_;
    const std::uint32_t last_;
    std::unordered_map<ba::MacAddress, Lease, ba::MacHash> by_mac_;
    std::unordered_map<std::uint32_t, ba::MacAddress> by_ip_;
};

}  // namespace bridgeanything::app
