#pragma once

#include "linux_network.h"
#include "options.h"
#include "protocol.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace bridgeanything::app {

class BridgeDaemon {
public:
    BridgeDaemon(Options options, std::size_t index, std::shared_ptr<ForwardingState> forwarding);
    ~BridgeDaemon();

    int fd() const noexcept;
    void service();

private:
    struct Guest {
        std::size_t tap_index{};
        ba::MacAddress mac{};
        Clock::time_point expires{};
        Clock::time_point next_host_attempt{};
    };

    struct TapPort {
        std::string name;
        int ifindex{-1};
        int socket_fd{-1};
    };

    void cleanup() noexcept;
    void add_epoll(int fd);
    void receive_tap(std::size_t tap_index, std::vector<std::uint8_t>& buffer);
    void receive_bridge_tap(std::vector<std::uint8_t>& buffer);
    void receive_host_bridge(std::vector<std::uint8_t>& buffer);
    void receive_uplink(std::vector<std::uint8_t>& buffer);
    void receive_ip(std::vector<std::uint8_t>& buffer);
    void process_tap_frame(std::size_t tap_index, std::span<std::uint8_t> frame);
    void process_ethernet_frame(std::size_t tap_index, std::span<std::uint8_t> frame,
                                const ba::EthernetView& ethernet);
    void process_wifi_frame(std::size_t tap_index, std::span<std::uint8_t> frame,
                            const ba::EthernetView& ethernet);
    void process_ip_frame(std::size_t tap_index, std::span<std::uint8_t> frame,
                          const ba::EthernetView& ethernet);
    void process_uplink_frame(std::span<std::uint8_t> frame);
    static ba::Ipv6VlanKey::addr_t ipv6_addr(std::span<const std::uint8_t> bytes);
    void learn_ipv6(std::span<const std::uint8_t> address, std::size_t tap_index,
                    const ba::MacAddress& mac, std::optional<std::uint16_t> vlan_id);
    void learn_ip(std::uint32_t address, std::size_t tap_index, const ba::MacAddress& mac,
                  std::optional<std::uint16_t> vlan_id);
    bool valid_guest_ip(std::uint32_t address) const;
    void send_ip_to_guest(std::span<const std::uint8_t> packet, const Guest& guest);
    void queue_for_neighbor(std::uint32_t address, std::span<const std::uint8_t> packet);
    void expire_pending();
    void expire_entries();
    void flood_taps(std::span<const std::uint8_t> frame,
                    std::optional<std::size_t> except = std::nullopt);
    void send_to_tap(std::size_t tap_index, std::span<const std::uint8_t> frame);
    void send_to_uplink(std::span<const std::uint8_t> frame);
    void query_uplink_mac();

    Options options_;
    std::vector<TapPort> taps_;
    std::vector<std::pair<std::string, unsigned int>> created_taps_;
    int uplink_fd_{-1};
    int uplink_index_{-1};
    int bridge_tap_fd_{-1};
    int host_bridge_fd_{-1};
    std::string bridge_tap_name_;
    int epoll_fd_{-1};
    ba::MacAddress uplink_mac_{};
    ba::MacAddress host_probe_mac_{};
    std::unique_ptr<IpResources> ip_;
    std::unique_ptr<HostConnectivity> host_connectivity_;
    std::unordered_map<ba::MacAddress, std::size_t, ba::MacHash> mac_to_tap_;
    std::unordered_map<ba::VlanKey, Guest, ba::VlanKeyHash> ip_to_guest_;
    std::unordered_map<ba::Ipv6VlanKey, Guest, ba::Ipv6VlanKeyHash> ipv6_to_guest_;
    struct PendingNeighbor {
        std::vector<std::vector<std::uint8_t>> packets;
        Clock::time_point started;
        Clock::time_point last_probe;
    };
    std::unordered_map<std::uint32_t, PendingNeighbor> pending_neighbors_;
    LeasePool leases_;
    Clock::time_point last_expire_{};
};

}  // namespace bridgeanything::app
