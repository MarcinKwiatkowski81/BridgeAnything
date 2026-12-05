#pragma once

#include "nat_config.h"

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace bridgeanything::app {

void throw_errno(std::string_view action);

struct BridgeTap {
    int fd{-1};
    int ifindex{-1};
};

BridgeTap create_bridge_tap(const std::string& tap_name, const std::string& bridge_name);
int open_packet_socket(const std::string& ifname, int ifindex, bool promiscuous);
int create_persistent_tap(const std::string& name, std::optional<uid_t> owner);
void remove_persistent_tap(const std::string& name, unsigned int ifindex) noexcept;
void run_nft_commands(const std::string& commands);
unsigned int create_managed_bridge(const std::string& name, bool stp);
unsigned int create_managed_vlan(const std::string& name, unsigned int parent, std::uint16_t id);
void delete_managed_link(const std::string& name, unsigned int index, bool bridge);
unsigned int managed_link_master(const std::string& name, unsigned int index);
void change_managed_master(const std::string& name, unsigned int index,
                           unsigned int expected, unsigned int master);
void change_managed_vlan(const std::string& name, unsigned int index, std::uint16_t id,
                         bool pvid, bool self, bool add);
void change_managed_address(const std::string& name, unsigned int index,
                            std::uint32_t address, unsigned int prefix, bool add);
void change_managed_route(const std::string& name, unsigned int index,
                          std::uint32_t destination, unsigned int prefix,
                          std::optional<std::uint32_t> gateway, bool add);

class HostConnectivity {
public:
    HostConnectivity(std::string uplink, std::string bridge, std::size_t index);
    ~HostConnectivity();
    HostConnectivity(const HostConnectivity&) = delete;
    HostConnectivity& operator=(const HostConnectivity&) = delete;

    bool add(std::uint32_t address);
    bool contains(std::uint32_t address) const;
    void remove(std::uint32_t address);

private:
    struct GuestResources {
        bool filter{false};
        bool route{false};
    };

    std::string uplink_;
    std::string bridge_;
    std::string table_;
    unsigned int uplink_index_{};
    unsigned int bridge_index_{};
    std::map<std::uint32_t, GuestResources> routes_;
};

class ForwardingState {
public:
    ForwardingState();
    ~ForwardingState();
    ForwardingState(const ForwardingState&) = delete;
    ForwardingState& operator=(const ForwardingState&) = delete;

private:
    char original_{'0'};
    bool changed_{false};
};

class IpResources {
public:
    IpResources(const std::string& uplink, const NatConfig& config, std::size_t index,
                std::shared_ptr<ForwardingState> forwarding, bool masquerade);
    ~IpResources();
    IpResources(const IpResources&) = delete;
    IpResources& operator=(const IpResources&) = delete;

    int fd() const noexcept;
    const std::string& tun_name() const noexcept;

private:
    void install_nft();
    void remove_nft_table(const std::string& family, const std::string& table) noexcept;
    void cleanup() noexcept;

    std::string uplink_;
    NatConfig config_;
    bool masquerade_;
    const std::string tun_name_;
    std::string filter_table_;
    std::string nat_table_;
    int tun_fd_{-1};
    std::shared_ptr<ForwardingState> forwarding_;
    bool tables_created_{false};
};

}  // namespace bridgeanything::app
