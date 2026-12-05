#include "linux_network.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_ether.h>
#include <linux/if_bridge.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <nftables/libnftables.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fstream>
#include <iostream>
#include <span>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace bridgeanything::app {

void throw_errno(std::string_view action) {
    throw std::runtime_error(std::string(action) + ": " + std::strerror(errno));
}

namespace {

void require_nft(const std::string& commands) {
    std::unique_ptr<nft_ctx, decltype(&nft_ctx_free)> context(
        nft_ctx_new(NFT_CTX_DEFAULT), &nft_ctx_free);
    if (!context) throw std::runtime_error("could not create libnftables context");
    if (nft_ctx_buffer_error(context.get()) != 0) {
        throw std::runtime_error("could not buffer libnftables errors");
    }
    if (nft_run_cmd_from_buffer(context.get(), commands.c_str()) != 0) {
        const char* error = nft_ctx_get_error_buffer(context.get());
        throw std::runtime_error(std::string("libnftables: ") +
                                 (error && *error ? error : "command failed"));
    }
}

template <typename Body>
struct RouteRequest {
    nlmsghdr header{};
    Body body{};
    std::array<std::uint8_t, 2048> attributes{};
};

template <typename Body, typename Value>
void add_route_attribute(RouteRequest<Body>& request, std::uint16_t type,
                         const Value& value) {
    const std::size_t offset = NLMSG_ALIGN(request.header.nlmsg_len);
    const std::size_t length = RTA_LENGTH(sizeof(value));
    if (offset + RTA_ALIGN(length) > sizeof(request)) {
        throw std::runtime_error("rtnetlink request is too large");
    }
    rtattr attribute{};
    attribute.rta_type = type;
    attribute.rta_len = static_cast<std::uint16_t>(length);
    auto* bytes = reinterpret_cast<std::uint8_t*>(&request);
    std::memcpy(bytes + offset, &attribute, sizeof(attribute));
    std::memcpy(bytes + offset + RTA_LENGTH(0), &value, sizeof(value));
    request.header.nlmsg_len = static_cast<std::uint32_t>(offset + RTA_ALIGN(length));
}

std::vector<std::uint8_t> send_route_request(nlmsghdr& request, std::string_view action,
                                             std::uint16_t response_type = 0) {
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) throw_errno("open rtnetlink socket");
    std::vector<std::uint8_t> result;
    try {
        const timeval timeout{5, 0};
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
            throw_errno("set rtnetlink timeout");
        }
        request.nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;
        request.nlmsg_seq = 1;
        sockaddr_nl kernel{};
        kernel.nl_family = AF_NETLINK;
        const ssize_t sent = sendto(fd, &request, request.nlmsg_len, 0,
                                    reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel));
        if (sent < 0) throw_errno(action);
        if (static_cast<std::size_t>(sent) != request.nlmsg_len) {
            throw std::runtime_error(std::string(action) + ": short rtnetlink send");
        }
        alignas(nlmsghdr) std::array<std::uint8_t, 8192> response{};
        while (true) {
            sockaddr_nl sender{};
            iovec iov{response.data(), response.size()};
            msghdr message{};
            message.msg_name = &sender;
            message.msg_namelen = sizeof(sender);
            message.msg_iov = &iov;
            message.msg_iovlen = 1;
            const ssize_t received = recvmsg(fd, &message, 0);
            if (received < 0) {
                if (errno == EINTR) continue;
                throw_errno(action);
            }
            if ((message.msg_flags & MSG_TRUNC) != 0 || sender.nl_pid != 0 ||
                received < static_cast<ssize_t>(sizeof(nlmsghdr))) {
                throw std::runtime_error(std::string(action) + ": invalid rtnetlink reply");
            }
            std::size_t offset = 0;
            bool acknowledged = false;
            const auto response_size = static_cast<std::size_t>(received);
            while (offset < response_size) {
                if (response_size - offset < sizeof(nlmsghdr)) {
                    throw std::runtime_error(std::string(action) + ": truncated rtnetlink reply");
                }
                nlmsghdr header{};
                std::memcpy(&header, response.data() + offset, sizeof(header));
                if (header.nlmsg_seq != request.nlmsg_seq ||
                    header.nlmsg_len < sizeof(header) ||
                    header.nlmsg_len > response_size - offset) {
                    throw std::runtime_error(std::string(action) + ": unexpected rtnetlink reply");
                }
                if (response_type != 0 && header.nlmsg_type == response_type && result.empty()) {
                    result.assign(response.data() + offset,
                                  response.data() + offset + header.nlmsg_len);
                } else if (header.nlmsg_type == NLMSG_ERROR &&
                           header.nlmsg_len >= NLMSG_LENGTH(sizeof(nlmsgerr))) {
                    nlmsgerr error{};
                    std::memcpy(&error, response.data() + offset + NLMSG_HDRLEN, sizeof(error));
                    if (error.error != 0) {
                        errno = -error.error;
                        throw_errno(action);
                    }
                    acknowledged = true;
                } else {
                    throw std::runtime_error(std::string(action) + ": unexpected rtnetlink reply");
                }
                const std::size_t step = NLMSG_ALIGN(header.nlmsg_len);
                if (step > response_size - offset) {
                    throw std::runtime_error(std::string(action) + ": truncated rtnetlink padding");
                }
                offset += step;
            }
            if (acknowledged) {
                if (response_type != 0 && result.empty()) {
                    throw std::runtime_error(std::string(action) + ": missing rtnetlink data");
                }
                break;
            }
        }
    } catch (...) {
        close(fd);
        throw;
    }
    close(fd);
    return result;
}

std::optional<std::span<const std::uint8_t>> find_route_attribute(
    std::span<const std::uint8_t> attributes, std::uint16_t type) {
    while (!attributes.empty()) {
        if (attributes.size() < sizeof(rtattr)) {
            throw std::runtime_error("truncated rtnetlink attribute");
        }
        rtattr attribute{};
        std::memcpy(&attribute, attributes.data(), sizeof(attribute));
        if (attribute.rta_len < RTA_LENGTH(0) || attribute.rta_len > attributes.size()) {
            throw std::runtime_error("invalid rtnetlink attribute length");
        }
        if ((attribute.rta_type & NLA_TYPE_MASK) == type) {
            return attributes.subspan(RTA_LENGTH(0), attribute.rta_len - RTA_LENGTH(0));
        }
        const std::size_t step = RTA_ALIGN(attribute.rta_len);
        if (step > attributes.size()) {
            throw std::runtime_error("truncated rtnetlink attribute padding");
        }
        attributes = attributes.subspan(step);
    }
    return std::nullopt;
}

bool is_bridge(unsigned int ifindex, const std::string& name) {
    RouteRequest<ifinfomsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_GETLINK;
    request.body.ifi_family = AF_UNSPEC;
    request.body.ifi_index = static_cast<int>(ifindex);
    const auto response = send_route_request(request.header, "inspect interface " + name,
                                             RTM_NEWLINK);
    const std::size_t offset = NLMSG_ALIGN(NLMSG_LENGTH(sizeof(ifinfomsg)));
    if (response.size() < offset) {
        throw std::runtime_error("truncated rtnetlink link information for " + name);
    }
    const auto info = find_route_attribute(std::span(response).subspan(offset), IFLA_LINKINFO);
    if (!info) return false;
    const auto kind = find_route_attribute(*info, IFLA_INFO_KIND);
    constexpr std::array<std::uint8_t, 7> bridge{'b', 'r', 'i', 'd', 'g', 'e', 0};
    return kind && std::equal(kind->begin(), kind->end(), bridge.begin(), bridge.end());
}

void set_link_up(unsigned int ifindex, const std::string& name) {
    RouteRequest<ifinfomsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_NEWLINK;
    request.body.ifi_family = AF_UNSPEC;
    request.body.ifi_index = static_cast<int>(ifindex);
    request.body.ifi_flags = IFF_UP;
    request.body.ifi_change = IFF_UP;
    send_route_request(request.header, "bring interface up " + name);
}

void set_link_master(unsigned int ifindex, unsigned int master, const std::string& name) {
    RouteRequest<ifinfomsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_NEWLINK;
    request.body.ifi_family = AF_UNSPEC;
    request.body.ifi_index = static_cast<int>(ifindex);
    add_route_attribute(request, IFLA_MASTER, master);
    send_route_request(request.header, "attach interface " + name + " to bridge");
}

void delete_link(unsigned int ifindex, const std::string& name) {
    RouteRequest<ifinfomsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_DELLINK;
    request.body.ifi_family = AF_UNSPEC;
    request.body.ifi_index = static_cast<int>(ifindex);
    send_route_request(request.header, "delete interface " + name);
}

void set_ipv4_address(unsigned int ifindex, const NatConfig& config,
                      const std::string& name) {
    RouteRequest<ifaddrmsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_NEWADDR;
    request.header.nlmsg_flags = NLM_F_CREATE | NLM_F_REPLACE;
    request.body.ifa_family = AF_INET;
    request.body.ifa_prefixlen = static_cast<std::uint8_t>(config.prefix);
    request.body.ifa_scope = RT_SCOPE_UNIVERSE;
    request.body.ifa_index = ifindex;
    const std::uint32_t address = htonl(config.gateway);
    add_route_attribute(request, IFA_LOCAL, address);
    add_route_attribute(request, IFA_ADDRESS, address);
    send_route_request(request.header, "set IPv4 address on " + name);
}

bool bridge_is_up(const std::string& name) {
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) throw_errno("socket for bridge state query");
    ifreq request{};
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFFLAGS, &request) < 0) {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        throw_errno("SIOCGIFFLAGS " + name);
    }
    close(fd);
    return (request.ifr_flags & IFF_UP) != 0;
}

}  // namespace

namespace {

void append_bytes(std::vector<std::uint8_t>& bytes, std::uint16_t type,
                  std::span<const std::uint8_t> value) {
    const auto offset = bytes.size();
    const auto length = RTA_LENGTH(value.size());
    bytes.resize(offset + RTA_ALIGN(length));
    const rtattr attribute{static_cast<std::uint16_t>(length), type};
    std::memcpy(bytes.data() + offset, &attribute, sizeof(attribute));
    std::copy(value.begin(), value.end(), bytes.begin() + static_cast<std::ptrdiff_t>(offset + RTA_LENGTH(0)));
}

template<class T>
void append_value(std::vector<std::uint8_t>& bytes, std::uint16_t type, const T& value) {
    append_bytes(bytes, type, std::span(reinterpret_cast<const std::uint8_t*>(&value), sizeof(value)));
}

void append_text(std::vector<std::uint8_t>& bytes, std::uint16_t type, const std::string& value) {
    append_bytes(bytes, type, std::span(reinterpret_cast<const std::uint8_t*>(value.c_str()), value.size() + 1));
}

template<class Body>
void append_attributes(RouteRequest<Body>& request, const std::vector<std::uint8_t>& bytes) {
    const auto offset = NLMSG_ALIGN(request.header.nlmsg_len);
    if (offset + bytes.size() > sizeof(request)) throw std::runtime_error("managed rtnetlink request is too large");
    std::memcpy(reinterpret_cast<std::uint8_t*>(&request) + offset, bytes.data(), bytes.size());
    request.header.nlmsg_len = static_cast<std::uint32_t>(offset + bytes.size());
}

void check_managed_identity(const std::string& name, unsigned int index) {
    if (index == 0 || if_nametoindex(name.c_str()) != index) {
        throw std::runtime_error("managed interface disappeared or was replaced: " + name);
    }
}

unsigned int create_managed_link(const std::string& name, const std::string& kind,
    const std::vector<std::uint8_t>& data, std::optional<unsigned int> parent = {}) {
    if (if_nametoindex(name.c_str()) != 0) throw std::runtime_error("interface already exists: " + name);
    RouteRequest<ifinfomsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_NEWLINK;
    request.header.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
    request.body.ifi_family = AF_UNSPEC;
    request.body.ifi_flags = IFF_UP;
    request.body.ifi_change = IFF_UP;
    std::vector<std::uint8_t> attributes, info;
    append_text(attributes, IFLA_IFNAME, name);
    if (kind == "bridge") {
        // An explicit MAC prevents port changes from changing SVI gateway MACs.
        std::array<std::uint8_t, 6> mac{};
        std::size_t offset = 0;
        while (offset < mac.size()) {
            const auto count = getrandom(mac.data() + offset, mac.size() - offset, 0);
            if (count < 0) {
                if (errno == EINTR) continue;
                throw_errno("generate managed bridge MAC");
            }
            if (count == 0) throw std::runtime_error("cannot generate managed bridge MAC");
            offset += static_cast<std::size_t>(count);
        }
        mac[0] = static_cast<std::uint8_t>((mac[0] & 0xfcU) | 0x02U);
        append_bytes(attributes, IFLA_ADDRESS, mac);
    }
    if (parent) append_value(attributes, IFLA_LINK, *parent);
    append_text(info, IFLA_INFO_KIND, kind);
    append_bytes(info, IFLA_INFO_DATA | NLA_F_NESTED, data);
    append_bytes(attributes, IFLA_LINKINFO | NLA_F_NESTED, info);
    append_attributes(request, attributes);
    send_route_request(request.header, "create managed " + kind + " " + name);
    const auto index = if_nametoindex(name.c_str());
    if (index == 0) throw std::runtime_error("managed interface was not created: " + name);
    return index;
}

}  // namespace

void run_nft_commands(const std::string& commands) { require_nft(commands); }

unsigned int create_managed_bridge(const std::string& name, bool stp) {
    std::vector<std::uint8_t> data;
    append_value(data, IFLA_BR_VLAN_FILTERING, std::uint8_t{1});
    append_value(data, IFLA_BR_VLAN_DEFAULT_PVID, std::uint16_t{0});
    append_value(data, IFLA_BR_STP_STATE, std::uint32_t{stp ? 1U : 0U});
    return create_managed_link(name, "bridge", data);
}

unsigned int create_managed_vlan(const std::string& name, unsigned int parent, std::uint16_t id) {
    std::vector<std::uint8_t> data;
    append_value(data, IFLA_VLAN_ID, id);
    return create_managed_link(name, "vlan", data, parent);
}

unsigned int managed_link_master(const std::string& name, unsigned int index) {
    check_managed_identity(name, index);
    RouteRequest<ifinfomsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_GETLINK;
    request.body.ifi_family = AF_UNSPEC;
    request.body.ifi_index = static_cast<int>(index);
    const auto response = send_route_request(request.header, "inspect managed interface " + name, RTM_NEWLINK);
    const auto offset = NLMSG_ALIGN(NLMSG_LENGTH(sizeof(ifinfomsg)));
    if (response.size() < offset) throw std::runtime_error("truncated managed link response");
    const auto master = find_route_attribute(std::span(response).subspan(offset), IFLA_MASTER);
    if (!master) return 0;
    if (master->size() != sizeof(unsigned int)) throw std::runtime_error("invalid managed master attribute");
    unsigned int result{};
    std::memcpy(&result, master->data(), sizeof(result));
    return result;
}

void change_managed_master(const std::string& name, unsigned int index,
                           unsigned int expected, unsigned int master) {
    if (managed_link_master(name, index) != expected) {
        throw std::runtime_error("refusing to move interface with unexpected master: " + name);
    }
    set_link_master(index, master, name);
}

void delete_managed_link(const std::string& name, unsigned int index, bool bridge) {
    check_managed_identity(name, index);
    if (managed_link_master(name, index) != 0) {
        throw std::runtime_error("refusing to delete managed interface moved to another bridge: " + name);
    }
    if (bridge) {
        const auto free_names = [](struct if_nameindex* names) { if_freenameindex(names); };
        const std::unique_ptr<struct if_nameindex, decltype(free_names)> names(if_nameindex(), free_names);
        if (!names) throw_errno("inspect bridge ports");
        for (const auto* entry = names.get(); entry->if_index != 0; ++entry) {
            if (managed_link_master(entry->if_name, entry->if_index) == index) {
                throw std::runtime_error("refusing to delete bridge with remaining ports: " + name);
            }
        }
    }
    delete_link(index, name);
}

void change_managed_vlan(const std::string& name, unsigned int index, std::uint16_t id,
                         bool pvid, bool self, bool add) {
    check_managed_identity(name, index);
    RouteRequest<ifinfomsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = add ? RTM_SETLINK : RTM_DELLINK;
    request.body.ifi_family = AF_BRIDGE;
    request.body.ifi_index = static_cast<int>(index);
    std::vector<std::uint8_t> data, attributes;
    if (self) append_value(data, IFLA_BRIDGE_FLAGS, std::uint16_t{BRIDGE_FLAGS_SELF});
    const bridge_vlan_info info{static_cast<std::uint16_t>(
        pvid ? BRIDGE_VLAN_INFO_PVID | BRIDGE_VLAN_INFO_UNTAGGED : 0), id};
    append_value(data, IFLA_BRIDGE_VLAN_INFO, info);
    append_bytes(attributes, IFLA_AF_SPEC | NLA_F_NESTED, data);
    append_attributes(request, attributes);
    send_route_request(request.header, std::string(add ? "add" : "remove") + " VLAN membership on " + name);
}

void change_managed_address(const std::string& name, unsigned int index,
                            std::uint32_t address, unsigned int prefix, bool add) {
    check_managed_identity(name, index);
    RouteRequest<ifaddrmsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = add ? RTM_NEWADDR : RTM_DELADDR;
    if (add) request.header.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
    request.body.ifa_family = AF_INET;
    request.body.ifa_prefixlen = static_cast<std::uint8_t>(prefix);
    request.body.ifa_scope = RT_SCOPE_UNIVERSE;
    request.body.ifa_index = index;
    const auto value = htonl(address);
    add_route_attribute(request, IFA_LOCAL, value);
    add_route_attribute(request, IFA_ADDRESS, value);
    send_route_request(request.header, std::string(add ? "add" : "remove") + " managed IPv4 address on " + name);
}

void change_managed_route(const std::string& name, unsigned int index,
                          std::uint32_t destination, unsigned int prefix,
                          std::optional<std::uint32_t> gateway, bool add) {
    check_managed_identity(name, index);
    RouteRequest<rtmsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
    if (add) request.header.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
    request.body.rtm_family = AF_INET;
    request.body.rtm_dst_len = static_cast<std::uint8_t>(prefix);
    request.body.rtm_table = RT_TABLE_MAIN;
    request.body.rtm_protocol = 252;
    request.body.rtm_scope = gateway ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    request.body.rtm_type = RTN_UNICAST;
    const auto value = htonl(destination);
    add_route_attribute(request, RTA_DST, value);
    add_route_attribute(request, RTA_OIF, index);
    if (gateway) add_route_attribute(request, RTA_GATEWAY, htonl(*gateway));
    send_route_request(request.header, std::string(add ? "add" : "remove") + " managed IPv4 route");
}

BridgeTap create_bridge_tap(const std::string& tap_name, const std::string& bridge_name) {
    const unsigned int bridge_index = if_nametoindex(bridge_name.c_str());
    if (bridge_index == 0) throw std::runtime_error("bridge interface not found: " + bridge_name);
    if (!is_bridge(bridge_index, bridge_name)) {
        throw std::runtime_error("not a Linux bridge: " + bridge_name);
    }
    if (!bridge_is_up(bridge_name)) {
        throw std::runtime_error("Linux bridge must be up before starting the daemon: " +
                                 bridge_name);
    }
    if (if_nametoindex(tap_name.c_str()) != 0) {
        throw std::runtime_error("bridge TAP interface already exists: " + tap_name);
    }

    const int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) throw_errno("open /dev/net/tun for bridge port");
    ifreq request{};
    request.ifr_flags = static_cast<short>(IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL);
    std::strncpy(request.ifr_name, tap_name.c_str(), IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &request) < 0) {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        throw_errno("TUNSETIFF " + tap_name);
    }

    const unsigned int ifindex = if_nametoindex(tap_name.c_str());
    if (ifindex == 0) {
        close(fd);
        throw std::runtime_error("bridge TAP interface was not created: " + tap_name);
    }
    try {
        set_link_master(ifindex, bridge_index, tap_name);
        set_link_up(ifindex, tap_name);
    } catch (...) {
        close(fd);
        throw;
    }

    return BridgeTap{fd, static_cast<int>(ifindex)};
}

int open_packet_socket(const std::string& ifname, int ifindex, bool promiscuous) {
    const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                          htons(ETH_P_ALL));
    if (fd < 0) throw_errno("socket(AF_PACKET)");

    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = ifindex;
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        throw_errno("bind AF_PACKET " + ifname);
    }

    if (promiscuous) {
        packet_mreq membership{};
        membership.mr_ifindex = ifindex;
        membership.mr_type = PACKET_MR_PROMISC;
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                       &membership, sizeof(membership)) < 0) {
            const int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            throw_errno("enable promiscuous mode on " + ifname);
        }
    }
    return fd;
}

int create_persistent_tap(const std::string& name, std::optional<uid_t> owner) {
    if (if_nametoindex(name.c_str()) != 0) {
        throw std::runtime_error("TAP interface already exists: " + name);
    }
    const int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) throw_errno("open /dev/net/tun");

    ifreq request{};
    request.ifr_flags = static_cast<short>(IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL);
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &request) < 0) {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        throw_errno("TUNSETIFF " + name);
    }
    if (owner && ioctl(fd, TUNSETOWNER, *owner) < 0) {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        throw_errno("TUNSETOWNER " + name);
    }
    const unsigned int ifindex = if_nametoindex(name.c_str());
    if (ifindex == 0) {
        close(fd);
        throw std::runtime_error("TAP interface was not created: " + name);
    }
    try {
        set_link_up(ifindex, name);
        const int persist = 1;
        if (ioctl(fd, TUNSETPERSIST, persist) < 0) {
            throw_errno("TUNSETPERSIST " + name);
        }
    } catch (...) {
        close(fd);
        throw;
    }
    close(fd);
    return static_cast<int>(ifindex);
}

void remove_persistent_tap(const std::string& name, unsigned int ifindex) noexcept {
    const unsigned int current_index = if_nametoindex(name.c_str());
    if (current_index == 0) return;
    if (current_index != ifindex) {
        std::cerr << "warning: refusing to delete replaced TAP " << name << '\n';
        return;
    }
    try {
        delete_link(ifindex, name);
    } catch (const std::exception& error) {
        std::cerr << "warning: failed to remove TAP " << name << ": " << error.what() << '\n';
    }
}

namespace {

constexpr std::uint8_t host_route_protocol = 253;

bool eligible_host_guest(std::uint32_t address, const std::string& uplink) {
    if ((address >> 24U) == 0 || (address >> 24U) == 127 || address >= 0xe0000000U) {
        return false;
    }
    ifaddrs* raw = nullptr;
    if (getifaddrs(&raw) < 0) throw_errno("inspect host IPv4 addresses");
    const std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> interfaces(raw, freeifaddrs);
    bool on_link = false;
    for (const ifaddrs* entry = raw; entry; entry = entry->ifa_next) {
        if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET) continue;
        const auto* ip = reinterpret_cast<const sockaddr_in*>(entry->ifa_addr);
        const auto local = ntohl(ip->sin_addr.s_addr);
        if (address == local) return false;
        if (uplink != entry->ifa_name || !entry->ifa_netmask ||
            entry->ifa_netmask->sa_family != AF_INET) continue;
        const auto* mask_addr = reinterpret_cast<const sockaddr_in*>(entry->ifa_netmask);
        const auto mask = ntohl(mask_addr->sin_addr.s_addr);
        const auto network = local & mask;
        if (mask != 0 && (address & mask) == network &&
            (mask >= 0xfffffffeU || (address != network && address != (network | ~mask)))) {
            on_link = true;
        }
    }
    if (!on_link) return false;

    std::ifstream routes("/proc/net/route");
    if (!routes) throw std::runtime_error("cannot inspect host IPv4 gateways");
    std::string line;
    std::getline(routes, line);
    while (std::getline(routes, line)) {
        std::istringstream fields(line);
        std::string name, destination, gateway, flags, references, use, metric, mask;
        if (!(fields >> name >> destination >> gateway >> flags >> references >> use >>
              metric >> mask)) {
            throw std::runtime_error("invalid /proc/net/route entry");
        }
        const auto parse_hex = [](const std::string& value) {
            std::uint32_t parsed{};
            const auto result = std::from_chars(value.data(), value.data() + value.size(),
                                                parsed, 16);
            if (result.ec != std::errc{} || result.ptr != value.data() + value.size()) {
                throw std::runtime_error("invalid address in /proc/net/route");
            }
            return parsed;
        };
        const auto raw_gateway = parse_hex(gateway);
        if (raw_gateway != 0 && ntohl(raw_gateway) == address) return false;
        if (parse_hex(mask) == 0xffffffffU && ntohl(parse_hex(destination)) == address) {
            throw std::runtime_error("existing host route for " + format_ipv4_address(address));
        }
    }
    if (routes.bad()) throw std::runtime_error("failed reading host IPv4 gateways");
    return true;
}

bool route_uses_uplink(std::uint32_t address, unsigned int uplink) {
    RouteRequest<rtmsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = RTM_GETROUTE;
    request.body.rtm_family = AF_INET;
    request.body.rtm_dst_len = 32;
    request.body.rtm_flags = RTM_F_FIB_MATCH;
    const auto destination = htonl(address);
    add_route_attribute(request, RTA_DST, destination);
    const auto response = send_route_request(request.header, "inspect guest route", RTM_NEWROUTE);
    const auto offset = NLMSG_ALIGN(NLMSG_LENGTH(sizeof(rtmsg)));
    if (response.size() < offset) throw std::runtime_error("truncated route information");
    rtmsg route{};
    std::memcpy(&route, response.data() + NLMSG_HDRLEN, sizeof(route));
    if (route.rtm_type != RTN_UNICAST || route.rtm_table != RT_TABLE_MAIN ||
        route.rtm_dst_len == 32) return false;
    const auto attributes = std::span(response).subspan(offset);
    const auto output = find_route_attribute(attributes, RTA_OIF);
    if (!output || output->size() != sizeof(unsigned int) ||
        find_route_attribute(attributes, RTA_GATEWAY)) return false;
    unsigned int output_index{};
    std::memcpy(&output_index, output->data(), sizeof(output_index));
    return output_index == uplink;
}

void change_guest_route(std::uint32_t address, unsigned int bridge, bool add) {
    RouteRequest<rtmsg> request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.body));
    request.header.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
    if (add) request.header.nlmsg_flags = NLM_F_CREATE | NLM_F_EXCL;
    request.body.rtm_family = AF_INET;
    request.body.rtm_dst_len = 32;
    request.body.rtm_table = RT_TABLE_MAIN;
    request.body.rtm_protocol = host_route_protocol;
    request.body.rtm_scope = RT_SCOPE_LINK;
    request.body.rtm_type = RTN_UNICAST;
    const auto destination = htonl(address);
    add_route_attribute(request, RTA_DST, destination);
    add_route_attribute(request, RTA_OIF, bridge);
    send_route_request(request.header, std::string(add ? "add" : "delete") +
                       " host route for " + format_ipv4_address(address));
}

}  // namespace

HostConnectivity::HostConnectivity(std::string uplink, std::string bridge, std::size_t index)
    : uplink_(std::move(uplink)), bridge_(std::move(bridge)),
      table_("ba_host_" + std::to_string(static_cast<unsigned long>(getpid())) +
             "_" + std::to_string(index)),
      uplink_index_(if_nametoindex(uplink_.c_str())),
      bridge_index_(if_nametoindex(bridge_.c_str())) {
    if (uplink_index_ == 0 || bridge_index_ == 0) {
        throw std::runtime_error("host connectivity interface not found");
    }
    require_nft("create table inet " + table_ + "\n"
                "add set inet " + table_ + " guests { type ipv4_addr; }\n"
                "add chain inet " + table_ +
                " forward { type filter hook forward priority -10; policy accept; }\n"
                "add rule inet " + table_ + " forward iifname \"" + uplink_ +
                "\" oifname \"" + bridge_ + "\" ip daddr @guests counter drop\n");
}

HostConnectivity::~HostConnectivity() {
    bool failed = false;
    while (!routes_.empty()) {
        const auto address = routes_.begin()->first;
        try {
            remove(address);
        } catch (const std::exception& error) {
            std::cerr << "warning: host connectivity cleanup: " << error.what() << '\n';
            routes_.erase(address);
            failed = true;
        }
    }
    if (failed) {
        std::cerr << "warning: retaining nftables table " << table_
                  << " because host route cleanup failed\n";
        return;
    }
    try {
        require_nft("delete table inet " + table_ + "\n");
    } catch (const std::exception& error) {
        std::cerr << "warning: failed to remove nftables table " << table_ << ": "
                  << error.what() << '\n';
    }
}

bool HostConnectivity::add(std::uint32_t address) {
    if (contains(address)) return true;
    if (routes_.contains(address)) remove(address);
    if (!eligible_host_guest(address, uplink_)) return false;
    if (!route_uses_uplink(address, uplink_index_)) {
        throw std::runtime_error("existing route for " + format_ipv4_address(address) +
                                 " does not use the on-link uplink");
    }
    const auto ip = format_ipv4_address(address);
    auto [entry, inserted] = routes_.try_emplace(address);
    if (!inserted) throw std::runtime_error("host guest resources already exist for " + ip);
    try {
        require_nft("add element inet " + table_ + " guests { " + ip + " }\n");
        entry->second.filter = true;
        change_guest_route(address, bridge_index_, true);
        entry->second.route = true;
    } catch (...) {
        try {
            remove(address);
        } catch (const std::exception& error) {
            std::cerr << "warning: failed to roll back host filter for " << ip << ": "
                      << error.what() << '\n';
        }
        throw;
    }
    std::cerr << "host connectivity: added route for " << ip << " via " << bridge_ << '\n';
    return true;
}

bool HostConnectivity::contains(std::uint32_t address) const {
    const auto entry = routes_.find(address);
    return entry != routes_.end() && entry->second.route;
}

void HostConnectivity::remove(std::uint32_t address) {
    const auto entry = routes_.find(address);
    if (entry == routes_.end()) return;
    if (entry->second.route) {
        change_guest_route(address, bridge_index_, false);
        entry->second.route = false;
        std::cerr << "host connectivity: removed route for " << format_ipv4_address(address) << '\n';
    }
    if (entry->second.filter) {
        require_nft("delete element inet " + table_ + " guests { " +
                    format_ipv4_address(address) + " }\n");
        entry->second.filter = false;
    }
    routes_.erase(entry);
}

ForwardingState::ForwardingState() {
    const int fd = open("/proc/sys/net/ipv4/ip_forward", O_RDONLY | O_CLOEXEC);
    if (fd < 0) throw_errno("open ip_forward");
    char value = '0';
    const auto count = read(fd, &value, 1);
    close(fd);
    if (count != 1) throw std::runtime_error("cannot read ip_forward");
    original_ = value;
    if (value != '1') {
        const int write_fd = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY | O_CLOEXEC);
        if (write_fd < 0) throw_errno("open ip_forward for writing");
        const char enabled = '1';
        const auto written = write(write_fd, &enabled, 1);
        const int saved_errno = errno;
        close(write_fd);
        if (written < 0) {
            errno = saved_errno;
            throw_errno("enable IPv4 forwarding");
        }
        if (written != 1) {
            throw std::runtime_error("short write while enabling IPv4 forwarding");
        }
        changed_ = true;
    }
}

ForwardingState::~ForwardingState() {
    if (!changed_) return;
    const int fd = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        const ssize_t restored = write(fd, &original_, 1);
        if (restored != 1) {
            std::cerr << "warning: could not restore net.ipv4.ip_forward\n";
        }
        close(fd);
    } else {
        std::cerr << "warning: could not open net.ipv4.ip_forward for restoration: "
                  << std::strerror(errno) << '\n';
    }
}

IpResources::IpResources(const std::string& uplink, const NatConfig& config, std::size_t index,
                         std::shared_ptr<ForwardingState> forwarding, bool masquerade)
    : uplink_(uplink), config_(config), masquerade_(masquerade),
      tun_name_("ba" + std::to_string(static_cast<unsigned long>(getpid())) +
                (index == 0 ? "" : "x" + std::to_string(index))),
      forwarding_(std::move(forwarding)) {
    const auto suffix = std::to_string(static_cast<unsigned long>(getpid())) +
                        (index == 0 ? "" : "_" + std::to_string(index));
    filter_table_ = "ba_fwd_" + suffix;
    nat_table_ = "ba_nat_" + suffix;
    try {
        if (if_nametoindex(tun_name_.c_str()) != 0) {
            throw std::runtime_error(std::string(masquerade_ ? "NAT" : "routed") +
                                     " TUN interface already exists: " + tun_name_);
        }
        tun_fd_ = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (tun_fd_ < 0) throw_errno("open /dev/net/tun for NAT");
        ifreq request{};
        request.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL);
        std::strncpy(request.ifr_name, tun_name_.c_str(), IFNAMSIZ - 1);
        if (ioctl(tun_fd_, TUNSETIFF, &request) < 0) {
            throw_errno("TUNSETIFF " + tun_name_);
        }
        const unsigned int ifindex = if_nametoindex(tun_name_.c_str());
        if (ifindex == 0) {
            throw std::runtime_error(std::string(masquerade_ ? "NAT" : "routed") +
                                     " TUN interface was not created: " + tun_name_);
        }
        set_ipv4_address(ifindex, config_, tun_name_);
        set_link_up(ifindex, tun_name_);
        install_nft();
    } catch (...) {
        cleanup();
        throw;
    }
}

IpResources::~IpResources() { cleanup(); }

int IpResources::fd() const noexcept { return tun_fd_; }

const std::string& IpResources::tun_name() const noexcept { return tun_name_; }

void IpResources::install_nft() {
    const std::string tun = "\"" + tun_name_ + "\"";
    const std::string uplink = "\"" + uplink_ + "\"";
    const std::string network = config_.network_cidr();
    std::string commands =
        "create table inet " + filter_table_ + "\n"
        "add chain inet " + filter_table_ +
            " forward { type filter hook forward priority -10; policy accept; }\n"
        "add rule inet " + filter_table_ + " forward iifname " + tun +
            " ip saddr != " + network + " drop\n"
        "add rule inet " + filter_table_ + " forward iifname " + tun +
            " oifname " + uplink + " accept\n"
        "add rule inet " + filter_table_ + " forward iifname " + uplink +
            " oifname " + tun + (masquerade_ ? " ct state established,related" :
                                  " ip daddr " + network) + " accept\n";
    if (!masquerade_) {
        commands += "add rule inet " + filter_table_ + " forward iifname " + tun + " drop\n"
                    "add rule inet " + filter_table_ + " forward oifname " + tun + " drop\n";
    } else {
        commands +=
        "create table ip " + nat_table_ + "\n"
        "add chain ip " + nat_table_ +
            " postrouting { type nat hook postrouting priority srcnat; policy accept; }\n"
        "add rule ip " + nat_table_ + " postrouting oifname " + uplink +
            " ip saddr " + network + " masquerade\n";
    }
    require_nft(commands);
    tables_created_ = true;
}

void IpResources::remove_nft_table(const std::string& family, const std::string& table) noexcept {
    try {
        require_nft("delete table " + family + " " + table + "\n");
    } catch (const std::exception& error) {
        std::cerr << "warning: failed to remove nftables table " << family << " "
                  << table << ": " << error.what() << '\n';
    }
}

void IpResources::cleanup() noexcept {
    if (tun_fd_ >= 0) {
        close(tun_fd_);
        tun_fd_ = -1;
    }
    if (tables_created_) {
        remove_nft_table("inet", filter_table_);
        if (masquerade_) remove_nft_table("ip", nat_table_);
        tables_created_ = false;
    }
    forwarding_.reset();
}

}  // namespace bridgeanything::app
