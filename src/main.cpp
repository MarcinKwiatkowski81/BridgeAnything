#include "bridgeanything/packet.hpp"
#include "bridgeanything/nat_config.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <nftables/libnftables.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ba = bridgeanything;
using Clock = std::chrono::steady_clock;

namespace {

constexpr ba::MacAddress virtual_gateway_mac{0x02, 0x42, 0x41, 0x00, 0x00, 0x01};
constexpr std::uint32_t nat_broadcast_ip = 0xffffffffU;
constexpr std::size_t max_frame_size = 65536;
constexpr std::size_t max_ip_entries = 65536;
constexpr auto entry_lifetime = std::chrono::minutes(10);
constexpr auto dhcp_lease_lifetime = std::chrono::hours(12);

enum class Mode { wifi_l2, ethernet_l2, nat };

struct Options {
    Mode mode{Mode::wifi_l2};
    std::string uplink;
    std::optional<std::string> bridge;
    std::vector<std::string> taps;
    std::optional<uid_t> tap_owner;
    ba::NatConfig nat{ba::make_nat_config("10.77.0.0/24", "1.1.1.1")};
};

struct Guest {
    std::size_t tap_index{};
    ba::MacAddress mac{};
    Clock::time_point expires{};
};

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

void throw_errno(std::string_view action) {
    throw std::runtime_error(std::string(action) + ": " + std::strerror(errno));
}

bool valid_ifname(const std::string& name) {
    if (name.empty() || name.size() >= IFNAMSIZ) {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [](unsigned char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
    });
}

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
    std::array<std::uint8_t, 64> attributes{};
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

void set_ipv4_address(unsigned int ifindex, const ba::NatConfig& config,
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

void print_usage(const char* program) {
    std::cout
        << "Usage: " << program << " --mode wifi-l2|ethernet|nat --uplink IFACE"
        << " (--tap IFACE [--tap IFACE ...] | --bridge BRIDGE --tap BRIDGE_TAP)"
        << " [--tap-owner UID]\n"
        << "  wifi-l2    MAC/IPv4 translation for a Wi-Fi client interface\n"
        << "  ethernet   Transparent Ethernet frame switching\n"
        << "  nat        IPv4 DHCP + kernel routing/NAT over an uplink\n"
        << "  --bridge   Add one daemon TAP port to an existing Linux bridge\n"
        << "  --nat-network CIDR  NAT IPv4 network (default: 10.77.0.0/24)\n"
        << "  --nat-dns IP        DHCP DNS server (default: 1.1.1.1)\n";
}

Options parse_options(int argc, char** argv) {
    Options options;
    std::optional<std::string> nat_network;
    std::optional<std::string> nat_dns;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto value = [&]() -> std::string {
            if (++i >= argc) {
                throw std::runtime_error("missing value after " + arg);
            }
            return argv[i];
        };
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            std::exit(0);
        } else if (arg == "--mode") {
            const auto mode = value();
            if (mode == "wifi-l2") options.mode = Mode::wifi_l2;
            else if (mode == "ethernet") options.mode = Mode::ethernet_l2;
            else if (mode == "nat") options.mode = Mode::nat;
            else throw std::runtime_error("unsupported mode: " + mode);
        } else if (arg == "--uplink") {
            options.uplink = value();
        } else if (arg == "--bridge") {
            options.bridge = value();
        } else if (arg == "--tap") {
            options.taps.push_back(value());
        } else if (arg == "--nat-network") {
            nat_network = value();
        } else if (arg == "--nat-dns") {
            nat_dns = value();
        } else if (arg == "--tap-owner") {
            const auto text = value();
            std::size_t consumed = 0;
            const auto uid = std::stoul(text, &consumed, 10);
            if (consumed != text.size() || uid > std::numeric_limits<uid_t>::max()) {
                throw std::runtime_error("invalid UID: " + text);
            }
            options.tap_owner = static_cast<uid_t>(uid);
        } else {
            throw std::runtime_error("unknown option: " + arg);
        }
    }
    if (options.uplink.empty()) {
        throw std::runtime_error("--uplink is required");
    }
    if ((nat_network || nat_dns) && options.mode != Mode::nat) {
        throw std::runtime_error("--nat-network and --nat-dns require --mode nat");
    }
    options.nat = ba::make_nat_config(nat_network.value_or("10.77.0.0/24"),
                                      nat_dns.value_or("1.1.1.1"));
    if (!valid_ifname(options.uplink)) {
        throw std::runtime_error("invalid uplink interface name");
    }
    if (options.bridge) {
        if (!valid_ifname(*options.bridge) || *options.bridge == options.uplink) {
            throw std::runtime_error("invalid bridge interface name");
        }
        if (options.taps.size() != 1) {
            throw std::runtime_error("--bridge mode requires exactly one --tap BRIDGE_TAP");
        }
        if (options.tap_owner) {
            throw std::runtime_error("--tap-owner is only valid for direct TAP mode");
        }
    } else if (options.taps.empty()) {
        throw std::runtime_error("--uplink and at least one --tap are required");
    }
    for (const auto& tap : options.taps) {
        if (!valid_ifname(tap) || tap == options.uplink ||
            (options.bridge && tap == *options.bridge)) {
            throw std::runtime_error("invalid or duplicate uplink/TAP interface name: " + tap);
        }
    }
    auto sorted = options.taps;
    std::sort(sorted.begin(), sorted.end());
    if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end()) {
        throw std::runtime_error("duplicate TAP interface");
    }
    return options;
}

struct BridgeTap {
    int fd{-1};
    int ifindex{-1};
};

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

struct TapPort {
    std::string name;
    int ifindex{-1};
    int socket_fd{-1};
};

class ForwardingState {
public:
    ForwardingState() {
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

    ~ForwardingState() {
        if (!changed_) return;
        const int fd = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            const ssize_t restored = write(fd, &original_, 1);
            if (restored != 1) {
                std::cerr << "warning: could not restore net.ipv4.ip_forward\n";
            }
            close(fd);
        }
    }

    ForwardingState(const ForwardingState&) = delete;
    ForwardingState& operator=(const ForwardingState&) = delete;

private:
    char original_{'0'};
    bool changed_{false};
};

class NatResources {
public:
    NatResources(const std::string& uplink, const ba::NatConfig& config)
        : uplink_(uplink), config_(config) {
        const auto suffix = std::to_string(static_cast<unsigned long>(getpid()));
        filter_table_ = "ba_fwd_" + suffix;
        nat_table_ = "ba_nat_" + suffix;
        forwarding_ = std::make_unique<ForwardingState>();
        try {
            if (if_nametoindex(tun_name_.c_str()) != 0) {
                throw std::runtime_error("NAT TUN interface already exists: " + tun_name_);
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
                throw std::runtime_error("NAT TUN interface was not created: " + tun_name_);
            }
            set_ipv4_address(ifindex, config_, tun_name_);
            set_link_up(ifindex, tun_name_);
            install_nft();
        } catch (...) {
            cleanup();
            throw;
        }
    }

    ~NatResources() { cleanup(); }
    NatResources(const NatResources&) = delete;
    NatResources& operator=(const NatResources&) = delete;

    int fd() const noexcept { return tun_fd_; }
    const std::string& tun_name() const noexcept { return tun_name_; }

private:
    void install_nft() {
        const std::string tun = "\"" + tun_name_ + "\"";
        const std::string uplink = "\"" + uplink_ + "\"";
        const std::string network = config_.network_cidr();
        require_nft(
            "create table inet " + filter_table_ + "\n"
            "add chain inet " + filter_table_ +
                " forward { type filter hook forward priority -10; policy accept; }\n"
            "add rule inet " + filter_table_ + " forward iifname " + tun +
                " ip saddr != " + network + " drop\n"
            "add rule inet " + filter_table_ + " forward iifname " + tun +
                " oifname " + uplink + " accept\n"
            "add rule inet " + filter_table_ + " forward iifname " + uplink +
                " oifname " + tun + " ct state established,related accept\n"
            "create table ip " + nat_table_ + "\n"
            "add chain ip " + nat_table_ +
                " postrouting { type nat hook postrouting priority srcnat; policy accept; }\n"
            "add rule ip " + nat_table_ + " postrouting oifname " + uplink +
                " ip saddr " + network + " masquerade\n");
        tables_created_ = true;
    }

    void remove_nft_table(const std::string& family, const std::string& table) noexcept {
        try {
            require_nft("delete table " + family + " " + table + "\n");
        } catch (const std::exception& error) {
            std::cerr << "warning: failed to remove nftables table " << family << " "
                      << table << ": " << error.what() << '\n';
        }
    }

    void cleanup() noexcept {
        if (tun_fd_ >= 0) {
            close(tun_fd_);
            tun_fd_ = -1;
        }
        if (tables_created_) {
            remove_nft_table("inet", filter_table_);
            remove_nft_table("ip", nat_table_);
            tables_created_ = false;
        }
        forwarding_.reset();
    }

    std::string uplink_;
    ba::NatConfig config_;
    const std::string tun_name_{"ba" + std::to_string(static_cast<unsigned long>(getpid()))};
    std::string filter_table_;
    std::string nat_table_;
    int tun_fd_{-1};
    std::unique_ptr<ForwardingState> forwarding_;
    bool tables_created_{false};
};

std::optional<DhcpPacketView> parse_dhcp(
    std::span<const std::uint8_t> frame, const ba::EthernetView& ethernet,
    const ba::Ipv4View& ip) {
    if (ip.protocol != IPPROTO_UDP || ip.total_length < ip.header_length + 8U) {
        return std::nullopt;
    }
    const auto* raw_ip = frame.data() + ip.offset;
    const std::uint16_t fragment = ba::read_be16(raw_ip + 6);
    if ((fragment & 0x3fffU) != 0) return std::nullopt;

    const std::size_t udp_offset = ip.offset + ip.header_length;
    const std::size_t ip_end = ip.offset + ip.total_length;
    if (udp_offset > ip_end || ip_end - udp_offset < 8) return std::nullopt;
    const auto* udp = frame.data() + udp_offset;
    const std::uint16_t source_port = ba::read_be16(udp);
    const std::uint16_t destination_port = ba::read_be16(udp + 2);
    if (!((source_port == 68 && destination_port == 67) ||
          (source_port == 67 && destination_port == 68))) {
        return std::nullopt;
    }
    const std::uint16_t udp_length = ba::read_be16(udp + 4);
    if (udp_length < 8 + 240 || udp_length > ip_end - udp_offset) return std::nullopt;
    const std::size_t dhcp_offset = udp_offset + 8;
    const auto* dhcp = frame.data() + dhcp_offset;
    if (dhcp[236] != 0x63 || dhcp[237] != 0x82 ||
        dhcp[238] != 0x53 || dhcp[239] != 0x63) {
        return std::nullopt;
    }

    DhcpPacketView view;
    view.udp_offset = udp_offset;
    view.dhcp_offset = dhcp_offset;
    view.ip_end = ip_end;
    view.op = dhcp[0];
    view.hlen = dhcp[2];
    view.xid = ba::read_be32(dhcp + 4);
    view.client_address = ba::read_be32(dhcp + 12);
    view.offered_ip = ba::read_be32(dhcp + 16);
    std::memcpy(view.client_mac.data(), dhcp + 28, view.client_mac.size());
    for (std::size_t i = dhcp_offset + 240; i < udp_offset + udp_length;) {
        const std::uint8_t code = frame[i++];
        if (code == 255) break;
        if (code == 0) continue;
        if (i >= udp_offset + udp_length) return std::nullopt;
        const std::size_t length = frame[i++];
        if (length > udp_offset + udp_length - i) return std::nullopt;
        if (code == 53 && length == 1) view.message_type = frame[i];
        if (code == 50 && length == 4) {
            view.requested_ip = ba::read_be32(frame.data() + i);
            view.has_requested_ip = true;
        }
        if (code == 54 && length == 4) {
            view.server_identifier = ba::read_be32(frame.data() + i);
            view.has_server_identifier = true;
        }
        i += length;
    }
    (void)ethernet;
    return view;
}

std::optional<std::uint32_t> arp_protocol_address(
    std::span<const std::uint8_t> frame, const ba::EthernetView& ethernet,
    bool target) {
    if (ethernet.ethertype != ba::ethertype_arp ||
        frame.size() < ethernet.payload_offset + 28) {
        return std::nullopt;
    }
    const auto* arp = frame.data() + ethernet.payload_offset;
    if (ba::read_be16(arp) != ARPHRD_ETHER ||
        ba::read_be16(arp + 2) != ba::ethertype_ipv4 ||
        arp[4] != 6 || arp[5] != 4) {
        return std::nullopt;
    }
    return ba::read_be32(arp + (target ? 24 : 14));
}

void write_mac(std::uint8_t* destination, const ba::MacAddress& mac) {
    std::memcpy(destination, mac.data(), mac.size());
}

class LeasePool {
public:
    explicit LeasePool(const ba::NatConfig& config)
        : first_(config.pool_first), last_(config.pool_last) {}

    std::optional<std::uint32_t> lease(const ba::MacAddress& mac) {
        const auto now = Clock::now();
        expire(now);
        auto found = by_mac_.find(mac);
        if (found != by_mac_.end()) {
            found->second.expires = now + dhcp_lease_lifetime;
            return found->second.address;
        }
        for (std::uint32_t address = first_; address <= last_; ++address) {
            if (!by_ip_.contains(address)) {
                by_mac_[mac] = Lease{address, now + dhcp_lease_lifetime};
                by_ip_[address] = mac;
                return address;
            }
        }
        return std::nullopt;
    }

    std::optional<ba::MacAddress> owner(std::uint32_t address) {
        expire(Clock::now());
        const auto it = by_ip_.find(address);
        if (it == by_ip_.end()) return std::nullopt;
        return it->second;
    }

    bool owns(const ba::MacAddress& mac, std::uint32_t address) {
        expire(Clock::now());
        const auto lease = by_mac_.find(mac);
        return lease != by_mac_.end() && lease->second.address == address;
    }

private:
    struct Lease {
        std::uint32_t address{};
        Clock::time_point expires{};
    };

    void expire(Clock::time_point now) {
        for (auto it = by_mac_.begin(); it != by_mac_.end();) {
            if (it->second.expires <= now) {
                by_ip_.erase(it->second.address);
                it = by_mac_.erase(it);
            } else {
                ++it;
            }
        }
    }

    const std::uint32_t first_;
    const std::uint32_t last_;
    std::unordered_map<ba::MacAddress, Lease, ba::MacHash> by_mac_;
    std::unordered_map<std::uint32_t, ba::MacAddress> by_ip_;
};

std::vector<std::uint8_t> make_arp_reply(
    const ba::MacAddress& guest_mac, std::uint32_t guest_ip, std::uint32_t gateway) {
    std::vector<std::uint8_t> frame(42, 0);
    write_mac(frame.data(), guest_mac);
    write_mac(frame.data() + 6, virtual_gateway_mac);
    ba::write_be16(frame.data() + 12, ba::ethertype_arp);
    auto* arp = frame.data() + 14;
    ba::write_be16(arp, ARPHRD_ETHER);
    ba::write_be16(arp + 2, ba::ethertype_ipv4);
    arp[4] = 6;
    arp[5] = 4;
    ba::write_be16(arp + 6, ARPOP_REPLY);
    write_mac(arp + 8, virtual_gateway_mac);
    ba::write_be32(arp + 14, gateway);
    write_mac(arp + 18, guest_mac);
    ba::write_be32(arp + 24, guest_ip);
    return frame;
}

std::vector<std::uint8_t> make_dhcp_reply(
    const ba::MacAddress& guest_mac, const DhcpPacketView& request,
    std::uint32_t offered_ip, std::uint8_t message_type, const ba::NatConfig& config) {
    constexpr std::size_t ip_offset = 14;
    constexpr std::size_t udp_offset = ip_offset + 20;
    constexpr std::size_t dhcp_offset = udp_offset + 8;
    constexpr std::size_t options_size = 34;
    const std::size_t dhcp_size = 240 + options_size;
    const std::size_t total_ip_size = 20 + 8 + dhcp_size;
    std::vector<std::uint8_t> frame(14 + total_ip_size, 0);

    std::fill_n(frame.begin(), 6, 0xff);
    write_mac(frame.data() + 6, virtual_gateway_mac);
    ba::write_be16(frame.data() + 12, ba::ethertype_ipv4);
    auto* ip = frame.data() + ip_offset;
    ip[0] = 0x45;
    ba::write_be16(ip + 2, static_cast<std::uint16_t>(total_ip_size));
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    ba::write_be32(ip + 12, config.gateway);
    ba::write_be32(ip + 16, nat_broadcast_ip);

    auto* udp = frame.data() + udp_offset;
    ba::write_be16(udp, 67);
    ba::write_be16(udp + 2, 68);
    ba::write_be16(udp + 4, static_cast<std::uint16_t>(8 + dhcp_size));
    auto* dhcp = frame.data() + dhcp_offset;
    dhcp[0] = 2;
    dhcp[1] = 1;
    dhcp[2] = 6;
    ba::write_be32(dhcp + 4, request.xid);
    ba::write_be16(dhcp + 10, 0x8000);
    ba::write_be32(dhcp + 16, offered_ip);
    ba::write_be32(dhcp + 20, config.gateway);
    std::memcpy(dhcp + 28, guest_mac.data(), guest_mac.size());
    dhcp[236] = 0x63;
    dhcp[237] = 0x82;
    dhcp[238] = 0x53;
    dhcp[239] = 0x63;

    std::size_t option = dhcp_offset + 240;
    auto add_option = [&](std::uint8_t code, std::span<const std::uint8_t> data) {
        frame[option++] = code;
        frame[option++] = static_cast<std::uint8_t>(data.size());
        std::copy(data.begin(), data.end(), frame.begin() + static_cast<std::ptrdiff_t>(option));
        option += data.size();
    };
    const std::array<std::uint8_t, 1> type{message_type};
    const auto address_bytes = [](std::uint32_t address) {
        std::array<std::uint8_t, 4> result{};
        ba::write_be32(result.data(), address);
        return result;
    };
    const auto server = address_bytes(config.gateway);
    const std::array<std::uint8_t, 4> lease{0, 0, 0xa8, 0xc0};
    const auto mask = address_bytes(config.mask);
    const std::array<std::uint8_t, 4> router = server;
    const auto dns = address_bytes(config.dns);
    add_option(53, type);
    add_option(54, server);
    if (message_type != 6) {
        add_option(51, lease);
        add_option(1, mask);
        add_option(3, router);
        add_option(6, dns);
    }
    frame[option++] = 255;
    ba::write_be16(udp + 4, static_cast<std::uint16_t>(option - udp_offset));
    ba::write_be16(ip + 2, static_cast<std::uint16_t>(option - ip_offset));
    ba::write_be16(ip + 10, ba::internet_checksum(std::span<const std::uint8_t>(ip, 20)));
    frame.resize(option);
    return frame;
}

class BridgeDaemon {
public:
    explicit BridgeDaemon(Options options)
        : options_(std::move(options)), leases_(options_.nat) {
        try {
            const unsigned int uplink_ifindex = if_nametoindex(options_.uplink.c_str());
            if (uplink_ifindex == 0) throw std::runtime_error("uplink interface not found");
            if (options_.mode != Mode::nat) {
                uplink_index_ = static_cast<int>(uplink_ifindex);
                uplink_fd_ = open_packet_socket(options_.uplink, uplink_index_,
                    options_.mode == Mode::ethernet_l2);
                query_uplink_mac();
            }

            if (options_.bridge) {
                bridge_tap_name_ = options_.taps.front();
                const BridgeTap bridge_tap =
                    create_bridge_tap(bridge_tap_name_, *options_.bridge);
                bridge_tap_fd_ = bridge_tap.fd;
                taps_.push_back(TapPort{bridge_tap_name_, bridge_tap.ifindex, -1});
            } else {
                for (const auto& name : options_.taps) {
                    const int ifindex = create_persistent_tap(name, options_.tap_owner);
                    created_taps_.emplace_back(name, static_cast<unsigned int>(ifindex));
                    const int socket_fd = open_packet_socket(name, ifindex, true);
                    taps_.push_back(TapPort{name, ifindex, socket_fd});
                }
            }

            if (options_.mode == Mode::nat) {
                nat_ = std::make_unique<NatResources>(options_.uplink, options_.nat);
            }

            epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
            if (epoll_fd_ < 0) throw_errno("epoll_create1");
            for (const auto& tap : taps_) {
                if (tap.socket_fd >= 0) add_epoll(tap.socket_fd);
            }
            if (bridge_tap_fd_ >= 0) add_epoll(bridge_tap_fd_);
            if (uplink_fd_ >= 0) add_epoll(uplink_fd_);
            if (nat_) add_epoll(nat_->fd());
            create_signal_fd();
            add_epoll(signal_fd_);
            last_expire_ = Clock::now();
        } catch (...) {
            cleanup();
            throw;
        }
    }

    ~BridgeDaemon() { cleanup(); }

    void cleanup() noexcept {
        if (signal_fd_ >= 0) close(signal_fd_);
        signal_fd_ = -1;
        if (epoll_fd_ >= 0) close(epoll_fd_);
        epoll_fd_ = -1;
        if (uplink_fd_ >= 0) close(uplink_fd_);
        uplink_fd_ = -1;
        if (bridge_tap_fd_ >= 0) {
            close(bridge_tap_fd_);
            bridge_tap_fd_ = -1;
        }
        for (const auto& tap : taps_) {
            if (tap.socket_fd >= 0) close(tap.socket_fd);
        }
        taps_.clear();
        nat_.reset();
        for (const auto& [name, ifindex] : created_taps_) {
            remove_persistent_tap(name, ifindex);
        }
        created_taps_.clear();
    }

    void run() {
        std::cerr << "bridgeanything running: mode=" << mode_name()
                  << ", uplink=" << options_.uplink
                  << ", taps=" << taps_.size();
        if (options_.bridge) std::cerr << ", bridge=" << *options_.bridge;
        std::cerr << '\n';
        std::array<epoll_event, 32> events{};
        std::vector<std::uint8_t> buffer(max_frame_size);
        while (running_) {
            const int count = epoll_wait(epoll_fd_, events.data(),
                                         static_cast<int>(events.size()), 1000);
            if (count < 0) {
                if (errno == EINTR) continue;
                throw_errno("epoll_wait");
            }
            for (int i = 0; i < count; ++i) {
                const int fd = events[static_cast<std::size_t>(i)].data.fd;
                if (fd == signal_fd_) {
                    signalfd_siginfo info{};
                    const ssize_t signal_size = read(signal_fd_, &info, sizeof(info));
                    if (signal_size != static_cast<ssize_t>(sizeof(info))) continue;
                    running_ = false;
                } else if (nat_ && fd == nat_->fd()) {
                    receive_nat(buffer);
                } else if (fd == bridge_tap_fd_) {
                    receive_bridge_tap(buffer);
                } else if (fd == uplink_fd_) {
                    receive_uplink(buffer);
                } else {
                    const auto tap_it = std::find_if(taps_.begin(), taps_.end(),
                        [fd](const TapPort& tap) { return tap.socket_fd == fd; });
                    if (tap_it != taps_.end()) {
                        receive_tap(static_cast<std::size_t>(tap_it - taps_.begin()), buffer);
                    }
                }
            }
            if (Clock::now() - last_expire_ >= std::chrono::minutes(1)) {
                expire_entries();
                last_expire_ = Clock::now();
            }
        }
    }

private:
    std::string mode_name() const {
        switch (options_.mode) {
            case Mode::wifi_l2: return "wifi-l2";
            case Mode::ethernet_l2: return "ethernet";
            case Mode::nat: return "nat";
        }
        return "unknown";
    }

    void add_epoll(int fd) {
        epoll_event event{};
        event.events = EPOLLIN;
        event.data.fd = fd;
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &event) < 0) {
            throw_errno("epoll_ctl add");
        }
    }

    void create_signal_fd() {
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGINT);
        sigaddset(&mask, SIGTERM);
        if (sigprocmask(SIG_BLOCK, &mask, nullptr) < 0) throw_errno("sigprocmask");
        signal_fd_ = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
        if (signal_fd_ < 0) throw_errno("signalfd");
    }

    void receive_tap(std::size_t tap_index, std::vector<std::uint8_t>& buffer) {
        while (true) {
            sockaddr_ll source{};
            socklen_t address_length = sizeof(source);
            const ssize_t length = recvfrom(taps_[tap_index].socket_fd, buffer.data(),
                buffer.size(), 0, reinterpret_cast<sockaddr*>(&source), &address_length);
            if (length < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                if (errno == EINTR) continue;
                std::cerr << "read from TAP " << taps_[tap_index].name
                          << ": " << std::strerror(errno) << '\n';
                return;
            }
            if (source.sll_pkttype == PACKET_OUTGOING || length == 0) continue;
            process_tap_frame(tap_index,
                std::span<std::uint8_t>(buffer.data(), static_cast<std::size_t>(length)));
        }
    }

    void receive_bridge_tap(std::vector<std::uint8_t>& buffer) {
        while (true) {
            const ssize_t length = read(bridge_tap_fd_, buffer.data(), buffer.size());
            if (length < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                if (errno == EINTR) continue;
                std::cerr << "read from bridge TAP " << bridge_tap_name_
                          << ": " << std::strerror(errno) << '\n';
                return;
            }
            if (length == 0) return;
            process_tap_frame(0,
                std::span<std::uint8_t>(buffer.data(), static_cast<std::size_t>(length)));
        }
    }

    void receive_uplink(std::vector<std::uint8_t>& buffer) {
        while (true) {
            sockaddr_ll source{};
            socklen_t address_length = sizeof(source);
            const ssize_t length = recvfrom(uplink_fd_, buffer.data(), buffer.size(), 0,
                reinterpret_cast<sockaddr*>(&source), &address_length);
            if (length < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                if (errno == EINTR) continue;
                std::cerr << "read from uplink: " << std::strerror(errno) << '\n';
                return;
            }
            if (source.sll_pkttype == PACKET_OUTGOING || length == 0) continue;
            process_uplink_frame(
                std::span<std::uint8_t>(buffer.data(), static_cast<std::size_t>(length)));
        }
    }

    void receive_nat(std::vector<std::uint8_t>& buffer) {
        while (true) {
            const ssize_t length = read(nat_->fd(), buffer.data(), buffer.size());
            if (length < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                if (errno == EINTR) continue;
                std::cerr << "read from NAT TUN: " << std::strerror(errno) << '\n';
                return;
            }
            const auto packet = std::span<const std::uint8_t>(
                buffer.data(), static_cast<std::size_t>(length));
            const auto ip = ba::parse_ipv4(packet);
            if (!ip) continue;
            const auto owner = leases_.owner(ip->destination);
            if (!owner) continue;
            const auto guest = mac_to_tap_.find(*owner);
            if (guest == mac_to_tap_.end()) continue;
            std::vector<std::uint8_t> frame(ba::ethernet_header_size + ip->total_length, 0);
            write_mac(frame.data(), *owner);
            write_mac(frame.data() + 6, virtual_gateway_mac);
            ba::write_be16(frame.data() + 12, ba::ethertype_ipv4);
            std::copy_n(packet.data(), ip->total_length,
                        frame.data() + ba::ethernet_header_size);
            send_to_tap(guest->second, frame);
        }
    }

    void process_tap_frame(std::size_t tap_index, std::span<std::uint8_t> frame) {
        const auto ethernet = ba::parse_ethernet(frame);
        if (!ethernet) return;
        if (!ba::is_multicast(ethernet->source)) {
            mac_to_tap_[ethernet->source] = tap_index;
        }
        if (options_.mode == Mode::nat) {
            process_nat_frame(tap_index, frame, *ethernet);
            return;
        }
        if (options_.mode == Mode::ethernet_l2) {
            process_ethernet_frame(tap_index, frame, *ethernet);
            return;
        }
        process_wifi_frame(tap_index, frame, *ethernet);
    }

    void process_ethernet_frame(
        std::size_t tap_index, std::span<std::uint8_t> frame,
        const ba::EthernetView& ethernet) {
        const auto target = mac_to_tap_.find(ethernet.destination);
        if (!ba::is_multicast(ethernet.destination) && target != mac_to_tap_.end() &&
            target->second != tap_index) {
            send_to_tap(target->second, frame);
            return;
        }
        if (target != mac_to_tap_.end() && target->second == tap_index &&
            !ba::is_multicast(ethernet.destination)) return;
        if (ba::is_multicast(ethernet.destination)) {
            flood_taps(frame, tap_index);
        } else if (target == mac_to_tap_.end()) {
            flood_taps(frame, tap_index);
        }
        send_to_uplink(frame);
    }

    void process_wifi_frame(
        std::size_t tap_index, std::span<std::uint8_t> frame,
        const ba::EthernetView& ethernet) {
        if (ethernet.ethertype == ba::ethertype_arp &&
            frame.size() >= ethernet.payload_offset + 28) {
            const auto source_ip = arp_protocol_address(frame, ethernet, false);
            if (source_ip && *source_ip != 0) {
                learn_ip(*source_ip, tap_index, ethernet.source);
            }
            auto* arp = frame.data() + ethernet.payload_offset;
            if (arp_protocol_address(frame, ethernet, true)) {
                write_mac(arp + 8, uplink_mac_);
            }
        } else if (ethernet.ethertype == ba::ethertype_ipv4) {
            const auto ip = ba::parse_ipv4(frame, ethernet.payload_offset);
            if (!ip) return;
            if (ip->source != 0) learn_ip(ip->source, tap_index, ethernet.source);
            const auto dhcp = parse_dhcp(frame, ethernet, *ip);
            if (dhcp && dhcp->op == 1 && dhcp->hlen == 6) {
                mac_to_tap_[dhcp->client_mac] = tap_index;
                const auto udp = dhcp->udp_offset;
                const auto dhcp_offset = dhcp->dhcp_offset;
                ba::write_be16(frame.data() + dhcp_offset + 10,
                    static_cast<std::uint16_t>(
                        ba::read_be16(frame.data() + dhcp_offset + 10) | 0x8000U));
                ba::write_be16(frame.data() + udp + 6, 0);
            }
        } else if (ethernet.ethertype == ba::ethertype_ipv6) {
            const std::size_t offset = ethernet.payload_offset;
            if (frame.size() < offset + 40 || (frame[offset] >> 4U) != 6) return;
            const auto payload_length = ba::read_be16(frame.data() + offset + 4);
            if (payload_length > frame.size() - offset - 40) return;
            const auto source = std::span<const std::uint8_t>(frame.data() + offset + 8, 16);
            learn_ipv6(source, tap_index, ethernet.source);
        } else if (!ba::is_multicast(ethernet.destination)) {
            return;
        }

        write_mac(frame.data() + 6, uplink_mac_);
        send_to_uplink(frame);
    }

    void process_nat_frame(
        std::size_t tap_index, std::span<std::uint8_t> frame,
        const ba::EthernetView& ethernet) {
        if (ethernet.ethertype == ba::ethertype_arp) {
            const auto target_ip = arp_protocol_address(frame, ethernet, true);
            const auto source_ip = arp_protocol_address(frame, ethernet, false);
            if (!target_ip || !source_ip || frame.size() < ethernet.payload_offset + 28) return;
            if (*source_ip != 0) {
                const auto source_mac = std::span<const std::uint8_t>(
                    frame.data() + ethernet.payload_offset + 8, 6);
                ba::MacAddress mac{};
                std::copy(source_mac.begin(), source_mac.end(), mac.begin());
                learn_ip(*source_ip, tap_index, mac);
            }
            if (*target_ip == options_.nat.gateway && *source_ip != 0) {
                const auto response = make_arp_reply(ethernet.source, *source_ip,
                                                     options_.nat.gateway);
                send_to_tap(tap_index, response);
            }
            return;
        }
        if (ethernet.ethertype != ba::ethertype_ipv4) return;
        const auto ip = ba::parse_ipv4(frame, ethernet.payload_offset);
        if (!ip) return;
        if (ip->source != 0) learn_ip(ip->source, tap_index, ethernet.source);

        const auto dhcp = parse_dhcp(frame, ethernet, *ip);
        if (dhcp && dhcp->op == 1 && dhcp->hlen == 6 &&
            dhcp->client_mac == ethernet.source) {
            if (dhcp->message_type == 1 || dhcp->message_type == 3) {
                if (dhcp->message_type == 3 && dhcp->has_server_identifier &&
                    dhcp->server_identifier != options_.nat.gateway) {
                    return;
                }
                const auto address = leases_.lease(dhcp->client_mac);
                if (address) {
                    const bool invalid_requested_address =
                        dhcp->message_type == 3 &&
                        ((dhcp->has_requested_ip && dhcp->requested_ip != *address) ||
                         (dhcp->client_address != 0 && dhcp->client_address != *address));
                    const auto reply = make_dhcp_reply(dhcp->client_mac, *dhcp,
                        invalid_requested_address ? 0U : *address,
                        invalid_requested_address ? 6U : (dhcp->message_type == 1 ? 2U : 5U),
                        options_.nat);
                    send_to_tap(tap_index, reply);
                    if (!invalid_requested_address) {
                        learn_ip(*address, tap_index, dhcp->client_mac);
                    }
                } else {
                    std::cerr << "DHCP address pool exhausted\n";
                }
            }
            return;
        }
        if (!leases_.owns(ethernet.source, ip->source)) return;
        const auto* packet = frame.data() + ip->offset;
        const ssize_t written = write(nat_->fd(), packet, ip->total_length);
        if (written < 0 || static_cast<std::size_t>(written) != ip->total_length) {
            std::cerr << "write to NAT TUN: "
                      << (written < 0 ? std::strerror(errno) : "short write") << '\n';
        }
    }

    void process_uplink_frame(std::span<std::uint8_t> frame) {
        const auto ethernet = ba::parse_ethernet(frame);
        if (!ethernet) return;
        if (options_.mode == Mode::ethernet_l2) {
            if (ethernet->destination == uplink_mac_) return;
            const auto target = mac_to_tap_.find(ethernet->destination);
            if (!ba::is_multicast(ethernet->destination) && target != mac_to_tap_.end()) {
                send_to_tap(target->second, frame);
            } else {
                flood_taps(frame);
            }
            return;
        }
        if (ba::is_multicast(ethernet->destination)) {
            flood_taps(frame);
            return;
        }

        if (ethernet->ethertype == ba::ethertype_arp) {
            const auto target_ip = arp_protocol_address(frame, *ethernet, true);
            if (target_ip) {
                const auto guest = ip_to_guest_.find(*target_ip);
                if (guest != ip_to_guest_.end()) {
                    write_mac(frame.data(), guest->second.mac);
                    auto* arp = frame.data() + ethernet->payload_offset;
                    write_mac(arp + 18, guest->second.mac);
                    send_to_tap(guest->second.tap_index, frame);
                }
            }
            return;
        }
        if (ethernet->ethertype == ba::ethertype_ipv4) {
            const auto ip = ba::parse_ipv4(frame, ethernet->payload_offset);
            if (ip) {
                const auto guest = ip_to_guest_.find(ip->destination);
                if (guest != ip_to_guest_.end()) {
                    write_mac(frame.data(), guest->second.mac);
                    send_to_tap(guest->second.tap_index, frame);
                    return;
                }
                const auto dhcp = parse_dhcp(frame, *ethernet, *ip);
                if (dhcp && dhcp->op == 2) {
                    const auto guest_tap = mac_to_tap_.find(dhcp->client_mac);
                    if (guest_tap != mac_to_tap_.end()) {
                        send_to_tap(guest_tap->second, frame);
                        return;
                    }
                }
            }
        } else if (ethernet->ethertype == ba::ethertype_ipv6) {
            const std::size_t offset = ethernet->payload_offset;
            if (frame.size() >= offset + 40 && (frame[offset] >> 4U) == 6) {
                const auto payload_length = ba::read_be16(frame.data() + offset + 4);
                if (payload_length <= frame.size() - offset - 40) {
                    const auto destination =
                        std::span<const std::uint8_t>(frame.data() + offset + 24, 16);
                    const auto guest = ipv6_to_guest_.find(ipv6_key(destination));
                    if (guest != ipv6_to_guest_.end()) {
                        write_mac(frame.data(), guest->second.mac);
                        send_to_tap(guest->second.tap_index, frame);
                        return;
                    }
                }
            }
        }
    }

    std::string ipv6_key(std::span<const std::uint8_t> bytes) const {
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    void learn_ipv6(std::span<const std::uint8_t> address, std::size_t tap_index,
                    const ba::MacAddress& mac) {
        bool all_zero = std::all_of(address.begin(), address.end(),
                                    [](std::uint8_t byte) { return byte == 0; });
        if (!all_zero) {
            ipv6_to_guest_[ipv6_key(address)] = Guest{tap_index, mac, Clock::now() + entry_lifetime};
        }
    }

    void learn_ip(std::uint32_t address, std::size_t tap_index, const ba::MacAddress& mac) {
        if (address == 0 || address == nat_broadcast_ip) return;
        if (ip_to_guest_.size() >= max_ip_entries && !ip_to_guest_.contains(address)) {
            expire_entries();
            if (ip_to_guest_.size() >= max_ip_entries) return;
        }
        ip_to_guest_[address] = Guest{tap_index, mac, Clock::now() + entry_lifetime};
    }

    void expire_entries() {
        const auto now = Clock::now();
        std::erase_if(ip_to_guest_, [now](const auto& entry) {
            return entry.second.expires <= now;
        });
        std::erase_if(ipv6_to_guest_, [now](const auto& entry) {
            return entry.second.expires <= now;
        });
    }

    void flood_taps(std::span<const std::uint8_t> frame,
                    std::optional<std::size_t> except = std::nullopt) {
        for (std::size_t i = 0; i < taps_.size(); ++i) {
            if (!except || *except != i) send_to_tap(i, frame);
        }
    }

    void send_to_tap(std::size_t tap_index, std::span<const std::uint8_t> frame) {
        if (tap_index >= taps_.size() || frame.size() < ba::ethernet_header_size) return;
        if (bridge_tap_fd_ >= 0) {
            const ssize_t written = write(bridge_tap_fd_, frame.data(), frame.size());
            if (written < 0 || static_cast<std::size_t>(written) != frame.size()) {
                std::cerr << "write to bridge TAP " << bridge_tap_name_ << ": "
                          << (written < 0 ? std::strerror(errno) : "short write") << '\n';
            }
            return;
        }
        sockaddr_ll address{};
        address.sll_family = AF_PACKET;
        address.sll_protocol = htons(ba::read_be16(frame.data() + 12));
        address.sll_ifindex = taps_[tap_index].ifindex;
        address.sll_halen = 6;
        std::memcpy(address.sll_addr, frame.data(), 6);
        const ssize_t sent = sendto(taps_[tap_index].socket_fd, frame.data(), frame.size(),
            MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        if (sent < 0 || static_cast<std::size_t>(sent) != frame.size()) {
            std::cerr << "send to TAP " << taps_[tap_index].name << ": "
                      << (sent < 0 ? std::strerror(errno) : "short write") << '\n';
        }
    }

    void send_to_uplink(std::span<const std::uint8_t> frame) {
        if (uplink_fd_ < 0 || frame.size() < ba::ethernet_header_size) return;
        sockaddr_ll address{};
        address.sll_family = AF_PACKET;
        address.sll_protocol = htons(ba::read_be16(frame.data() + 12));
        address.sll_ifindex = uplink_index_;
        address.sll_halen = 6;
        std::memcpy(address.sll_addr, frame.data(), 6);
        const ssize_t sent = sendto(uplink_fd_, frame.data(), frame.size(), MSG_DONTWAIT,
            reinterpret_cast<sockaddr*>(&address), sizeof(address));
        if (sent < 0 || static_cast<std::size_t>(sent) != frame.size()) {
            std::cerr << "send to uplink: "
                      << (sent < 0 ? std::strerror(errno) : "short write") << '\n';
        }
    }

    void query_uplink_mac() {
        const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) throw_errno("socket for interface address query");
        ifreq request{};
        std::strncpy(request.ifr_name, options_.uplink.c_str(), IFNAMSIZ - 1);
        if (ioctl(fd, SIOCGIFHWADDR, &request) < 0) {
            const int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            throw_errno("SIOCGIFHWADDR " + options_.uplink);
        }
        close(fd);
        if (request.ifr_hwaddr.sa_family != ARPHRD_ETHER) {
            throw std::runtime_error(
                "uplink must expose Ethernet frames in this mode: " + options_.uplink);
        }
        std::memcpy(uplink_mac_.data(), request.ifr_hwaddr.sa_data, uplink_mac_.size());
    }

    Options options_;
    std::vector<TapPort> taps_;
    std::vector<std::pair<std::string, unsigned int>> created_taps_;
    int uplink_fd_{-1};
    int uplink_index_{-1};
    int bridge_tap_fd_{-1};
    std::string bridge_tap_name_;
    int epoll_fd_{-1};
    int signal_fd_{-1};
    bool running_{true};
    ba::MacAddress uplink_mac_{};
    std::unique_ptr<NatResources> nat_;
    std::unordered_map<ba::MacAddress, std::size_t, ba::MacHash> mac_to_tap_;
    std::unordered_map<std::uint32_t, Guest> ip_to_guest_;
    std::unordered_map<std::string, Guest> ipv6_to_guest_;
    LeasePool leases_;
    Clock::time_point last_expire_{};
};

}  // namespace

int main(int argc, char** argv) {
    try {
        auto options = parse_options(argc, argv);
        BridgeDaemon daemon(std::move(options));
        daemon.run();
    } catch (const std::exception& error) {
        std::cerr << "bridgeanything: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
