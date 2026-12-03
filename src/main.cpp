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
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ba = bridgeanything;
using Clock = std::chrono::steady_clock;

namespace {

constexpr ba::MacAddress virtual_gateway_mac{0x02, 0x42, 0x41, 0x00, 0x00, 0x01};
constexpr std::uint32_t nat_broadcast_ip = 0xffffffffU;
constexpr std::size_t max_frame_size = 65536;
constexpr std::size_t max_packets_per_event = 64;
constexpr std::size_t max_ip_entries = 65536;
constexpr std::size_t max_pending_destinations = 128;
constexpr std::size_t max_pending_packets_per_destination = 4;
constexpr auto entry_lifetime = std::chrono::minutes(10);
constexpr auto dhcp_lease_lifetime = std::chrono::hours(12);
constexpr auto neighbor_timeout = std::chrono::seconds(5);

enum class Mode { wifi_l2, ethernet_l2, nat, routed };

bool ip_mode(Mode mode) { return mode == Mode::nat || mode == Mode::routed; }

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
        << "Usage: " << program << " [--config FILE] [--section NAME] [--mode wifi-l2|ethernet|nat|routed]"
        << " [--uplink IFACE] [--tap IFACE ...] [--bridge BRIDGE] [--tap-owner UID]\n"
        << "  --config   Load settings from a config file (CLI options override it)\n"
        << "  --section  Apply CLI overrides to a named bridge section; all sections run\n"
        << "  wifi-l2    MAC/IPv4 translation for a Wi-Fi client interface\n"
        << "  ethernet   Transparent Ethernet frame switching\n"
        << "  nat        IPv4 DHCP + kernel routing/NAT over an uplink\n"
        << "  routed     IPv4 routing without NAT; upstream return route required\n"
        << "  --bridge   Add one daemon TAP port to an existing Linux bridge\n"
        << "  --nat-network CIDR  NAT IPv4 network (default: 10.77.0.0/24)\n"
        << "  --nat-dns IP        DHCP DNS server (default: 1.1.1.1)\n"
        << "  --routed-network CIDR  Routed IPv4 network (default: 10.77.0.0/24)\n"
        << "  --routed-dns IP        DHCP DNS server (default: 1.1.1.1)\n"
        << "  --routed-dhcp on|off   Enable DHCP (default: on)\n";
}

struct RawOptions {
    std::optional<std::string> mode;
    std::optional<std::string> uplink;
    std::optional<std::string> bridge;
    std::vector<std::string> taps;
    std::optional<std::string> tap_owner;
    std::optional<std::string> nat_network;
    std::optional<std::string> nat_dns;
    std::optional<std::string> routed_network;
    std::optional<std::string> routed_dns;
    std::optional<std::string> routed_dhcp;
    std::optional<std::string> group;
};

struct NamedRawOptions {
    std::string name;
    RawOptions options;
};

struct ConfigFile {
    RawOptions legacy;
    std::vector<NamedRawOptions> sections;
};

std::string trim_config(std::string_view text) {
    constexpr std::string_view whitespace = " \t\r\n";
    const auto first = text.find_first_not_of(whitespace);
    if (first == std::string_view::npos) return {};
    return std::string(text.substr(first, text.find_last_not_of(whitespace) - first + 1));
}

void set_raw_option(RawOptions& options, std::string_view key, const std::string& value,
                    bool reject_duplicate) {
    if (value.empty()) throw std::runtime_error("empty value for " + std::string(key));
    if (key == "tap") {
        options.taps.push_back(value);
        return;
    }
    std::optional<std::string>* target = nullptr;
    if (key == "mode") target = &options.mode;
    else if (key == "uplink") target = &options.uplink;
    else if (key == "bridge") target = &options.bridge;
    else if (key == "tap-owner") target = &options.tap_owner;
    else if (key == "nat-network") target = &options.nat_network;
    else if (key == "nat-dns") target = &options.nat_dns;
    else if (key == "routed-network") target = &options.routed_network;
    else if (key == "routed-dns") target = &options.routed_dns;
    else if (key == "routed-dhcp") target = &options.routed_dhcp;
    else if (key == "group") target = &options.group;
    else throw std::runtime_error("unknown option: " + std::string(key));
    if (reject_duplicate && target->has_value()) {
        throw std::runtime_error("duplicate option: " + std::string(key));
    }
    *target = value;
}

ConfigFile read_config(const std::string& path) {
    std::ifstream input(path);
    if (!input) throw std::runtime_error("cannot open config file: " + path);
    ConfigFile config;
    RawOptions* current = &config.legacy;
    std::string line;
    std::size_t line_number = 0;
    bool section_seen = false;
    bool legacy_used = false;
    while (std::getline(input, line)) {
        ++line_number;
        const auto text = trim_config(line);
        if (text.empty() || text[0] == '#' || text[0] == ';') continue;
        try {
            if (text[0] == '[') {
                if (text == "[bridgeanything]") {
                    if (section_seen || !config.sections.empty()) {
                        throw std::runtime_error("cannot mix or repeat config sections");
                    }
                    section_seen = true;
                    continue;
                }
                constexpr std::string_view prefix = "[bridge ";
                if (!std::string_view(text).starts_with(prefix) || text.back() != ']') {
                    throw std::runtime_error("expected [bridge NAME] or [bridgeanything] section");
                }
                if (section_seen || legacy_used) {
                    throw std::runtime_error("cannot mix legacy and named bridge sections");
                }
                const std::string name = trim_config(std::string_view(text).substr(
                    prefix.size(), text.size() - prefix.size() - 1));
                if (!valid_ifname(name)) throw std::runtime_error("invalid bridge section name");
                if (std::any_of(config.sections.begin(), config.sections.end(),
                                [&](const auto& section) { return section.name == name; })) {
                    throw std::runtime_error("duplicate bridge section: " + name);
                }
                config.sections.push_back({name, {}});
                current = &config.sections.back().options;
                continue;
            }
            const auto equals = text.find('=');
            if (equals == std::string::npos) throw std::runtime_error("expected key=value");
            if (config.sections.empty()) legacy_used = true;
            set_raw_option(*current, trim_config(std::string_view(text).substr(0, equals)),
                           trim_config(std::string_view(text).substr(equals + 1)), true);
        } catch (const std::exception& error) {
            throw std::runtime_error(path + ":" + std::to_string(line_number) + ": " +
                                     error.what());
        }
    }
    if (input.bad()) throw std::runtime_error("failed reading config file: " + path);
    return config;
}

void apply_cli_options(RawOptions& raw, RawOptions cli) {
    if (cli.mode) raw.mode = std::move(cli.mode);
    if (cli.uplink) raw.uplink = std::move(cli.uplink);
    if (cli.bridge) raw.bridge = std::move(cli.bridge);
    if (!cli.taps.empty()) raw.taps = std::move(cli.taps);
    if (cli.tap_owner) raw.tap_owner = std::move(cli.tap_owner);
    if (cli.nat_network) raw.nat_network = std::move(cli.nat_network);
    if (cli.nat_dns) raw.nat_dns = std::move(cli.nat_dns);
    if (cli.routed_network) raw.routed_network = std::move(cli.routed_network);
    if (cli.routed_dns) raw.routed_dns = std::move(cli.routed_dns);
    if (cli.routed_dhcp) raw.routed_dhcp = std::move(cli.routed_dhcp);
}

Options make_options(RawOptions raw) {
    Options options;
    options.group = std::move(raw.group);
    if (options.group && !valid_ifname(*options.group)) {
        throw std::runtime_error("invalid L2 group name: " + *options.group);
    }
    if (raw.mode) {
        if (*raw.mode == "wifi-l2") options.mode = Mode::wifi_l2;
        else if (*raw.mode == "ethernet") options.mode = Mode::ethernet_l2;
        else if (*raw.mode == "nat") options.mode = Mode::nat;
        else if (*raw.mode == "routed") options.mode = Mode::routed;
        else throw std::runtime_error("unsupported mode: " + *raw.mode);
    }
    if (raw.uplink) options.uplink = std::move(*raw.uplink);
    options.bridge = std::move(raw.bridge);
    options.taps = std::move(raw.taps);
    if (raw.tap_owner) {
        uid_t uid{};
        const auto& text = *raw.tap_owner;
        const auto result = std::from_chars(text.data(), text.data() + text.size(), uid);
        if (result.ec != std::errc{} || result.ptr != text.data() + text.size()) {
            throw std::runtime_error("invalid UID: " + text);
        }
        options.tap_owner = uid;
    }
    if (options.uplink.empty()) {
        throw std::runtime_error("--uplink is required");
    }
    if ((raw.nat_network || raw.nat_dns) && options.mode != Mode::nat) {
        throw std::runtime_error("--nat-network and --nat-dns require --mode nat");
    }
    if ((raw.routed_network || raw.routed_dns || raw.routed_dhcp) &&
        options.mode != Mode::routed) {
        throw std::runtime_error("--routed-network, --routed-dns and --routed-dhcp require --mode routed");
    }
    if (raw.routed_dhcp) {
        if (*raw.routed_dhcp == "on") options.routed_dhcp = true;
        else if (*raw.routed_dhcp == "off") options.routed_dhcp = false;
        else throw std::runtime_error("--routed-dhcp must be on or off");
    }
    options.subnet = options.mode == Mode::routed
        ? ba::make_nat_config(raw.routed_network.value_or("10.77.0.0/24"),
                              raw.routed_dns.value_or("1.1.1.1"), "routed")
        : ba::make_nat_config(raw.nat_network.value_or("10.77.0.0/24"),
                              raw.nat_dns.value_or("1.1.1.1"));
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

std::vector<Options> parse_options(int argc, char** argv) {
    RawOptions cli;
    std::optional<std::string> config_path;
    std::optional<std::string> selected_section;
    bool has_overrides = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto value = [&]() -> std::string {
            if (++i >= argc) throw std::runtime_error("missing value after " + arg);
            return argv[i];
        };
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            std::exit(0);
        } else if (arg == "--config") {
            if (config_path) throw std::runtime_error("--config may only be specified once");
            config_path = value();
        } else if (arg == "--section") {
            if (selected_section) throw std::runtime_error("--section may only be specified once");
            selected_section = value();
        } else if (arg == "--mode" || arg == "--uplink" || arg == "--bridge" ||
                   arg == "--tap" || arg == "--nat-network" || arg == "--nat-dns" ||
                   arg == "--routed-network" || arg == "--routed-dns" ||
                   arg == "--routed-dhcp" ||
                   arg == "--tap-owner") {
            set_raw_option(cli, std::string_view(arg).substr(2), value(), false);
            has_overrides = true;
        } else {
            throw std::runtime_error("unknown option: " + arg);
        }
    }
    ConfigFile config = config_path ? read_config(*config_path) : ConfigFile{};
    std::vector<Options> result;
    if (config.sections.empty()) {
        if (selected_section) throw std::runtime_error("--section requires named bridge sections");
        apply_cli_options(config.legacy, std::move(cli));
        auto options = make_options(std::move(config.legacy));
        if (options.group) throw std::runtime_error("group requires named bridge sections");
        result.push_back(std::move(options));
    } else {
        if (config.sections.size() > 99) throw std::runtime_error("at most 99 bridge sections");
        if (has_overrides && !selected_section && config.sections.size() > 1) {
            throw std::runtime_error("CLI overrides require --section for multiple bridges");
        }
        bool selected = !selected_section;
        for (auto& section : config.sections) {
            if ((selected_section && section.name == *selected_section) ||
                (!selected_section && config.sections.size() == 1)) {
                apply_cli_options(section.options, cli);
                selected = true;
            }
            auto options = make_options(std::move(section.options));
            if (!options.bridge) {
                throw std::runtime_error("bridge section " + section.name + " requires bridge");
            }
            options.name = section.name;
            result.push_back(std::move(options));
        }
        if (!selected) throw std::runtime_error("unknown bridge section: " + *selected_section);
        for (std::size_t i = 0; i < result.size(); ++i) {
            for (std::size_t j = 0; j < i; ++j) {
                if (result[i].bridge == result[j].bridge ||
                    result[i].taps.front() == result[j].taps.front() ||
                    result[i].taps.front() == *result[j].bridge ||
                    result[j].taps.front() == *result[i].bridge) {
                    throw std::runtime_error("bridge and TAP names must be unique across sections");
                }
                if (result[i].uplink == result[j].taps.front() ||
                    result[j].uplink == result[i].taps.front() ||
                    result[i].uplink == *result[j].bridge ||
                    result[j].uplink == *result[i].bridge) {
                    throw std::runtime_error("uplinks cannot be configured bridge or TAP ports");
                }
                if (ip_mode(result[i].mode) && ip_mode(result[j].mode) &&
                    ((result[i].subnet.network & result[j].subnet.mask) == result[j].subnet.network ||
                     (result[j].subnet.network & result[i].subnet.mask) == result[i].subnet.network)) {
                    if (result[i].mode == Mode::nat && result[j].mode == Mode::nat) {
                        throw std::runtime_error("NAT networks must not overlap between sections");
                    }
                    throw std::runtime_error("NAT/routed networks must not overlap between sections");
                }
            }
        }
    }
    return result;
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
        } else {
            std::cerr << "warning: could not open net.ipv4.ip_forward for restoration: "
                      << std::strerror(errno) << '\n';
        }
    }

    ForwardingState(const ForwardingState&) = delete;
    ForwardingState& operator=(const ForwardingState&) = delete;

private:
    char original_{'0'};
    bool changed_{false};
};

class IpResources {
public:
    IpResources(const std::string& uplink, const ba::NatConfig& config, std::size_t index,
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

    ~IpResources() { cleanup(); }
    IpResources(const IpResources&) = delete;
    IpResources& operator=(const IpResources&) = delete;

    int fd() const noexcept { return tun_fd_; }
    const std::string& tun_name() const noexcept { return tun_name_; }

private:
    void install_nft() {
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
            if (masquerade_) remove_nft_table("ip", nat_table_);
            tables_created_ = false;
        }
        forwarding_.reset();
    }

    std::string uplink_;
    ba::NatConfig config_;
    bool masquerade_;
    const std::string tun_name_;
    std::string filter_table_;
    std::string nat_table_;
    int tun_fd_{-1};
    std::shared_ptr<ForwardingState> forwarding_;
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
    const ba::MacAddress& guest_mac, std::uint32_t guest_ip, std::uint32_t gateway,
    const ba::MacAddress& gateway_mac) {
    std::vector<std::uint8_t> frame(42, 0);
    write_mac(frame.data(), guest_mac);
    write_mac(frame.data() + 6, gateway_mac);
    ba::write_be16(frame.data() + 12, ba::ethertype_arp);
    auto* arp = frame.data() + 14;
    ba::write_be16(arp, ARPHRD_ETHER);
    ba::write_be16(arp + 2, ba::ethertype_ipv4);
    arp[4] = 6;
    arp[5] = 4;
    ba::write_be16(arp + 6, ARPOP_REPLY);
    write_mac(arp + 8, gateway_mac);
    ba::write_be32(arp + 14, gateway);
    write_mac(arp + 18, guest_mac);
    ba::write_be32(arp + 24, guest_ip);
    return frame;
}

std::vector<std::uint8_t> make_arp_request(
    std::uint32_t target, std::uint32_t gateway, const ba::MacAddress& gateway_mac) {
    const ba::MacAddress broadcast{0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    auto frame = make_arp_reply(broadcast, target, gateway, gateway_mac);
    ba::write_be16(frame.data() + 20, ARPOP_REQUEST);
    std::fill_n(frame.data() + 32, 6, 0);
    return frame;
}

std::vector<std::uint8_t> make_dhcp_reply(
    const ba::MacAddress& guest_mac, const DhcpPacketView& request,
    std::uint32_t offered_ip, std::uint8_t message_type, const ba::NatConfig& config,
    const ba::MacAddress& gateway_mac) {
    constexpr std::size_t ip_offset = 14;
    constexpr std::size_t udp_offset = ip_offset + 20;
    constexpr std::size_t dhcp_offset = udp_offset + 8;
    constexpr std::size_t options_size = 34;
    const std::size_t dhcp_size = 240 + options_size;
    const std::size_t total_ip_size = 20 + 8 + dhcp_size;
    std::vector<std::uint8_t> frame(14 + total_ip_size, 0);

    std::fill_n(frame.begin(), 6, 0xff);
    write_mac(frame.data() + 6, gateway_mac);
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
    BridgeDaemon(Options options, std::size_t index, std::shared_ptr<ForwardingState> forwarding)
        : options_(std::move(options)), leases_(options_.subnet) {
        try {
            const unsigned int uplink_ifindex = if_nametoindex(options_.uplink.c_str());
            if (uplink_ifindex == 0) throw std::runtime_error("uplink interface not found");
            if (!ip_mode(options_.mode)) {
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

            if (ip_mode(options_.mode)) {
                ip_ = std::make_unique<IpResources>(options_.uplink, options_.subnet,
                                                    index, std::move(forwarding),
                                                    options_.mode == Mode::nat);
            }

            epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
            if (epoll_fd_ < 0) throw_errno("epoll_create1");
            for (const auto& tap : taps_) {
                if (tap.socket_fd >= 0) add_epoll(tap.socket_fd);
            }
            if (bridge_tap_fd_ >= 0) add_epoll(bridge_tap_fd_);
            if (uplink_fd_ >= 0) add_epoll(uplink_fd_);
            if (ip_) add_epoll(ip_->fd());
            last_expire_ = Clock::now();
        } catch (...) {
            cleanup();
            throw;
        }
    }

    ~BridgeDaemon() { cleanup(); }

    void cleanup() noexcept {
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
        ip_.reset();
        for (const auto& [name, ifindex] : created_taps_) {
            remove_persistent_tap(name, ifindex);
        }
        created_taps_.clear();
    }

    int fd() const noexcept { return epoll_fd_; }

    void service() {
        std::array<epoll_event, 32> events{};
        std::vector<std::uint8_t> buffer(max_frame_size);
        const int count = epoll_wait(epoll_fd_, events.data(),
                                     static_cast<int>(events.size()), 0);
        if (count < 0) {
            if (errno == EINTR) return;
            throw_errno("epoll_wait");
        }
        for (int i = 0; i < count; ++i) {
            const int fd = events[static_cast<std::size_t>(i)].data.fd;
            if (ip_ && fd == ip_->fd()) {
                receive_ip(buffer);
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
        expire_pending();
        if (Clock::now() - last_expire_ >= std::chrono::minutes(1)) {
            expire_entries();
            last_expire_ = Clock::now();
        }
    }

private:
    void add_epoll(int fd) {
        epoll_event event{};
        event.events = EPOLLIN;
        event.data.fd = fd;
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &event) < 0) {
            throw_errno("epoll_ctl add");
        }
    }

    void receive_tap(std::size_t tap_index, std::vector<std::uint8_t>& buffer) {
        for (std::size_t packets = 0; packets < max_packets_per_event; ++packets) {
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
        for (std::size_t packets = 0; packets < max_packets_per_event; ++packets) {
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
        for (std::size_t packets = 0; packets < max_packets_per_event; ++packets) {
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

    void receive_ip(std::vector<std::uint8_t>& buffer) {
        for (std::size_t packets = 0; packets < max_packets_per_event; ++packets) {
            const ssize_t length = read(ip_->fd(), buffer.data(), buffer.size());
            if (length < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                if (errno == EINTR) continue;
                std::cerr << "read from IP TUN: " << std::strerror(errno) << '\n';
                return;
            }
            const auto packet = std::span<const std::uint8_t>(
                buffer.data(), static_cast<std::size_t>(length));
            const auto ip = ba::parse_ipv4(packet);
            if (!ip) continue;
            if (options_.mode == Mode::routed) {
                if (!valid_guest_ip(ip->destination)) continue;
                const auto guest = ip_to_guest_.find(ip->destination);
                if (guest != ip_to_guest_.end() && guest->second.expires > Clock::now()) {
                    send_ip_to_guest(packet.first(ip->total_length), guest->second);
                } else {
                    if (guest != ip_to_guest_.end()) ip_to_guest_.erase(guest);
                    queue_for_neighbor(ip->destination, packet.first(ip->total_length));
                }
                continue;
            }
            const auto owner = leases_.owner(ip->destination);
            if (!owner) continue;
            const auto guest = mac_to_tap_.find(*owner);
            if (guest == mac_to_tap_.end()) continue;
            send_ip_to_guest(packet.first(ip->total_length),
                             Guest{guest->second, *owner, {}});
        }
    }

    void process_tap_frame(std::size_t tap_index, std::span<std::uint8_t> frame) {
        const auto ethernet = ba::parse_ethernet(frame);
        if (!ethernet) return;
        if (!ba::is_multicast(ethernet->source)) {
            mac_to_tap_[ethernet->source] = tap_index;
        }
        if (ip_mode(options_.mode)) {
            process_ip_frame(tap_index, frame, *ethernet);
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

    void process_ip_frame(
        std::size_t tap_index, std::span<std::uint8_t> frame,
        const ba::EthernetView& ethernet) {
        if (options_.mode == Mode::routed && ba::is_multicast(ethernet.source)) return;
        if (ethernet.ethertype == ba::ethertype_arp) {
            const auto target_ip = arp_protocol_address(frame, ethernet, true);
            const auto source_ip = arp_protocol_address(frame, ethernet, false);
            if (!target_ip || !source_ip || frame.size() < ethernet.payload_offset + 28) return;
            const auto operation = ba::read_be16(frame.data() + ethernet.payload_offset + 6);
            if (options_.mode == Mode::routed &&
                ((*source_ip != 0 && !valid_guest_ip(*source_ip)) ||
                 (operation != ARPOP_REQUEST && operation != ARPOP_REPLY) ||
                 !std::equal(ethernet.source.begin(), ethernet.source.end(),
                             frame.data() + ethernet.payload_offset + 8))) return;
            if (*source_ip != 0) {
                const auto source_mac = std::span<const std::uint8_t>(
                    frame.data() + ethernet.payload_offset + 8, 6);
                ba::MacAddress mac{};
                std::copy(source_mac.begin(), source_mac.end(), mac.begin());
                learn_ip(*source_ip, tap_index, mac);
            }
            if (*target_ip == options_.subnet.gateway &&
                (*source_ip != 0 || options_.mode == Mode::routed) &&
                (options_.mode == Mode::nat || operation == ARPOP_REQUEST)) {
                const auto response = make_arp_reply(ethernet.source, *source_ip,
                                                     options_.subnet.gateway, options_.gateway_mac);
                send_to_tap(tap_index, response);
            }
            return;
        }
        if (ethernet.ethertype != ba::ethertype_ipv4) return;
        const auto ip = ba::parse_ipv4(frame, ethernet.payload_offset);
        if (!ip) return;
        if (ip->source != 0 &&
            (options_.mode != Mode::routed || valid_guest_ip(ip->source))) {
            learn_ip(ip->source, tap_index, ethernet.source);
        }

        const auto dhcp = parse_dhcp(frame, ethernet, *ip);
        if (dhcp && dhcp->op == 1 && dhcp->hlen == 6 &&
            dhcp->client_mac == ethernet.source) {
            if (options_.mode == Mode::routed && !options_.routed_dhcp) return;
            if (dhcp->message_type == 1 || dhcp->message_type == 3) {
                if (dhcp->message_type == 3 && dhcp->has_server_identifier &&
                    dhcp->server_identifier != options_.subnet.gateway) {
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
                        options_.subnet, options_.gateway_mac);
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
        if (options_.mode == Mode::nat) {
            if (!leases_.owns(ethernet.source, ip->source)) return;
        } else if (!valid_guest_ip(ip->source) || ethernet.destination != options_.gateway_mac) {
            return;
        }
        const auto* packet = frame.data() + ip->offset;
        const ssize_t written = write(ip_->fd(), packet, ip->total_length);
        if (written < 0 || static_cast<std::size_t>(written) != ip->total_length) {
            std::cerr << "write to IP TUN: "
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
        const auto pending = pending_neighbors_.find(address);
        if (pending != pending_neighbors_.end()) {
            const auto guest = ip_to_guest_.find(address);
            for (const auto& packet : pending->second.packets) {
                send_ip_to_guest(packet, guest->second);
            }
            pending_neighbors_.erase(pending);
        }
    }

    bool valid_guest_ip(std::uint32_t address) const {
        const auto& config = options_.subnet;
        return (address & config.mask) == config.network &&
               address > config.gateway && address < (config.network | ~config.mask);
    }

    void send_ip_to_guest(std::span<const std::uint8_t> packet, const Guest& guest) {
        if (packet.size() > max_frame_size) {
            throw std::runtime_error("IP packet exceeds maximum frame size");
        }
        std::vector<std::uint8_t> frame(ba::ethernet_header_size + packet.size(), 0);
        write_mac(frame.data(), guest.mac);
        write_mac(frame.data() + 6, options_.gateway_mac);
        ba::write_be16(frame.data() + 12, ba::ethertype_ipv4);
        std::copy(packet.begin(), packet.end(), frame.begin() + ba::ethernet_header_size);
        send_to_tap(guest.tap_index, frame);
    }

    void queue_for_neighbor(std::uint32_t address, std::span<const std::uint8_t> packet) {
        const auto now = Clock::now();
        auto it = pending_neighbors_.find(address);
        if (it == pending_neighbors_.end()) {
            if (pending_neighbors_.size() >= max_pending_destinations) {
                std::cerr << "routed neighbor queue is full\n";
                return;
            }
            it = pending_neighbors_.emplace(address, PendingNeighbor{{}, now, now}).first;
            flood_taps(make_arp_request(address, options_.subnet.gateway, options_.gateway_mac));
        } else if (now - it->second.last_probe >= std::chrono::seconds(1)) {
            it->second.last_probe = now;
            flood_taps(make_arp_request(address, options_.subnet.gateway, options_.gateway_mac));
        }
        if (it->second.packets.size() >= max_pending_packets_per_destination) {
            std::cerr << "routed neighbor packet queue is full for "
                      << ba::format_ipv4_address(address) << '\n';
            return;
        }
        it->second.packets.emplace_back(packet.begin(), packet.end());
    }

    void expire_pending() {
        const auto now = Clock::now();
        for (auto it = pending_neighbors_.begin(); it != pending_neighbors_.end();) {
            if (now - it->second.started >= neighbor_timeout) {
                std::cerr << "routed neighbor resolution timed out for "
                          << ba::format_ipv4_address(it->first) << '\n';
                it = pending_neighbors_.erase(it);
            } else {
                if (now - it->second.last_probe >= std::chrono::seconds(1)) {
                    it->second.last_probe = now;
                    flood_taps(make_arp_request(it->first, options_.subnet.gateway,
                                                options_.gateway_mac));
                }
                ++it;
            }
        }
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
    ba::MacAddress uplink_mac_{};
    std::unique_ptr<IpResources> ip_;
    std::unordered_map<ba::MacAddress, std::size_t, ba::MacHash> mac_to_tap_;
    std::unordered_map<std::uint32_t, Guest> ip_to_guest_;
    std::unordered_map<std::string, Guest> ipv6_to_guest_;
    struct PendingNeighbor {
        std::vector<std::vector<std::uint8_t>> packets;
        Clock::time_point started;
        Clock::time_point last_probe;
    };
    std::unordered_map<std::uint32_t, PendingNeighbor> pending_neighbors_;
    LeasePool leases_;
    Clock::time_point last_expire_{};
};

struct GroupPort {
    std::string group;
    std::string name;
    int fd{-1};
};

class BridgeManager {
public:
    explicit BridgeManager(std::vector<Options> options) {
        try {
            sigset_t mask;
            sigemptyset(&mask);
            sigaddset(&mask, SIGINT);
            sigaddset(&mask, SIGTERM);
            if (sigprocmask(SIG_BLOCK, &mask, nullptr) < 0) throw_errno("sigprocmask");
            signal_fd_ = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
            if (signal_fd_ < 0) throw_errno("signalfd");
            epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
            if (epoll_fd_ < 0) throw_errno("epoll_create1");
            add_epoll(signal_fd_);

            if (std::any_of(options.begin(), options.end(),
                            [](const Options& entry) { return ip_mode(entry.mode); })) {
                forwarding_ = std::make_shared<ForwardingState>();
            }
            workers_.reserve(options.size());
            group_ports_.reserve(options.size());
            for (std::size_t i = 0; i < options.size(); ++i) {
                options[i].gateway_mac[4] = static_cast<std::uint8_t>((i + 1U) >> 8U);
                options[i].gateway_mac[5] = static_cast<std::uint8_t>((i + 1U) & 0xffU);
                try {
                    workers_.push_back(std::make_unique<BridgeDaemon>(options[i], i, forwarding_));
                } catch (const std::exception& error) {
                    if (options[i].name.empty()) throw;
                    throw std::runtime_error("bridge section " + options[i].name + ": " +
                                             error.what());
                }
                add_epoll(workers_.back()->fd());
            }
            for (std::size_t i = 0; i < options.size(); ++i) {
                if (!options[i].group) continue;
                const auto count = std::count_if(options.begin(), options.end(), [&](const auto& entry) {
                    return entry.group == options[i].group;
                });
                if (count < 2) continue;
                const std::string name = "bg" + std::to_string(static_cast<unsigned long>(getpid())) +
                                         "x" + std::to_string(i);
                const auto tap = create_bridge_tap(name, *options[i].bridge);
                group_ports_.push_back(GroupPort{*options[i].group, name, tap.fd});
                add_epoll(tap.fd);
            }
        } catch (...) {
            cleanup();
            throw;
        }
    }

    ~BridgeManager() { cleanup(); }
    BridgeManager(const BridgeManager&) = delete;
    BridgeManager& operator=(const BridgeManager&) = delete;

    void run() {
        std::cerr << "bridgeanything running: bridges=" << workers_.size() << '\n';
        std::array<epoll_event, 32> events{};
        std::vector<std::uint8_t> buffer(max_frame_size);
        bool running = true;
        auto last_tick = Clock::now();
        while (running) {
            const int count = epoll_wait(epoll_fd_, events.data(),
                                         static_cast<int>(events.size()), 1000);
            if (count < 0) {
                if (errno == EINTR) continue;
                throw_errno("manager epoll_wait");
            }
            for (int i = 0; i < count; ++i) {
                const int fd = events[static_cast<std::size_t>(i)].data.fd;
                if (fd == signal_fd_) {
                    signalfd_siginfo info{};
                    if (read(signal_fd_, &info, sizeof(info)) ==
                        static_cast<ssize_t>(sizeof(info))) running = false;
                } else {
                    const auto worker = std::find_if(workers_.begin(), workers_.end(),
                        [fd](const auto& entry) { return entry->fd() == fd; });
                    if (worker != workers_.end()) {
                        (*worker)->service();
                    } else {
                        const auto port = std::find_if(group_ports_.begin(), group_ports_.end(),
                            [fd](const auto& entry) { return entry.fd == fd; });
                        if (port != group_ports_.end()) forward_group(*port, buffer);
                    }
                }
            }
            if (Clock::now() - last_tick >= std::chrono::seconds(1)) {
                for (const auto& worker : workers_) worker->service();
                last_tick = Clock::now();
            }
        }
    }

private:
    void add_epoll(int fd) {
        epoll_event event{};
        event.events = EPOLLIN;
        event.data.fd = fd;
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &event) < 0) {
            throw_errno("manager epoll_ctl add");
        }
    }

    void forward_group(const GroupPort& source, std::vector<std::uint8_t>& buffer) {
        for (std::size_t packets = 0; packets < max_packets_per_event; ++packets) {
            const ssize_t length = read(source.fd, buffer.data(), buffer.size());
            if (length < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                if (errno == EINTR) continue;
                throw_errno("read group TAP " + source.name);
            }
            if (length == 0) return;
            for (const auto& target : group_ports_) {
                if (target.fd == source.fd || target.group != source.group) continue;
                const ssize_t written = write(target.fd, buffer.data(),
                                              static_cast<std::size_t>(length));
                if (written != length) {
                    std::cerr << "write group TAP " << target.name << ": "
                              << (written < 0 ? std::strerror(errno) : "short write") << '\n';
                }
            }
        }
    }

    void cleanup() noexcept {
        if (epoll_fd_ >= 0) close(epoll_fd_);
        epoll_fd_ = -1;
        for (const auto& port : group_ports_) {
            if (port.fd >= 0) close(port.fd);
        }
        group_ports_.clear();
        workers_.clear();
        forwarding_.reset();
        if (signal_fd_ >= 0) close(signal_fd_);
        signal_fd_ = -1;
    }

    int signal_fd_{-1};
    int epoll_fd_{-1};
    std::shared_ptr<ForwardingState> forwarding_;
    std::vector<std::unique_ptr<BridgeDaemon>> workers_;
    std::vector<GroupPort> group_ports_;
};

}  // namespace

int main(int argc, char** argv) {
    try {
        auto options = parse_options(argc, argv);
        BridgeManager daemon(std::move(options));
        daemon.run();
    } catch (const std::exception& error) {
        std::cerr << "bridgeanything: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
