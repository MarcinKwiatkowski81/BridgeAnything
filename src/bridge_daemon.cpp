#include "bridge_daemon.h"

#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <stdexcept>

namespace bridgeanything::app {

namespace {
constexpr std::size_t max_ip_entries = 65536;
constexpr std::size_t max_pending_destinations = 128;
constexpr std::size_t max_pending_packets_per_destination = 4;
constexpr auto entry_lifetime = std::chrono::minutes(10);
constexpr auto neighbor_timeout = std::chrono::seconds(5);
}  // namespace

BridgeDaemon::BridgeDaemon(Options options, std::size_t index,
                           std::shared_ptr<ForwardingState> forwarding)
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
        if (options_.host_connectivity) {
            std::size_t generated = 0;
            while (generated < host_probe_mac_.size()) {
                const ssize_t count = getrandom(host_probe_mac_.data() + generated,
                                                host_probe_mac_.size() - generated, 0);
                if (count < 0) {
                    if (errno == EINTR) continue;
                    throw_errno("generate host connectivity probe MAC");
                }
                if (count == 0) throw std::runtime_error("short host probe MAC generation");
                generated += static_cast<std::size_t>(count);
            }
            host_probe_mac_[0] = static_cast<std::uint8_t>((host_probe_mac_[0] | 2U) & 0xfeU);
            host_connectivity_ = std::make_unique<HostConnectivity>(
                options_.uplink, *options_.bridge, index);
            const auto bridge_index = if_nametoindex(options_.bridge->c_str());
            if (bridge_index == 0) throw std::runtime_error("host bridge interface not found");
            host_bridge_fd_ = open_packet_socket(*options_.bridge,
                                                  static_cast<int>(bridge_index), false);
        }

        epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
        if (epoll_fd_ < 0) throw_errno("epoll_create1");
        for (const auto& tap : taps_) {
            if (tap.socket_fd >= 0) add_epoll(tap.socket_fd);
        }
        if (bridge_tap_fd_ >= 0) add_epoll(bridge_tap_fd_);
        if (host_bridge_fd_ >= 0) add_epoll(host_bridge_fd_);
        if (uplink_fd_ >= 0) add_epoll(uplink_fd_);
        if (ip_) add_epoll(ip_->fd());
        last_expire_ = Clock::now();
    } catch (...) {
        cleanup();
        throw;
    }
}

BridgeDaemon::~BridgeDaemon() { cleanup(); }

void BridgeDaemon::cleanup() noexcept {
    if (epoll_fd_ >= 0) close(epoll_fd_);
    epoll_fd_ = -1;
    if (uplink_fd_ >= 0) close(uplink_fd_);
    uplink_fd_ = -1;
    if (host_bridge_fd_ >= 0) close(host_bridge_fd_);
    host_bridge_fd_ = -1;
    host_connectivity_.reset();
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

int BridgeDaemon::fd() const noexcept { return epoll_fd_; }

void BridgeDaemon::service() {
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
        } else if (fd == host_bridge_fd_) {
            receive_host_bridge(buffer);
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

void BridgeDaemon::add_epoll(int fd) {
    epoll_event event{};
    event.events = EPOLLIN;
    event.data.fd = fd;
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &event) < 0) {
        throw_errno("epoll_ctl add");
    }
}

void BridgeDaemon::receive_tap(std::size_t tap_index, std::vector<std::uint8_t>& buffer) {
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

void BridgeDaemon::receive_bridge_tap(std::vector<std::uint8_t>& buffer) {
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

void BridgeDaemon::receive_host_bridge(std::vector<std::uint8_t>& buffer) {
    for (std::size_t packets = 0; packets < max_packets_per_event; ++packets) {
        sockaddr_ll source{};
        socklen_t address_length = sizeof(source);
        const ssize_t length = recvfrom(host_bridge_fd_, buffer.data(), buffer.size(), 0,
                                        reinterpret_cast<sockaddr*>(&source), &address_length);
        if (length < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            if (errno == EINTR) continue;
            throw_errno("read host bridge packet");
        }
        if (length == 0 || source.sll_pkttype == PACKET_OUTGOING) continue;
        const auto frame = std::span<const std::uint8_t>(
            buffer.data(), static_cast<std::size_t>(length));
        const auto ethernet = ba::parse_ethernet(frame);
        if (!ethernet) continue;
        std::optional<std::uint32_t> address;
        if (ethernet->ethertype == ba::ethertype_arp) {
            address = arp_protocol_address(frame, *ethernet, false);
        } else if (ethernet->ethertype == ba::ethertype_ipv4) {
            const auto ip = ba::parse_ipv4(frame, ethernet->payload_offset);
            if (ip) address = ip->source;
        }
        if (!address) continue;
        const ba::VlanKey hkey{*address, ethernet->vlan_id.value_or(0)};
        const auto guest = ip_to_guest_.find(hkey);
        if (guest != ip_to_guest_.end() && guest->second.mac == ethernet->source) {
            guest->second.expires = Clock::now() + entry_lifetime;
        }
    }
}

void BridgeDaemon::receive_uplink(std::vector<std::uint8_t>& buffer) {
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

void BridgeDaemon::receive_ip(std::vector<std::uint8_t>& buffer) {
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
            const ba::VlanKey rkey{ip->destination, 0};
            const auto guest = ip_to_guest_.find(rkey);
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

void BridgeDaemon::process_tap_frame(std::size_t tap_index, std::span<std::uint8_t> frame) {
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

void BridgeDaemon::process_ethernet_frame(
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

void BridgeDaemon::process_wifi_frame(
    std::size_t tap_index, std::span<std::uint8_t> frame,
    const ba::EthernetView& ethernet) {
    if (ethernet.ethertype == ba::ethertype_arp &&
        frame.size() >= ethernet.payload_offset + 28) {
        const auto source_ip = arp_protocol_address(frame, ethernet, false);
        const auto target_ip = arp_protocol_address(frame, ethernet, true);
        const auto* arp = frame.data() + ethernet.payload_offset;
        if (host_connectivity_ && source_ip && target_ip && *target_ip == 0 &&
            ba::read_be16(arp + 6) == ARPOP_REPLY &&
            std::equal(host_probe_mac_.begin(), host_probe_mac_.end(), arp + 18) &&
            std::equal(ethernet.source.begin(), ethernet.source.end(), arp + 8)) {
            const ba::VlanKey pkey{*source_ip, ethernet.vlan_id.value_or(0)};
            const auto guest = ip_to_guest_.find(pkey);
            if (guest != ip_to_guest_.end() && guest->second.mac == ethernet.source) {
                guest->second.expires = Clock::now() + entry_lifetime;
            }
            return;
        }
        if (source_ip && *source_ip != 0) {
            learn_ip(*source_ip, tap_index, ethernet.source, ethernet.vlan_id);
        }
        auto* writable_arp = frame.data() + ethernet.payload_offset;
        if (arp_protocol_address(frame, ethernet, true)) {
            write_mac(writable_arp + 8, uplink_mac_);
        }
    } else if (ethernet.ethertype == ba::ethertype_ipv4) {
        const auto ip = ba::parse_ipv4(frame, ethernet.payload_offset);
        if (!ip) return;
        if (ip->source != 0) learn_ip(ip->source, tap_index, ethernet.source, ethernet.vlan_id);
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
        learn_ipv6(source, tap_index, ethernet.source, ethernet.vlan_id);
    } else if (!ba::is_multicast(ethernet.destination)) {
        return;
    }

    write_mac(frame.data() + 6, uplink_mac_);
    send_to_uplink(frame);
}

void BridgeDaemon::process_ip_frame(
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
            learn_ip(*source_ip, tap_index, mac, std::nullopt);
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
        learn_ip(ip->source, tap_index, ethernet.source, std::nullopt);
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
                    learn_ip(*address, tap_index, dhcp->client_mac, std::nullopt);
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

void BridgeDaemon::process_uplink_frame(std::span<std::uint8_t> frame) {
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
            const ba::VlanKey key{*target_ip, ethernet->vlan_id.value_or(0)};
            const auto guest = ip_to_guest_.find(key);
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
            const ba::VlanKey key{ip->destination, ethernet->vlan_id.value_or(0)};
            const auto guest = ip_to_guest_.find(key);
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
                const ba::Ipv6VlanKey key{ipv6_addr(destination),
                                          ethernet->vlan_id.value_or(0)};
                const auto guest = ipv6_to_guest_.find(key);
                if (guest != ipv6_to_guest_.end()) {
                    write_mac(frame.data(), guest->second.mac);
                    send_to_tap(guest->second.tap_index, frame);
                    return;
                }
            }
        }
    }
}

ba::Ipv6VlanKey::addr_t BridgeDaemon::ipv6_addr(std::span<const std::uint8_t> bytes) {
    ba::Ipv6VlanKey::addr_t result{};
    std::copy_n(bytes.begin(), result.size(), result.begin());
    return result;
}

void BridgeDaemon::learn_ipv6(std::span<const std::uint8_t> address, std::size_t tap_index,
                const ba::MacAddress& mac, std::optional<std::uint16_t> vlan_id) {
    const bool all_zero = std::all_of(address.begin(), address.end(),
                                      [](std::uint8_t byte) { return byte == 0; });
    if (!all_zero) {
        const ba::Ipv6VlanKey key{ipv6_addr(address), vlan_id.value_or(0)};
        ipv6_to_guest_[key] = Guest{tap_index, mac, Clock::now() + entry_lifetime};
    }
}

void BridgeDaemon::learn_ip(std::uint32_t address, std::size_t tap_index,
                             const ba::MacAddress& mac,
                             std::optional<std::uint16_t> vlan_id) {
    const ba::VlanKey key{address, vlan_id.value_or(0)};
    if (address == 0 || address == nat_broadcast_ip) return;
    if (ip_to_guest_.size() >= max_ip_entries && !ip_to_guest_.contains(key)) {
        expire_entries();
        if (ip_to_guest_.size() >= max_ip_entries) return;
    }
    const auto now = Clock::now();
    auto& guest = ip_to_guest_[key];
    guest.tap_index = tap_index;
    guest.mac = mac;
    guest.expires = now + entry_lifetime;
    if (host_connectivity_ && !host_connectivity_->contains(address) &&
        now >= guest.next_host_attempt) {
        guest.next_host_attempt = now + std::chrono::minutes(1);
        try {
            host_connectivity_->add(address);
        } catch (const std::exception& error) {
            std::cerr << "host connectivity for " << ba::format_ipv4_address(address)
                      << ": " << error.what() << '\n';
        }
    }
    const auto pending = pending_neighbors_.find(address);
    if (pending != pending_neighbors_.end()) {
        for (const auto& packet : pending->second.packets) {
            send_ip_to_guest(packet, guest);
        }
        pending_neighbors_.erase(pending);
    }
}

bool BridgeDaemon::valid_guest_ip(std::uint32_t address) const {
    const auto& config = options_.subnet;
    return (address & config.mask) == config.network &&
           address > config.gateway && address < (config.network | ~config.mask);
}

void BridgeDaemon::send_ip_to_guest(std::span<const std::uint8_t> packet, const Guest& guest) {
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

void BridgeDaemon::queue_for_neighbor(std::uint32_t address, std::span<const std::uint8_t> packet) {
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

void BridgeDaemon::expire_pending() {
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

void BridgeDaemon::expire_entries() {
    const auto now = Clock::now();
    for (auto it = ip_to_guest_.begin(); it != ip_to_guest_.end();) {
        if (it->second.expires <= now) {
            if (host_connectivity_) {
                try {
                    host_connectivity_->remove(it->first.ip);
                } catch (const std::exception& error) {
                    std::cerr << "host connectivity cleanup for "
                              << ba::format_ipv4_address(it->first.ip) << ": "
                              << error.what() << '\n';
                    ++it;
                    continue;
                }
            }
            it = ip_to_guest_.erase(it);
        } else {
            if (host_connectivity_ && host_connectivity_->contains(it->first.ip) &&
                it->second.expires - now <= std::chrono::minutes(3)) {
                send_to_tap(it->second.tap_index,
                            make_arp_request(it->first.ip, 0, host_probe_mac_));
            }
            ++it;
        }
    }
    std::erase_if(ipv6_to_guest_, [now](const auto& entry) {
        return entry.second.expires <= now;
    });
}

void BridgeDaemon::flood_taps(std::span<const std::uint8_t> frame,
                std::optional<std::size_t> except) {
    for (std::size_t i = 0; i < taps_.size(); ++i) {
        if (!except || *except != i) send_to_tap(i, frame);
    }
}

void BridgeDaemon::send_to_tap(std::size_t tap_index, std::span<const std::uint8_t> frame) {
    if (tap_index >= taps_.size() || frame.size() < ba::ethernet_header_size) return;
    if (bridge_tap_fd_ >= 0) {
        const ssize_t written = write(bridge_tap_fd_, frame.data(), frame.size());
        if (written < 0 || static_cast<std::size_t>(written) != frame.size()) {
            std::cerr << "write to bridge TAP " << bridge_tap_name_ << ": "
                      << (written < 0 ? std::strerror(errno) : "short write") << '\n';
        }
        return;
    }
    const auto parsed = ba::parse_ethernet(frame);
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(parsed ? parsed->ethertype : ba::read_be16(frame.data() + 12));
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

void BridgeDaemon::send_to_uplink(std::span<const std::uint8_t> frame) {
    if (uplink_fd_ < 0 || frame.size() < ba::ethernet_header_size) return;
    const auto parsed = ba::parse_ethernet(frame);
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(parsed ? parsed->ethertype : ba::read_be16(frame.data() + 12));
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

void BridgeDaemon::query_uplink_mac() {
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

}  // namespace bridgeanything::app
