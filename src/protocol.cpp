#include "protocol.h"

#include <net/if_arp.h>
#include <netinet/in.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace bridgeanything::app {

namespace {
constexpr auto dhcp_lease_lifetime = std::chrono::hours(12);
}  // namespace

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

LeasePool::LeasePool(const ba::NatConfig& config)
    : first_(config.pool_first), last_(config.pool_last) {}

std::optional<std::uint32_t> LeasePool::lease(const ba::MacAddress& mac) {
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

std::optional<ba::MacAddress> LeasePool::owner(std::uint32_t address) {
    expire(Clock::now());
    const auto it = by_ip_.find(address);
    if (it == by_ip_.end()) return std::nullopt;
    return it->second;
}

bool LeasePool::owns(const ba::MacAddress& mac, std::uint32_t address) {
    expire(Clock::now());
    const auto lease = by_mac_.find(mac);
    return lease != by_mac_.end() && lease->second.address == address;
}

void LeasePool::expire(Clock::time_point now) {
    for (auto it = by_mac_.begin(); it != by_mac_.end();) {
        if (it->second.expires <= now) {
            by_ip_.erase(it->second.address);
            it = by_mac_.erase(it);
        } else {
            ++it;
        }
    }
}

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

}  // namespace bridgeanything::app
