#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>

namespace bridgeanything {

using MacAddress = std::array<std::uint8_t, 6>;

struct MacHash {
    std::size_t operator()(const MacAddress& mac) const noexcept {
        std::size_t value = 0;
        for (const auto byte : mac) {
            value = (value * 131U) ^ byte;
        }
        return value;
    }
};

inline constexpr std::size_t ethernet_header_size = 14;
inline constexpr std::uint16_t ethertype_ipv4 = 0x0800;
inline constexpr std::uint16_t ethertype_arp = 0x0806;
inline constexpr std::uint16_t ethertype_ipv6 = 0x86dd;

struct EthernetView {
    MacAddress destination{};
    MacAddress source{};
    std::uint16_t ethertype{};
    std::size_t payload_offset{};
    std::optional<std::uint16_t> vlan_id{};
};

struct VlanKey {
    std::uint32_t ip{};
    std::uint16_t vlan_id{};  // 0 = untagged

    bool operator==(const VlanKey&) const noexcept = default;
};

struct VlanKeyHash {
    std::size_t operator()(const VlanKey& key) const noexcept {
        return std::hash<std::uint64_t>{}(
            (static_cast<std::uint64_t>(key.ip) << 16U) |
            static_cast<std::uint64_t>(key.vlan_id));
    }
};

struct Ipv6VlanKey {
    using addr_t = std::array<std::uint8_t, 16>;
    addr_t addr{};
    std::uint16_t vlan_id{};  // 0 = untagged

    bool operator==(const Ipv6VlanKey&) const noexcept = default;
};

struct Ipv6VlanKeyHash {
    std::size_t operator()(const Ipv6VlanKey& key) const noexcept {
        std::size_t value = std::hash<std::uint16_t>{}(key.vlan_id);
        for (const auto byte : key.addr) {
            value = (value * 131U) ^ byte;
        }
        return value;
    }
};

struct Ipv4View {
    std::size_t offset{};
    std::size_t header_length{};
    std::size_t total_length{};
    std::uint8_t protocol{};
    std::uint32_t source{};
    std::uint32_t destination{};
};

inline std::uint16_t read_be16(const std::uint8_t* data) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8U) |
        static_cast<std::uint16_t>(data[1]));
}

inline std::uint32_t read_be32(const std::uint8_t* data) noexcept {
    return (static_cast<std::uint32_t>(data[0]) << 24U) |
           (static_cast<std::uint32_t>(data[1]) << 16U) |
           (static_cast<std::uint32_t>(data[2]) << 8U) |
           static_cast<std::uint32_t>(data[3]);
}

inline void write_be16(std::uint8_t* data, std::uint16_t value) noexcept {
    data[0] = static_cast<std::uint8_t>(value >> 8U);
    data[1] = static_cast<std::uint8_t>(value & 0xffU);
}

inline void write_be32(std::uint8_t* data, std::uint32_t value) noexcept {
    data[0] = static_cast<std::uint8_t>(value >> 24U);
    data[1] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    data[2] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    data[3] = static_cast<std::uint8_t>(value & 0xffU);
}

inline std::optional<EthernetView> parse_ethernet(std::span<const std::uint8_t> frame) {
    if (frame.size() < ethernet_header_size) {
        return std::nullopt;
    }

    EthernetView view;
    std::memcpy(view.destination.data(), frame.data(), view.destination.size());
    std::memcpy(view.source.data(), frame.data() + 6, view.source.size());
    view.ethertype = read_be16(frame.data() + 12);
    view.payload_offset = ethernet_header_size;

    if (view.ethertype == 0x8100 || view.ethertype == 0x88a8) {
        if (frame.size() < ethernet_header_size + 4) {
            return std::nullopt;
        }
        const std::uint16_t tci = read_be16(frame.data() + ethernet_header_size);
        view.vlan_id = tci & 0x0fffU;
        view.ethertype = read_be16(frame.data() + ethernet_header_size + 2);
        view.payload_offset += 4;
    }
    return view;
}

inline std::optional<Ipv4View> parse_ipv4(
    std::span<const std::uint8_t> packet, std::size_t offset = 0) {
    if (offset > packet.size() || packet.size() - offset < 20) {
        return std::nullopt;
    }

    const auto* ip = packet.data() + offset;
    if ((ip[0] >> 4U) != 4) {
        return std::nullopt;
    }
    const std::size_t header_length = static_cast<std::size_t>(ip[0] & 0x0fU) * 4U;
    const std::size_t total_length = read_be16(ip + 2);
    if (header_length < 20 || total_length < header_length ||
        total_length > packet.size() - offset) {
        return std::nullopt;
    }

    Ipv4View view;
    view.offset = offset;
    view.header_length = header_length;
    view.total_length = total_length;
    view.protocol = ip[9];
    view.source = read_be32(ip + 12);
    view.destination = read_be32(ip + 16);
    return view;
}

inline std::uint16_t internet_checksum(std::span<const std::uint8_t> bytes) noexcept {
    std::uint32_t sum = 0;
    std::size_t i = 0;
    for (; i + 1 < bytes.size(); i += 2) {
        sum += read_be16(bytes.data() + i);
    }
    if (i < bytes.size()) {
        sum += static_cast<std::uint32_t>(bytes[i]) << 8U;
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xffffU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum);
}

inline bool is_multicast(const MacAddress& mac) noexcept {
    return (mac[0] & 1U) != 0;
}

}  // namespace bridgeanything
