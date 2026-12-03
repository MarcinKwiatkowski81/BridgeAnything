#include "bridgeanything/packet.hpp"
#include "bridgeanything/nat_config.hpp"

#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>

using namespace bridgeanything;

void check(bool condition) {
    if (!condition) throw std::runtime_error("packet parser test failed");
}

int main() {
    const std::array<std::uint8_t, 14> ethernet{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x00};
    const auto eth = parse_ethernet(ethernet);
    check(eth.has_value());
    check(eth->ethertype == ethertype_ipv4);
    check(is_multicast(eth->destination));
    check(!parse_ethernet(std::span<const std::uint8_t>(ethernet.data(), 13)));

    const std::array<std::uint8_t, 18> vlan{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x81, 0x00, 0x00, 0x01, 0x08, 0x06};
    const auto tagged = parse_ethernet(vlan);
    check(tagged.has_value());
    check(tagged->ethertype == ethertype_arp);
    check(tagged->payload_offset == 18);

    std::vector<std::uint8_t> ip{
        0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11,
        0x00, 0x00, 192, 168, 1, 10, 8, 8, 8, 8};
    const auto parsed_ip = parse_ipv4(ip);
    check(parsed_ip.has_value());
    check(parsed_ip->header_length == 20);
    check(parsed_ip->total_length == 20);
    check(parsed_ip->source == 0xc0a8010aU);
    check(parsed_ip->destination == 0x08080808U);

    ip[0] = 0x44;
    check(!parse_ipv4(ip));
    ip[0] = 0x45;
    ip[2] = 0x00;
    ip[3] = 0x19;
    check(!parse_ipv4(ip));

    const std::array<std::uint8_t, 4> checksum_input{0x00, 0x01, 0xf2, 0x03};
    check(internet_checksum(checksum_input) == 0x0dfb);
    const std::array<std::uint8_t, 3> odd_checksum_input{0x00, 0x01, 0xf2};
    check(internet_checksum(odd_checksum_input) == 0x0dfe);

    const auto defaults = make_nat_config("10.77.0.0/24", "1.1.1.1");
    check(defaults.network_cidr() == "10.77.0.0/24");
    check(defaults.gateway_cidr() == "10.77.0.1/24");
    check(defaults.pool_first == parse_ipv4_address("10.77.0.10"));
    check(defaults.pool_last == parse_ipv4_address("10.77.0.250"));
    const auto small = make_nat_config("192.168.4.0/30", "9.9.9.9");
    check(small.gateway_cidr() == "192.168.4.1/30");
    check(small.pool_first == parse_ipv4_address("192.168.4.2"));
    check(small.pool_last == small.pool_first);
    check(small.mask == 0xfffffffcU);
    for (const auto* invalid : {"192.168.4.1/24", "192.168.4.0/31",
                                "192.168.4.0/-1", "224.0.0.0/24",
                                "127.0.0.0/8", "192.168.4.0/24extra"}) {
        bool rejected = false;
        try {
            (void)make_nat_config(invalid, "1.1.1.1");
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check(rejected);
    }
    for (const auto* invalid_dns : {"bad", "0.0.0.0", "127.0.0.1", "224.0.0.1"}) {
        bool rejected = false;
        try {
            (void)make_nat_config("10.77.0.0/24", invalid_dns);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check(rejected);
    }
    return 0;
}
