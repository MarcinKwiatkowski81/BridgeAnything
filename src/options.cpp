#include "options.h"

#include <net/if.h>

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

namespace bridgeanything::app {

namespace {

bool valid_ifname(const std::string& name) {
    if (name.empty() || name.size() >= IFNAMSIZ) {
        return false;
    }
    return std::all_of(name.begin(), name.end(), [](unsigned char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
    });
}

void print_usage(const char* program) {
    std::cout
        << "Usage: " << program << " [--daemon] [--config FILE] [--section NAME] [--mode wifi-l2|ethernet|nat|routed]"
        << " [--uplink IFACE] [--tap IFACE ...] [--bridge BRIDGE] [--tap-owner UID]\n"
        << "  --config   Load settings from a config file (CLI options override it)\n"
        << "  --daemon   Run in the background, log to syslog, and print the daemon PID\n"
        << "  --managed-config FILE.yaml  Managed VLAN switch/router (exclusive with legacy options)\n"
        << "  --api-socket PATH           Local REST/JSON socket (default: /run/bridgeanything.sock)\n"
        << "  SIGUSR1    Reload configuration: restart legacy bridges or reconcile managed state\n"
        << "  --section  Apply CLI overrides to a named bridge section; all sections run\n"
        << "  wifi-l2    MAC/IPv4 translation for a Wi-Fi client interface\n"
        << "  ethernet   Transparent Ethernet frame switching\n"
        << "  nat        IPv4 DHCP + kernel routing/NAT over an uplink\n"
        << "  routed     IPv4 routing without NAT; upstream return route required\n"
        << "  --bridge   Add one daemon TAP port to an existing Linux bridge\n"
        << "  --host-connectivity on|off  Manage host access to Wi-Fi bridge guests (default: off)\n"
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
    std::optional<std::string> host_connectivity;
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
    else if (key == "host-connectivity") target = &options.host_connectivity;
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
    if (cli.host_connectivity) raw.host_connectivity = std::move(cli.host_connectivity);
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
    if (raw.host_connectivity) {
        if (*raw.host_connectivity == "on") options.host_connectivity = true;
        else if (*raw.host_connectivity != "off") {
            throw std::runtime_error("--host-connectivity must be on or off");
        }
        if (options.host_connectivity && (options.mode != Mode::wifi_l2 || !options.bridge)) {
            throw std::runtime_error("--host-connectivity requires wifi-l2 and --bridge");
        }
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

std::vector<Options> make_bridge_options(ConfigFile config, RawOptions cli,
    const std::optional<std::string>& selected_section, bool has_overrides) {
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

}  // namespace

ProgramOptions parse_options(int argc, char** argv) {
    ProgramOptions program;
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
        } else if (arg == "--daemon") {
            if (program.daemon) throw std::runtime_error("--daemon may only be specified once");
            program.daemon = true;
        } else if (arg == "--config") {
            if (config_path) throw std::runtime_error("--config may only be specified once");
            config_path = std::filesystem::absolute(value()).string();
        } else if (arg == "--managed-config" || arg == "--api-socket") {
            auto& target = arg == "--managed-config" ? program.managed_config : program.api_socket;
            if (target) throw std::runtime_error(arg + " may only be specified once");
            const auto path = value();
            if (path.empty()) throw std::runtime_error("empty path after " + arg);
            target = std::filesystem::absolute(path).lexically_normal().string();
        } else if (arg == "--section") {
            if (selected_section) throw std::runtime_error("--section may only be specified once");
            selected_section = value();
        } else if (arg == "--mode" || arg == "--uplink" || arg == "--bridge" ||
                   arg == "--tap" || arg == "--nat-network" || arg == "--nat-dns" ||
                   arg == "--routed-network" || arg == "--routed-dns" ||
                   arg == "--routed-dhcp" || arg == "--host-connectivity" ||
                   arg == "--tap-owner") {
            set_raw_option(cli, std::string_view(arg).substr(2), value(), false);
            has_overrides = true;
        } else {
            throw std::runtime_error("unknown option: " + arg);
        }
    }
    if (program.managed_config) {
        if (config_path || selected_section || has_overrides) {
            throw std::runtime_error("--managed-config cannot be combined with legacy bridge options");
        }
        if (!program.api_socket) program.api_socket = "/run/bridgeanything.sock";
        if (program.managed_config == program.api_socket) {
            throw std::runtime_error("configuration and API socket paths must differ");
        }
        return program;
    }
    if (program.api_socket) throw std::runtime_error("--api-socket requires --managed-config");
    program.reload = [config_path, selected_section, cli, has_overrides]() {
        return make_bridge_options(config_path ? read_config(*config_path) : ConfigFile{},
                                    cli, selected_section, has_overrides);
    };
    program.bridges = program.reload();
    return program;
}

}  // namespace bridgeanything::app
