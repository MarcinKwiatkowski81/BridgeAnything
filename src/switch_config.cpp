#include "switch_config.h"
#include "linux_network.h"
#include "nat_config.h"

#include <yaml-cpp/yaml.h>

#include <fcntl.h>
#include <net/if.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <set>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace bridgeanything::app {
namespace {

void fields(const Json& value, std::initializer_list<std::string_view> allowed) {
    if (!value.is_object()) throw std::invalid_argument("expected an object");
    for (const auto& [key, unused] : value.items()) {
        (void)unused;
        if (std::find(allowed.begin(), allowed.end(), key) == allowed.end()) {
            throw std::invalid_argument("unknown field: " + key);
        }
    }
}

std::string text(const Json& value, const char* key) {
    if (!value.contains(key) || !value.at(key).is_string()) {
        throw std::invalid_argument(std::string("expected string: ") + key);
    }
    const auto result = value.at(key).get<std::string>();
    if (result.empty() || result.find('\0') != std::string::npos) {
        throw std::invalid_argument(std::string("invalid string: ") + key);
    }
    return result;
}

std::string name(const Json& value, const char* key) {
    const auto result = text(value, key);
    if (result.size() >= IFNAMSIZ || result == "." || result == ".." ||
        !std::all_of(result.begin(), result.end(), [](char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                   (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
        })) throw std::invalid_argument("invalid interface name: " + result);
    return result;
}

std::uint64_t number(const Json& value, const char* key, std::uint64_t maximum,
                     std::uint64_t minimum = 0) {
    if (!value.contains(key) || !value.at(key).is_number_integer() ||
        (value.at(key).is_number_integer() && !value.at(key).is_number_unsigned() &&
         value.at(key).get<std::int64_t>() < 0)) {
        throw std::invalid_argument(std::string("expected nonnegative integer: ") + key);
    }
    const auto result = value.at(key).get<std::uint64_t>();
    if (result < minimum || result > maximum) {
        throw std::invalid_argument(std::string("integer outside allowed range: ") + key);
    }
    return result;
}

Json yaml_json(const YAML::Node& node, std::size_t& budget, std::size_t& bytes, unsigned int depth = 0) {
    if (budget == 0) throw std::invalid_argument("YAML expansion exceeds node limit");
    --budget;
    if (depth > 16) throw std::invalid_argument("YAML nesting exceeds 16 levels");
    if (node.IsNull()) return nullptr;
    if (node.IsSequence()) {
        if (node.size() > 4096) throw std::invalid_argument("YAML sequence is too large");
        Json result = Json::array();
        for (const auto& item : node) result.push_back(yaml_json(item, budget, bytes, depth + 1));
        return result;
    }
    if (node.IsMap()) {
        Json result = Json::object();
        for (const auto& item : node) {
            if (!item.first.IsScalar()) throw std::invalid_argument("YAML keys must be strings");
            const auto key = item.first.Scalar();
            if (key.size() > bytes) throw std::invalid_argument("YAML expansion exceeds byte limit");
            bytes -= key.size();
            if (result.contains(key)) throw std::invalid_argument("duplicate YAML key: " + key);
            result[key] = yaml_json(item.second, budget, bytes, depth + 1);
        }
        return result;
    }
    if (!node.IsScalar()) throw std::invalid_argument("unsupported YAML node");
    const auto scalar = node.Scalar();
    if (scalar.size() > bytes) throw std::invalid_argument("YAML expansion exceeds byte limit");
    bytes -= scalar.size();
    if (node.Tag() == "!" || node.Tag() == "tag:yaml.org,2002:str") return scalar;
    if (node.Tag() != "?" && !node.Tag().empty()) {
        throw std::invalid_argument("explicit YAML tags are unsupported");
    }
    if (scalar == "true") return true;
    if (scalar == "false") return false;
    std::int64_t integer{};
    const auto parsed = std::from_chars(scalar.data(), scalar.data() + scalar.size(), integer);
    if (parsed.ec == std::errc{} && parsed.ptr == scalar.data() + scalar.size()) return integer;
    return scalar;
}

YAML::Node json_yaml(const Json& value) {
    if (value.is_object()) {
        YAML::Node result(YAML::NodeType::Map);
        for (const auto& [key, item] : value.items()) result[key] = json_yaml(item);
        return result;
    }
    if (value.is_array()) {
        YAML::Node result(YAML::NodeType::Sequence);
        for (const auto& item : value) result.push_back(json_yaml(item));
        return result;
    }
    if (value.is_string()) {
        YAML::Node result(value.get<std::string>());
        result.SetTag("tag:yaml.org,2002:str");
        return result;
    }
    if (value.is_boolean()) return YAML::Node(value.get<bool>());
    return YAML::Node(value.get<std::uint64_t>());
}

}  // namespace

Ipv4Prefix switch_prefix(const std::string& value, bool network) {
    const auto slash = value.find('/');
    if (slash == std::string::npos) throw std::invalid_argument("expected IPv4 CIDR: " + value);
    unsigned int prefix{};
    const auto parsed = std::from_chars(value.data() + slash + 1,
                                        value.data() + value.size(), prefix);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || prefix > 32) {
        throw std::invalid_argument("invalid IPv4 prefix: " + value);
    }
    const auto address = parse_ipv4_address(value.substr(0, slash));
    const auto mask = prefix == 0 ? 0U : 0xffffffffU << (32U - prefix);
    if (network) {
        if ((address & mask) != address) throw std::invalid_argument("route has host bits: " + value);
    } else if (prefix == 0 || address < 0x01000000U || (address >> 24U) == 127 ||
               address >= 0xe0000000U ||
               (prefix < 31 && (address == (address & mask) ||
                                address == ((address & mask) | ~mask)))) {
        throw std::invalid_argument("invalid unicast gateway address: " + value);
    }
    return {address, mask, prefix};
}

Json validate_switch_config(Json value) {
    fields(value, {"version", "revision", "bridges", "taps", "ports", "vlans",
                   "routes", "routing", "policies"});
    if (number(value, "version", 1, 1) != 1) throw std::invalid_argument("unsupported version");
    if (!value.contains("revision")) value["revision"] = 0;
    number(value, "revision", 0x7fffffffffffffffULL);
    if (!value.contains("routing")) value["routing"] = false;
    if (!value["routing"].is_boolean()) throw std::invalid_argument("routing must be boolean");
    for (const auto* key : {"bridges", "taps", "ports", "vlans", "routes", "policies"}) {
        if (!value.contains(key)) value[key] = Json::array();
        if (!value[key].is_array() || value[key].size() > 256) {
            throw std::invalid_argument(std::string(key) + " must be an array of at most 256 objects");
        }
    }
    std::set<std::string> owned, bridges, vlans, ports;
    std::set<std::pair<std::string, std::uint64_t>> vlan_ids;
    std::vector<Ipv4Prefix> subnets;
    for (auto& bridge : value["bridges"]) {
        fields(bridge, {"name", "stp"});
        const auto interface = name(bridge, "name");
        if (!owned.insert(interface).second) throw std::invalid_argument("duplicate interface: " + interface);
        bridges.insert(interface);
        if (!bridge.contains("stp")) bridge["stp"] = true;
        if (!bridge["stp"].is_boolean()) throw std::invalid_argument("stp must be boolean");
    }
    for (const auto& tap : value["taps"]) {
        fields(tap, {"name", "owner_uid"});
        const auto interface = name(tap, "name");
        if (!owned.insert(interface).second) throw std::invalid_argument("duplicate interface: " + interface);
        if (tap.contains("owner_uid")) number(tap, "owner_uid", 0xfffffffeU);
    }
    for (auto& vlan : value["vlans"]) {
        fields(vlan, {"name", "bridge", "id", "address"});
        const auto interface = name(vlan, "name");
        const auto bridge = name(vlan, "bridge");
        const auto id = number(vlan, "id", 4094, 1);
        if (!bridges.contains(bridge)) throw std::invalid_argument("unknown VLAN bridge: " + bridge);
        if (!owned.insert(interface).second || !vlan_ids.emplace(bridge, id).second) {
            throw std::invalid_argument("duplicate VLAN interface or bridge/VLAN ID");
        }
        vlans.insert(interface);
        if (vlan.contains("address")) {
            const auto subnet = switch_prefix(text(vlan, "address"), false);
            vlan["address"] = format_ipv4_address(subnet.address) + "/" + std::to_string(subnet.prefix);
            for (const auto& previous : subnets) {
                if ((subnet.address & previous.mask) == (previous.address & previous.mask) ||
                    (previous.address & subnet.mask) == (subnet.address & subnet.mask)) {
                    throw std::invalid_argument("VLAN gateway subnets must not overlap");
                }
            }
            subnets.push_back(subnet);
        }
    }
    for (auto& port : value["ports"]) {
        fields(port, {"interface", "bridge", "pvid", "tagged_vlans"});
        const auto interface = name(port, "interface");
        const auto bridge = name(port, "bridge");
        if (!bridges.contains(bridge) || bridges.contains(interface) || vlans.contains(interface)) {
            throw std::invalid_argument("port must attach a TAP or external interface to an owned bridge");
        }
        if (interface == "lo" || !ports.insert(interface).second) {
            throw std::invalid_argument("invalid or duplicate port: " + interface);
        }
        if (!port.contains("pvid")) port["pvid"] = 0;
        const auto pvid = number(port, "pvid", 4094);
        if (!port.contains("tagged_vlans")) port["tagged_vlans"] = Json::array();
        if (!port["tagged_vlans"].is_array() || port["tagged_vlans"].size() > 128) {
            throw std::invalid_argument("tagged_vlans must be an array of at most 128 VLAN IDs");
        }
        std::set<std::uint64_t> ids;
        if (pvid != 0) ids.insert(pvid);
        for (const auto& id : port["tagged_vlans"]) {
            const auto parsed = number(Json{{"id", id}}, "id", 4094, 1);
            if (!ids.insert(parsed).second) throw std::invalid_argument("duplicate/native tagged VLAN ID");
        }
        if (ids.empty()) throw std::invalid_argument("port requires a PVID or tagged VLANs");
        std::sort(port["tagged_vlans"].begin(), port["tagged_vlans"].end());
    }
    std::set<std::string> destinations;
    for (auto& route : value["routes"]) {
        fields(route, {"destination", "interface", "gateway"});
        const auto destination = switch_prefix(text(route, "destination"), true);
        route["destination"] = format_ipv4_address(destination.address) + "/" + std::to_string(destination.prefix);
        const auto interface = name(route, "interface");
        if (!vlans.contains(interface)) throw std::invalid_argument("route interface must be an owned VLAN");
        if (!destinations.insert(text(route, "destination")).second) {
            throw std::invalid_argument("duplicate route destination");
        }
        if (route.contains("gateway")) {
            const auto gateway = parse_ipv4_address(text(route, "gateway"));
            bool reachable = false;
            for (const auto& vlan : value["vlans"]) {
                if (vlan["name"] != interface || !vlan.contains("address")) continue;
                const auto subnet = switch_prefix(vlan["address"], false);
                reachable = (gateway & subnet.mask) == (subnet.address & subnet.mask) &&
                            gateway != subnet.address &&
                            (subnet.prefix >= 31 ||
                             (gateway != (subnet.address & subnet.mask) &&
                              gateway != ((subnet.address & subnet.mask) | ~subnet.mask)));
            }
            if (!reachable) throw std::invalid_argument("route gateway must be on-link to its VLAN");
        }
    }
    std::set<std::pair<std::string, std::string>> policies;
    for (const auto& policy : value["policies"]) {
        fields(policy, {"from", "to"});
        const auto from = name(policy, "from"), to = name(policy, "to");
        if (!vlans.contains(from) || !vlans.contains(to) || from == to ||
            !policies.emplace(from, to).second) throw std::invalid_argument("invalid or duplicate routing policy");
    }
    if (!value["routing"].get<bool>() && !value["policies"].empty()) {
        throw std::invalid_argument("routing policies require routing=true");
    }
    for (const auto* key : {"bridges", "taps", "ports", "vlans", "routes", "policies"}) {
        const char* sort_key = std::string_view(key) == "ports" ? "interface" :
                               std::string_view(key) == "routes" ? "destination" :
                               std::string_view(key) == "policies" ? "from" : "name";
        std::sort(value[key].begin(), value[key].end(), [sort_key](const Json& a, const Json& b) {
            return a.at(sort_key) == b.at(sort_key) ? a.dump() < b.dump() : a.at(sort_key) < b.at(sort_key);
        });
    }
    return value;
}

Json load_switch_config(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) throw_errno("open managed configuration " + path);
    struct CloseFile {
        int fd;
        ~CloseFile() { close(fd); }
    } file{fd};
    struct stat status{};
    if (fstat(fd, &status) < 0) throw_errno("inspect managed configuration");
    if (!S_ISREG(status.st_mode)) throw std::runtime_error("managed configuration must be a regular file, not a symlink");
    std::string contents;
    std::array<char, 4096> buffer{};
    while (true) {
        const auto count = read(fd, buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR) continue;
            throw_errno("read managed configuration");
        }
        if (count == 0) break;
        contents.append(buffer.data(), static_cast<std::size_t>(count));
        if (contents.size() > max_switch_document) throw std::invalid_argument("managed configuration exceeds 256 KiB");
    }
    const auto documents = YAML::LoadAll(contents);
    if (documents.size() != 1) throw std::invalid_argument("expected exactly one YAML document");
    std::size_t budget = 65536;
    std::size_t bytes = 4 * max_switch_document;
    return validate_switch_config(yaml_json(documents.front(), budget, bytes));
}

std::string serialize_switch_config(const Json& value) {
    YAML::Emitter emitter;
    emitter << json_yaml(value);
    if (!emitter.good()) throw std::runtime_error("failed serializing managed configuration");
    const std::string contents = std::string(emitter.c_str()) + "\n";
    if (contents.size() > max_switch_document) throw std::invalid_argument("managed configuration exceeds 256 KiB");
    return contents;
}

void save_switch_config(const std::string& path, const Json& value) {
    const auto contents = serialize_switch_config(value);
    struct stat original{};
    if (lstat(path.c_str(), &original) < 0) throw_errno("inspect managed configuration");
    if (!S_ISREG(original.st_mode)) throw std::runtime_error("managed configuration must be a regular file, not a symlink");
    std::string temporary = path + ".tmp.XXXXXX";
    const int fd = mkstemp(temporary.data());
    if (fd < 0) throw_errno("create managed configuration temporary file");
    int directory_fd = -1;
    bool replaced = false;
    try {
        if (fchown(fd, original.st_uid, original.st_gid) < 0) throw_errno("preserve managed configuration ownership");
        if (fchmod(fd, 0600) < 0) throw_errno("protect managed configuration");
        std::size_t offset = 0;
        while (offset < contents.size()) {
            const auto written = write(fd, contents.data() + offset, contents.size() - offset);
            if (written < 0) {
                if (errno == EINTR) continue;
                throw_errno("write managed configuration");
            }
            if (written == 0) throw std::runtime_error("short managed configuration write");
            offset += static_cast<std::size_t>(written);
        }
        if (fsync(fd) < 0) throw_errno("sync managed configuration");
        directory_fd = open(std::filesystem::path(path).parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directory_fd < 0) throw_errno("open managed configuration directory");
        if (rename(temporary.c_str(), path.c_str()) < 0) throw_errno("replace managed configuration");
        replaced = true;
        if (fsync(directory_fd) < 0) throw_errno("sync managed configuration directory");
    } catch (const std::exception& error) {
        close(fd);
        if (directory_fd >= 0) close(directory_fd);
        unlink(temporary.c_str());
        throw SwitchPersistenceError(error.what(), replaced);
    }
    close(fd);
    close(directory_fd);
}

}  // namespace bridgeanything::app
