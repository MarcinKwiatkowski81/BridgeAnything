#include "managed_network.h"

#include <net/if.h>
#include <unistd.h>

#include <exception>
#include <iostream>

namespace bridgeanything::app {
namespace {

std::map<std::string, Json> objects(const Json& state, const char* field, const char* key = "name") {
    std::map<std::string, Json> result;
    for (const auto& object : state.at(field)) result.emplace(object.at(key).get<std::string>(), object);
    return result;
}

std::string string(const Json& value, const char* key) { return value.at(key).get<std::string>(); }

template<class Map>
std::set<std::string> changed(const Map& active, const std::map<std::string, Json>& desired) {
    std::set<std::string> result;
    for (const auto& [name, record] : active) {
        const auto entry = desired.find(name);
        if (entry == desired.end() || entry->second != record.config) result.insert(name);
    }
    return result;
}

}  // namespace

ManagedNetwork::ManagedNetwork()
    : current_(validate_switch_config(Json{{"version", 1}})),
      table_("ba_switch_" + std::to_string(static_cast<unsigned long>(getpid()))) {
    run_nft_commands("create table inet " + table_ + "\n"
        "add chain inet " + table_ + " forward { type filter hook forward priority -20; policy accept; }\n");
    table_active_ = true;
}

ManagedNetwork::~ManagedNetwork() {
    try {
        shutdown();
    } catch (const std::exception& error) {
        std::cerr << "warning: managed switch cleanup failed; retaining protective table "
                  << table_ << ": " << error.what() << '\n';
    }
}

void ManagedNetwork::shutdown() {
    if (!table_active_) return;
    reconcile(validate_switch_config(Json{{"version", 1}}));
    run_nft_commands("delete table inet " + table_ + "\n");
    table_active_ = false;
}

void ManagedNetwork::firewall(const Json& desired, bool allow) {
    std::set<std::string> interfaces;
    for (const auto& [name, unused] : vlans_) {
        (void)unused;
        interfaces.insert(name);
    }
    for (const auto& vlan : desired.at("vlans")) interfaces.insert(string(vlan, "name"));
    std::string commands = "flush chain inet " + table_ + " forward\n";
    if (allow && desired.at("routing").get<bool>()) {
        for (const auto& policy : desired.at("policies")) {
            commands += "add rule inet " + table_ + " forward meta nfproto ipv4 iifname \"" +
                        string(policy, "from") + "\" oifname \"" + string(policy, "to") + "\" counter accept\n";
        }
    }
    for (const auto& name : interfaces) {
        commands += "add rule inet " + table_ + " forward iifname \"" + name + "\" counter drop\n";
        commands += "add rule inet " + table_ + " forward oifname \"" + name + "\" counter drop\n";
    }
    run_nft_commands(commands);
}

void ManagedNetwork::remove_vlan(const std::string& name) {
    auto& record = vlans_.at(name);
    if (record.index != 0) {
        delete_managed_link(name, record.index, false);
        record.index = 0;
    }
    if (record.self_vlan) {
        const auto bridge = string(record.config, "bridge");
        change_managed_vlan(bridge, bridges_.at(bridge).index,
                            record.config.at("id").get<std::uint16_t>(), false, true, false);
        record.self_vlan = false;
    }
    vlans_.erase(name);
}

void ManagedNetwork::remove_port(const std::string& name) {
    const auto& record = ports_.at(name);
    if (record.attached) {
        const auto bridge = string(record.config, "bridge");
        change_managed_master(name, record.index, bridges_.at(bridge).index, 0);
    }
    ports_.erase(name);
}

void ManagedNetwork::route(const Json& config, bool add) {
    const auto interface = string(config, "interface");
    const auto destination = switch_prefix(string(config, "destination"), true);
    std::optional<std::uint32_t> gateway;
    if (config.contains("gateway")) gateway = parse_ipv4_address(string(config, "gateway"));
    change_managed_route(interface, vlans_.at(interface).index, destination.address,
                         destination.prefix, gateway, add);
}

void ManagedNetwork::reconcile(const Json& desired) {
    const auto bridges = objects(desired, "bridges"), taps = objects(desired, "taps"),
               vlans = objects(desired, "vlans"), ports = objects(desired, "ports", "interface"),
               routes = objects(desired, "routes", "destination");
    const auto old_bridges = changed(bridges_, bridges), old_taps = changed(taps_, taps);
    auto old_vlans = changed(vlans_, vlans);
    for (const auto& [name, record] : vlans_) {
        if (record.index == 0 || old_bridges.contains(string(record.config, "bridge"))) old_vlans.insert(name);
    }
    firewall(desired, false);
    for (auto it = routes_.begin(); it != routes_.end();) {
        const auto next = routes.find(it->first);
        if (next == routes.end() || next->second != it->second ||
            old_vlans.contains(string(it->second, "interface"))) {
            route(it->second, false);
            it = routes_.erase(it);
        } else ++it;
    }
    std::vector<std::string> remove_ports;
    for (const auto& [name, record] : ports_) {
        const auto next = ports.find(name);
        if (!record.attached || next == ports.end() || next->second != record.config ||
            old_bridges.contains(string(record.config, "bridge")) || old_taps.contains(name)) {
            remove_ports.push_back(name);
        }
    }
    for (const auto& name : remove_ports) remove_port(name);
    for (const auto& name : old_vlans) remove_vlan(name);
    for (const auto& name : old_taps) {
        const auto index = taps_.at(name).index;
        if (index != 0) delete_managed_link(name, index, false);
        taps_.erase(name);
    }
    for (const auto& name : old_bridges) {
        const auto index = bridges_.at(name).index;
        if (index != 0) delete_managed_link(name, index, true);
        bridges_.erase(name);
    }
    for (const auto& [name, config] : bridges) {
        if (bridges_.contains(name)) continue;
        auto& record = bridges_.try_emplace(name, Link{config}).first->second;
        record.index = create_managed_bridge(name, config.at("stp").get<bool>());
    }
    for (const auto& [name, config] : taps) {
        if (taps_.contains(name)) continue;
        auto& record = taps_.try_emplace(name, Link{config}).first->second;
        std::optional<uid_t> owner;
        if (config.contains("owner_uid")) owner = config.at("owner_uid").get<uid_t>();
        record.index = static_cast<unsigned int>(create_persistent_tap(name, owner));
    }
    for (const auto& [name, config] : vlans) {
        if (vlans_.contains(name)) continue;
        auto& record = vlans_.try_emplace(name, Link{config}).first->second;
        const auto bridge = string(config, "bridge");
        const auto parent = bridges_.at(bridge).index;
        const auto id = config.at("id").get<std::uint16_t>();
        change_managed_vlan(bridge, parent, id, false, true, true);
        record.self_vlan = true;
        record.index = create_managed_vlan(name, parent, id);
        if (config.contains("address")) {
            const auto prefix = switch_prefix(string(config, "address"), false);
            change_managed_address(name, record.index, prefix.address, prefix.prefix, true);
        }
    }
    for (const auto& [name, config] : ports) {
        if (ports_.contains(name)) continue;
        auto& record = ports_.try_emplace(name, Port{config, 0, false, {}}).first->second;
        record.index = if_nametoindex(name.c_str());
        if (record.index == 0) throw std::runtime_error("port interface not found: " + name);
        const auto bridge = string(config, "bridge");
        change_managed_master(name, record.index, 0, bridges_.at(bridge).index);
        record.attached = true;
        const auto pvid = config.at("pvid").get<std::uint16_t>();
        if (pvid != 0) {
            change_managed_vlan(name, record.index, pvid, true, false, true);
            record.memberships.insert(pvid);
        }
        for (const auto& tag : config.at("tagged_vlans")) {
            const auto id = tag.get<std::uint16_t>();
            change_managed_vlan(name, record.index, id, false, false, true);
            record.memberships.insert(id);
        }
    }
    for (const auto& [name, config] : routes) {
        if (routes_.contains(name)) continue;
        const auto entry = routes_.emplace(name, config).first;
        try { route(config, true); }
        catch (...) { routes_.erase(entry); throw; }
    }
    if (desired.at("routing").get<bool>()) {
        if (!forwarding_) forwarding_ = std::make_shared<ForwardingState>();
    } else forwarding_.reset();
    firewall(desired, true);
}

void ManagedNetwork::apply(const Json& desired) {
    const auto previous = current_;
    try {
        reconcile(desired);
        current_ = desired;
    } catch (const std::exception& error) {
        const std::string original = error.what();
        try {
            reconcile(previous);
        } catch (const std::exception& rollback) {
            throw SwitchFatalError("managed update failed: " + original +
                                   "; rollback failed: " + rollback.what());
        }
        throw std::runtime_error("managed update rejected and rolled back: " + original);
    }
}

}  // namespace bridgeanything::app
