#pragma once

#include "linux_network.h"
#include "switch_config.h"

#include <map>
#include <set>
#include <stdexcept>

namespace bridgeanything::app {

class SwitchFatalError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class ManagedNetwork {
public:
    ManagedNetwork();
    ~ManagedNetwork();
    ManagedNetwork(const ManagedNetwork&) = delete;
    ManagedNetwork& operator=(const ManagedNetwork&) = delete;
    void apply(const Json& desired);
    void shutdown();

private:
    struct Link {
        Json config;
        unsigned int index{};
        bool self_vlan{};
    };
    struct Port {
        Json config;
        unsigned int index{};
        bool attached{};
        std::set<std::uint16_t> memberships;
    };
    void reconcile(const Json& desired);
    void firewall(const Json& desired, bool allow);
    void remove_vlan(const std::string& name);
    void remove_port(const std::string& name);
    void route(const Json& config, bool add);
    Json current_;
    std::string table_;
    bool table_active_{false};
    std::map<std::string, Link> bridges_, taps_, vlans_;
    std::map<std::string, Port> ports_;
    std::map<std::string, Json> routes_;
    std::shared_ptr<ForwardingState> forwarding_;
};

}  // namespace bridgeanything::app
