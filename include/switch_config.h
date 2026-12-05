#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <stdexcept>

namespace bridgeanything::app {

class SwitchPersistenceError : public std::runtime_error {
public:
    SwitchPersistenceError(const std::string& message, bool was_replaced)
        : std::runtime_error(message), replaced(was_replaced) {}
    bool replaced;
};

using Json = nlohmann::json;
inline constexpr std::size_t max_switch_document = 262144;

struct Ipv4Prefix {
    std::uint32_t address;
    std::uint32_t mask;
    unsigned int prefix;
};

Ipv4Prefix switch_prefix(const std::string& value, bool network);
Json validate_switch_config(Json value);
Json load_switch_config(const std::string& path);
std::string serialize_switch_config(const Json& value);
void save_switch_config(const std::string& path, const Json& value);

}  // namespace bridgeanything::app
