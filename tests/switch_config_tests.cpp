#include "switch_config.h"

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <iostream>

using namespace bridgeanything::app;

namespace {

void require(bool condition) {
    if (!condition) throw std::runtime_error("configuration test assertion failed");
}

template<class Action>
void rejected(Action action) {
    try { action(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error("invalid configuration accepted");
}

Json example() {
    return Json{{"version", 1}, {"routing", true},
        {"bridges", Json::array({Json{{"name", "sw0"}}})},
        {"taps", Json::array({Json{{"name", "tap0"}}})},
        {"ports", Json::array({Json{{"interface", "tap0"}, {"bridge", "sw0"}, {"pvid", 10}}})},
        {"vlans", Json::array({
            Json{{"name", "v10"}, {"bridge", "sw0"}, {"id", 10}, {"address", "10.0.0.0/31"}},
            Json{{"name", "v20"}, {"bridge", "sw0"}, {"id", 20}, {"address", "10.0.1.1/24"}}})},
        {"routes", Json::array({Json{{"destination", "203.0.113.0/024"},
                                     {"interface", "v10"}, {"gateway", "10.0.0.1"}}})},
        {"policies", Json::array({Json{{"from", "v10"}, {"to", "v20"}}})}};
}

struct Temporary {
    std::string directory, path;
    Temporary() {
        char pattern[] = "/tmp/ba-config-test-XXXXXX";
        const auto result = mkdtemp(pattern);
        if (!result) throw std::runtime_error("cannot create temporary test directory");
        directory = result;
        path = directory + "/switch.yaml";
    }
    ~Temporary() {
        unlink(path.c_str());
        rmdir(directory.c_str());
    }
    void write(const std::string& contents) const {
        std::ofstream output(path);
        output << contents;
        if (!output) throw std::runtime_error("cannot write test configuration");
    }
};

void run() {
    const auto normalized = validate_switch_config(example());
    require(normalized["routes"][0]["destination"] == "203.0.113.0/24");
    require(normalized["bridges"][0]["stp"] == true);
    Temporary file;
    file.write("version: 1\n");
    save_switch_config(file.path, normalized);
    require(load_switch_config(file.path) == normalized);
    require((std::filesystem::status(file.path).permissions() & std::filesystem::perms::group_all) ==
            std::filesystem::perms::none);
    auto invalid = example();
    invalid["vlans"][1]["address"] = "10.0.0.1/24";
    rejected([&] { validate_switch_config(invalid); });
    invalid = example();
    invalid["routes"].push_back(invalid["routes"][0]);
    invalid["routes"][1]["destination"] = "203.0.113.0/24";
    rejected([&] { validate_switch_config(invalid); });
    invalid = example();
    invalid["ports"][0]["tagged_vlans"] = Json::array({10});
    rejected([&] { validate_switch_config(invalid); });
    invalid = example();
    invalid["routing"] = false;
    rejected([&] { validate_switch_config(invalid); });
    invalid = example();
    invalid["taps"][0]["name"] = "bad\"name";
    rejected([&] { validate_switch_config(invalid); });
    for (const auto& contents : {
        "version: 1\nversion: 1\n", "version: 1\nunknown: false\n", "version: \"1\"\n",
        "version: 1\n---\nversion: 1\n", "version: 1\nrouting: !!bool true\n"}) {
        file.write(contents);
        rejected([&] { load_switch_config(file.path); });
    }
    std::string aliases = "version: 1\nbridges: &a [" + std::string(4096, 'x') + "]\n";
    for (unsigned int i = 0; i < 5; ++i) {
        aliases += "a" + std::to_string(i) + ": &a" + std::to_string(i) + " [";
        for (unsigned int j = 0; j < 16; ++j) {
            if (j != 0) aliases += ", ";
            aliases += i == 0 ? "*a" : "*a" + std::to_string(i - 1);
        }
        aliases += "]\n";
    }
    file.write(aliases);
    rejected([&] { load_switch_config(file.path); });
    file.write(std::string(max_switch_document + 1, '#'));
    rejected([&] { load_switch_config(file.path); });
}

}  // namespace

int main() {
    try { run(); }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
    return 0;
}
