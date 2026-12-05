#include "bridge_manager.h"
#include "daemon_process.h"
#include "options.h"

#include <exception>
#include <iostream>
#include <utility>

int main(int argc, char** argv) {
    try {
        auto options = bridgeanything::app::parse_options(argc, argv);
        if (options.daemon) return bridgeanything::app::run_daemon(std::move(options));
        bridgeanything::app::run_bridges(std::move(options));
    } catch (const std::exception& error) {
        std::cerr << "bridgeanything: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
