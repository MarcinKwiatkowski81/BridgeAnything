#pragma once

#include "options.h"

#include <functional>

namespace bridgeanything::app {

void run_bridges(ProgramOptions options, const std::function<void()>& on_ready = {});

}  // namespace bridgeanything::app
