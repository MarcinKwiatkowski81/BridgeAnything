#pragma once

#include "options.h"

namespace bridgeanything::app {

void run_managed_switch(const ProgramOptions& options, const std::function<void()>& on_ready);

}  // namespace bridgeanything::app
