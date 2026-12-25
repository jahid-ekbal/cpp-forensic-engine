#pragma once

#include "core/common/types.hpp"

namespace regix {

class ForensicEngine {
public:
    ForensicEngine() = default;

    // Runs all enabled forensic modules synchronously on the caller's thread (call from worker thread in GUI).
    ScanReport run(const ScanConfig& config, const ScanCallbacks& callbacks = {});
};

} // namespace regix
