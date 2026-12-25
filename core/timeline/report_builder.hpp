#pragma once

#include "core/common/types.hpp"

namespace regix::report {

void FinalizeReport(ScanReport& report, const ScanConfig& config, std::uint64_t totalDurationMs, bool cancelled);

} // namespace regix::report
