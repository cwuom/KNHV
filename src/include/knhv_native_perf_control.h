#pragma once

#include "knhv_native_vmcs02.h"

namespace knhv {

template <typename Ops>
bool RefreshNativePerfControl(Ops& ops, bool active, u64 vmcs01) {
    if (!active) return true;
    u64 current = 0, exit = 0, value = 0;
    return ops.ReadCurrent(current) && current == vmcs01 &&
        ops.ReadField(kVmcsFieldExitControls, exit) && (exit & (1U << 12)) == 0 &&
        ops.ReadMsr(0x38F, value) && ops.WriteField(kVmcsFieldGuestPerfGlobalCtrl, value);
}

}  // namespace knhv
