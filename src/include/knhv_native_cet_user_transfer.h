#pragma once

#include "knhv_cet_user_state.h"
#include "knhv_native_msr_host_runtime.h"

namespace knhv {
inline bool ApplyNativeCetUserHostImage(const CetUserImageSource& source, void* image,
    const NativeMsrHostRuntime& runtime, const NativeMsrLiveIdentity& expected) {
    constexpr u32 user_fields = (1U << 10) | (1U << 11);
    if (!IsNativeMsrHostRuntimeSealed(runtime, expected)) return false;
    if (((runtime.known | runtime.written) & user_fields) == 0) return true;
    CetUserState state{};
    if (!ReadPrivateCetUserState(source, image, state)) return false;
    if ((runtime.known & (1U << 10)) != 0) state.control = runtime.values[10];
    if ((runtime.known & (1U << 11)) != 0) state.pl3_ssp = runtime.values[11];
    return WritePrivateCetUserState(source, image, state);
}
}  // namespace knhv
