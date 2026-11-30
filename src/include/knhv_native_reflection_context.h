#pragma once

#include "knhv_native_vmcs02.h"

namespace knhv {

template <typename Context>
bool ApplyNativeReflectionContext(const NativeVmcsImage& image, Context& context) {
    struct Binding { u32 field; u64 Context::*member; };
    static constexpr Binding bindings[] = {
        {kVmcsFieldGuestRip, &Context::GuestRip}, {kVmcsFieldGuestRsp, &Context::GuestRsp},
        {kVmcsFieldGuestRflags, &Context::Rflags}, {kVmcsFieldGuestCsSelector, &Context::GuestCs},
        {kVmcsFieldGuestSsSelector, &Context::GuestSs}, {kVmcsFieldGuestCr0, &Context::GuestCr0},
        {kVmcsFieldGuestCr3, &Context::GuestCr3}, {kVmcsFieldGuestCr4, &Context::GuestCr4},
        {kVmcsFieldGuestFsBase, &Context::GuestFsBase}, {kVmcsFieldGuestGsBase, &Context::GuestGsBase},
        {kVmcsFieldGuestEfer, &Context::GuestEfer}, {kVmcsFieldGuestPat, &Context::GuestPat},
        {kVmcsFieldGuestSysenterCs, &Context::GuestSysenterCs},
        {kVmcsFieldGuestSysenterEsp, &Context::GuestSysenterEsp},
        {kVmcsFieldGuestSysenterEip, &Context::GuestSysenterEip},
        {kVmcsFieldGuestDr7, &Context::GuestDr7}, {kVmcsFieldGuestDebugctl, &Context::GuestDebugctl},
    };
    u64 value = 0, scet = 0, ssp = 0, table = 0;
    for (const auto& binding : bindings) if (!image.Get(binding.field, value)) return false;
    const bool cet = image.Get(kVmcsFieldGuestSCet, scet);
    const bool has_ssp = image.Get(kVmcsFieldGuestSsp, ssp);
    const bool has_table = image.Get(kVmcsFieldGuestInterruptSspTable, table);
    if (cet != has_ssp || cet != has_table) return false;
    for (const auto& binding : bindings) {
        image.Get(binding.field, value);
        context.*binding.member = value;
    }
    context.GuestSCet = scet;
    context.GuestSsp = ssp;
    context.GuestInterruptSspTable = table;
    return true;
}

}  // namespace knhv
