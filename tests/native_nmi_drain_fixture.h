#pragma once

#include "knhv_native_nmi_window.h"

struct NativeNmiDrainFixture {
    using u32 = knhv::u32;
    using u64 = knhv::u64;
    knhv::NativeRootNmiControl& capture;
    knhv::NativeNmiDelivery& delivery;
    knhv::NativeNmiBinding binding;
    u64 entry = 0, vectoring = 0, blocking = 0, primary = 0;
    bool Identity() const { return true; }
    u64 Pending() const { return capture.pending; }
    u64 Claim() { const u64 old = capture.pending; capture.pending = 0; return old; }
    bool Read(u32 field, u64& value) const {
        switch (field) {
        case knhv::kVmcsFieldPinControls: value = knhv::kNativeRootNmiPins; break;
        case knhv::kVmcsFieldPrimaryControls: value = primary; break;
        case knhv::kVmcsFieldVmentryIntrInfo: value = entry; break;
        case knhv::kVmcsFieldVmExitIdtVectoringInfo: value = vectoring; break;
        case knhv::kVmcsFieldGuestInterruptibilityInfo: value = blocking; break;
        case knhv::kVmcsFieldVmExitIntrInfo:
        case knhv::kVmcsFieldGuestActivityState:
        case knhv::kVmcsFieldGuestPendingDebugExceptions: value = 0; break;
        default: return false;
        }
        return true;
    }
    bool Write(u32 field, u64 value) {
        if (field == knhv::kVmcsFieldVmentryIntrInfo) entry = value;
        else if (field == knhv::kVmcsFieldGuestInterruptibilityInfo) blocking = value;
        else if (field == knhv::kVmcsFieldPrimaryControls) primary = value;
        else return false;
        return true;
    }
    bool Seal() {
        return knhv::SealNativeNmiWindowCapabilities(delivery, binding,
            static_cast<u64>(knhv::kNativeRootNmiPins) << 32,
            static_cast<u64>(knhv::kNativeRootNmiWindow) << 32);
    }
    knhv::NativeNmiDeliveryResult Prepare() {
        return knhv::PrepareNativeNmiWindow(*this, delivery, binding);
    }
    knhv::NativeNmiDeliveryResult Exit() {
        // hardware consumes the entry event before the next CPUID exit
        entry = 0;
        const auto result = knhv::ObserveNativeNmiDelivery(*this, delivery, binding, 10);
        if (result != knhv::NativeNmiDeliveryResult::Failed) (void)Prepare();
        return result;
    }
};
