#pragma once

#include "knhv_nested.h"

namespace knhv {

enum class NativeMsrListKind : u32 { EntryLoad, ExitStore, ExitLoad };
constexpr u32 kNativeMsrListKinds = 3;

enum class NativeMsrListsStatus : u32 {
    InvalidInput, Success, SourceReadFailed, InvalidControl,
    CapabilitiesUnavailable, CapacityExceeded
};

struct NativeMsrListRange {
    u64 address = 0;
    u32 count = 0;
};

struct NativeMsrListsPlan {
    NativeMsrListRange ranges[kNativeMsrListKinds]{};
    u32 max_entries = 0;
    u32 failure_field = ~u32{0};
    NativeMsrListsStatus status = NativeMsrListsStatus::InvalidInput;
};

struct NativeMsrListsInput {
    void* context = nullptr;
    bool (*read12)(void*, u32, u64&) = nullptr;
    u32 physical_address_bits = 0;
    u64 vmx_basic = 0;
    u64 vmx_misc = 0;
    bool vmx_misc_known = false;
};

// this validates control fields only; table contents are read at their transfer phase
NativeMsrListsStatus ValidateNativeMsrLists(const NativeMsrListsInput& input, NativeMsrListsPlan& plan);

}  // namespace knhv
