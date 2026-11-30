#pragma once

#include "knhv_native_source_paging.h"
#include "knhv_native_launch_stack.h"

namespace knhv {
constexpr u32 kNativeLaunchSourceTableCapacity = 32;
constexpr u32 kNativeLaunchSourceStackPages = 64;
constexpr u64 kNativeLaunchSourceStackBytes = 0x40000;
enum class NativeLaunchSourceFailure : u32 {
    None, Input, Identity, StackBounds, TableCapacity, Allocate,
    Probe, PhysicalMismatch, Map, Walk, Permission, Cache, Busy
};
struct NativeLaunchSourcePage {
    u64 frame = 0, alias = 0;
    void* mdl = nullptr;
    bool locked = false;
};
struct NativeLaunchSourceState {
    NativeSourcePagingInput paging{};
    u64 owner = 0, vmcs = 0, source_cr3 = 0;
    u64 prepared_attempt = 0, frozen_epoch = 0;
    u64 stack_low = 0, stack_high = 0;
    void* stack_mdl = nullptr;
    void* stack_alias = nullptr;
    u64 stack_pfns[kNativeLaunchSourceStackPages]{};
    NativeLaunchSourcePage tables[kNativeLaunchSourceTableCapacity]{};
    NativeSourceWalk scratch{};
    u32 cpu = 0, table_count = 0, stack_pages = 0;
    NativeLaunchSourceFailure failure = NativeLaunchSourceFailure::None;
    bool stack_locked = false, ready = false, preparing = false;
};
}  // namespace knhv
