#pragma once

#include "knhv_native_vm_entry.h"

namespace knhv_tests {
struct NativeNmiKickHardware {
    knhv::u64 pin = 0x1E, primary = 0x14000000, exit = 0x3FFFF;
    knhv::u64 blocking = 0, activity = 0, timer = 99;
    knhv::u32 operations = 0, fail_at = 0, corrupt_at = 0, interrupt_at = 0;
    knhv::u64 control_after = 0, current_after = 0, before_rsp = 0, after_rsp = 0;
    knhv::u64 scratch = 0, kick_address = 0, capture_address = 0;
    knhv::u64 entry_event = 0;
    knhv::u64 injection_address = 0;
    knhv::u32 timer_reads = 0, timer_writes = 0;
    knhv::u32 nested_calls = 0, nested_failures = 0;
};
static_assert(sizeof(NativeNmiKickHardware) == 0x98);
static_assert(offsetof(NativeNmiKickHardware, operations) == 0x30);
static_assert(offsetof(NativeNmiKickHardware, control_after) == 0x40);
static_assert(offsetof(NativeNmiKickHardware, kick_address) == 0x68);
static_assert(offsetof(NativeNmiKickHardware, capture_address) == 0x70);
static_assert(offsetof(NativeNmiKickHardware, entry_event) == 0x78);
static_assert(offsetof(NativeNmiKickHardware, injection_address) == 0x80);
static_assert(offsetof(NativeNmiKickHardware, timer_reads) == 0x88);
static_assert(offsetof(NativeNmiKickHardware, nested_calls) == 0x90);
extern "C" bool HvTestNestedNmiArm(knhv::NativeVmEntryControl*, knhv::u64, knhv::u64, NativeNmiKickHardware*);
extern "C" bool HvTestNestedNmiRegisters(knhv::NativeVmEntryControl*, knhv::u64, knhv::u64,
    NativeNmiKickHardware*, const knhv::u64*, knhv::u64*);
}  // namespace knhv_tests
