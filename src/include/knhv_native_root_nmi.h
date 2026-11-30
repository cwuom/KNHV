#pragma once

#include "knhv_native_vm_entry.h"
#include "knhv_vmx_capability.h"

namespace knhv {

constexpr u64 kNativeRootNmiSignature = 0x4B4E48564E4D4931ULL;
constexpr u32 kNativeRootNmiOffset = kNativeVmEntryOffset + sizeof(NativeVmEntryControl);

struct NativeRootNmiControl {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    u64 signature = 0;
    u32 size = 0;
    u32 version = 0;
    u64 owner = 0;
    u64 idt_base = 0;
    u32 cpu = ~u32{0};
    u32 reserved = 0;
    volatile u64 pending = 0;
    volatile u64 received = 0;
    u64 reserved_tail = 0;
};

static_assert(sizeof(NativeRootNmiControl) == 0x40);
static_assert(kNativeRootNmiOffset == 0x1040);
static_assert(kNativeRootNmiOffset + sizeof(NativeRootNmiControl) <= kNativeHostIdtBytes);
static_assert(offsetof(NativeRootNmiControl, owner) == 0x10);
static_assert(offsetof(NativeRootNmiControl, idt_base) == 0x18);
static_assert(offsetof(NativeRootNmiControl, cpu) == 0x20);
static_assert(offsetof(NativeRootNmiControl, pending) == 0x28);
static_assert(offsetof(NativeRootNmiControl, received) == 0x30);
static_assert(offsetof(NativeRootNmiControl, reserved_tail) == 0x38);

inline bool IsVirginNativeRootNmiControl(const NativeRootNmiControl& control) {
    return control.signature == 0 && control.size == 0 && control.version == 0 && control.owner == 0 &&
        control.idt_base == 0 && control.cpu == ~u32{0} && control.reserved == 0 && control.pending == 0 &&
        control.received == 0 && control.reserved_tail == 0;
}

inline bool IsNativeRootNmiAddress(const NativeRootNmiControl& control, u64 owner, u64 idt_base, u32 cpu) {
    return owner != 0 && (owner & 7U) == 0 && idt_base != 0 && (idt_base & 7U) == 0 &&
        idt_base <= ~u64{0} - kNativeRootNmiOffset &&
        reinterpret_cast<u64>(&control) == idt_base + kNativeRootNmiOffset && cpu < kVmxCapabilityMaxProcessors;
}

inline bool InitializeNativeRootNmiControl(NativeRootNmiControl& control, u64 owner, u64 idt_base, u32 cpu) {
    if (!IsVirginNativeRootNmiControl(control) || !IsNativeRootNmiAddress(control, owner, idt_base, cpu)) return false;
    control.size = sizeof(control);
    control.version = 1;
    control.owner = owner;
    control.idt_base = idt_base;
    control.cpu = cpu;
    control.signature = kNativeRootNmiSignature;
    return true;
}

inline bool IsNativeRootNmiControlValid(const NativeRootNmiControl& control, u64 owner, u64 idt_base, u32 cpu) {
    return IsNativeRootNmiAddress(control, owner, idt_base, cpu) && control.signature == kNativeRootNmiSignature &&
        control.size == sizeof(control) && control.version == 1 && control.owner == owner && control.idt_base == idt_base &&
        control.cpu == cpu && control.reserved == 0 && control.reserved_tail == 0 && control.pending <= 1;
}

inline bool CanReleaseNativeRootNmiControl(const NativeRootNmiControl& control, u64 owner, u64 idt_base, u32 cpu) {
    return IsVirginNativeRootNmiControl(control) ||
        (IsNativeRootNmiControlValid(control, owner, idt_base, cpu) && control.pending == 0);
}

}  // namespace knhv
