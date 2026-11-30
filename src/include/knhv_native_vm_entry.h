#pragma once

#include "knhv_nested.h"
#include <cstddef>

namespace knhv {

constexpr u64 kNativeVmEntrySignature = 0x4B4E4856454E5452ULL;
constexpr u32 kNativeVmEntryVersion = 1;
constexpr u32 kNativeVmEntryOffset = kNestedPageSize;
constexpr u32 kNativeHostIdtBytes = 2 * kNestedPageSize;

enum class NativeVmEntryAction : u64 { Resume01, Launch02, Resume02, Park02 };
enum class NativeVmEntryPhase : u64 { Root01, Pending02, Aborted02 };

// only the owning CPU publishes this page while its root context is active
struct NativeVmEntryControl {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    u64 signature = 0;
    u32 size = 0;
    u32 version = 0;
    NativeVmEntryAction action = NativeVmEntryAction::Resume01;
    NativeVmEntryPhase phase = NativeVmEntryPhase::Root01;
    u64 owner = 0;
    u64 expected_vmcs = 0;
    u64 original_vmcs = 0;
    u64 sequence = 0;
};

static_assert(sizeof(NativeVmEntryControl) == 0x40);
static_assert(offsetof(NativeVmEntryControl, action) == 0x10);
static_assert(offsetof(NativeVmEntryControl, phase) == 0x18);
static_assert(offsetof(NativeVmEntryControl, owner) == 0x20);
static_assert(offsetof(NativeVmEntryControl, expected_vmcs) == 0x28);
static_assert(offsetof(NativeVmEntryControl, original_vmcs) == 0x30);
static_assert(offsetof(NativeVmEntryControl, sequence) == 0x38);

inline bool IsVirginNativeVmEntryControl(const NativeVmEntryControl& control) {
    return control.signature == 0 && control.size == 0 && control.version == 0 &&
        control.action == NativeVmEntryAction::Resume01 && control.phase == NativeVmEntryPhase::Root01 &&
        control.owner == 0 && control.expected_vmcs == 0 && control.original_vmcs == 0 && control.sequence == 0;
}

inline bool IsNativeVmcsFrame(u64 frame) {
    return frame != 0 && (frame & (kNestedPageSize - 1U)) == 0 && (frame >> 52) == 0;
}

inline bool IsNativeVmEntryControlValid(const NativeVmEntryControl& control, u64 owner, u64 current) {
    if (control.signature != kNativeVmEntrySignature || control.size != sizeof(control) ||
        control.version != kNativeVmEntryVersion || owner == 0 || (owner & 7U) != 0 || control.owner != owner ||
        !IsNativeVmcsFrame(control.original_vmcs) || !IsNativeVmcsFrame(current) ||
        control.expected_vmcs != current) return false;
    if (control.phase == NativeVmEntryPhase::Root01) {
        return control.action == NativeVmEntryAction::Resume01 && current == control.original_vmcs;
    }
    if (control.sequence == 0 || current == control.original_vmcs) return false;
    if (control.phase == NativeVmEntryPhase::Aborted02) return control.action == NativeVmEntryAction::Park02;
    return control.phase == NativeVmEntryPhase::Pending02 &&
        (control.action == NativeVmEntryAction::Launch02 || control.action == NativeVmEntryAction::Resume02);
}

inline bool InitializeNativeVmEntryControl(NativeVmEntryControl& control, u64 owner, u64 vmcs01) {
    if (control.signature != 0 || owner == 0 || (owner & 7U) != 0 || !IsNativeVmcsFrame(vmcs01)) return false;
    control.size = sizeof(control);
    control.version = kNativeVmEntryVersion;
    control.action = NativeVmEntryAction::Resume01;
    control.phase = NativeVmEntryPhase::Root01;
    control.owner = owner;
    control.expected_vmcs = vmcs01;
    control.original_vmcs = vmcs01;
    control.sequence = 0;
    control.signature = kNativeVmEntrySignature;
    return true;
}

inline bool ArmNativeVmEntryControl(NativeVmEntryControl& control, u64 current, u64 vmcs02,
                                     u64 sequence, bool physical_launched) {
    if (!IsNativeVmEntryControlValid(control, control.owner, control.original_vmcs) ||
        control.phase != NativeVmEntryPhase::Root01 || !IsNativeVmcsFrame(vmcs02) ||
        vmcs02 == control.original_vmcs || current != vmcs02 || sequence <= control.sequence) return false;
    control.expected_vmcs = vmcs02;
    control.sequence = sequence;
    control.phase = NativeVmEntryPhase::Pending02;
    control.action = physical_launched ? NativeVmEntryAction::Resume02 : NativeVmEntryAction::Launch02;
    return true;
}

inline bool RestoreNativeVmEntryControl(NativeVmEntryControl& control, u64 current, u64 sequence) {
    if (!IsNativeVmEntryControlValid(control, control.owner, control.expected_vmcs) ||
        control.phase != NativeVmEntryPhase::Pending02 || current != control.original_vmcs ||
        sequence != control.sequence) return false;
    control.expected_vmcs = control.original_vmcs;
    control.phase = NativeVmEntryPhase::Root01;
    control.action = NativeVmEntryAction::Resume01;
    return true;
}

inline bool ResumeNativeVmEntryControl(NativeVmEntryControl& control, u64 current, u64 sequence, bool launched) {
    if (!launched || !IsNativeVmEntryControlValid(control, control.owner, current) ||
        control.phase != NativeVmEntryPhase::Pending02 || control.sequence != sequence) return false;
    control.action = NativeVmEntryAction::Resume02;
    return true;
}

inline bool AbortNativeVmEntryControl(NativeVmEntryControl& control, u64 current, u64 sequence) {
    if (!IsNativeVmEntryControlValid(control, control.owner, current) ||
        control.phase != NativeVmEntryPhase::Pending02 || control.sequence != sequence) return false;
    control.phase = NativeVmEntryPhase::Aborted02;
    control.action = NativeVmEntryAction::Park02;
    return true;
}

inline bool ObserveNativeVmEntryExit(bool& physical_launched, u32 raw_reason) {
    if ((raw_reason & 0x80000000U) != 0) return !physical_launched;
    physical_launched = true;
    return true;
}

}  // namespace knhv
