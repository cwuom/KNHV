#pragma once

#include <cstddef>

#include "knhv_abi.h"

namespace knhv {

enum class NativeL2Return : u64 {
    Exited, VmfailInvalid, VmfailValid, EntryFailure, RootNmi,
    SetupFailure, ExitReadFailure, RestoreFailure, UnexpectedReturn
};

enum class NativeL2EventDisposition { None, Nmi, Unknown };

constexpr u64 kNativeL2ReadReason = 1ULL << 0;
constexpr u64 kNativeL2ReadVmcs = 1ULL << 1;
constexpr u64 kNativeL2ReadEptp = 1ULL << 2;
constexpr u64 kNativeL2ReadRip = 1ULL << 3;
constexpr u64 kNativeL2ReadLength = 1ULL << 4;
constexpr u64 kNativeL2ReadInterruption = 1ULL << 5;
constexpr u64 kNativeL2ReadVectoring = 1ULL << 6;
constexpr u64 kNativeL2ReadTsc = 1ULL << 7;
constexpr u64 kNativeL2ReadRsp = 1ULL << 8;
constexpr u64 kNativeL2ReadRflags = 1ULL << 9;
constexpr u64 kNativeL2ReadError = 1ULL << 10;
constexpr u64 kNativeL2ExitReadMask = (1ULL << 10) - 1ULL;

struct NativeL2Transition {
    u64 saved_root_frame;
    u64 expected_vmcs;
    u64 expected_eptp;
    u64 entry_sequence;
    u64 vmx_flags;
    u64 instruction_error;
    u64 raw_exit_reason;
    u64 observed_vmcs;
    u64 observed_eptp;
    u64 interruption_info;
    u64 vectoring_info;
    u64 guest_rip;
    u64 guest_rsp;
    u64 guest_rflags;
    u64 instruction_length;
    u64 observed_tsc;
    u64 pending_nmi;
    NativeL2Return result;
    u64 read_mask;
    u64 failed_field;
    u8 probe_idtr[16];
};

struct NativeL2RootFrame {
    u64 transition;
    u64 rflags;
    u64 original_rsp;
    u64 cr2;
    u64 dr7;
    u64 debugctl;
    u64 cr0;
    u64 cr3;
    u64 cr4;
    u64 fs_base;
    u64 gs_base;
    u64 kernel_gs_base;
    u64 efer;
    u64 pat;
    u64 sysenter_cs;
    u64 sysenter_rsp;
    u64 sysenter_rip;
    u64 selectors[2];
    u64 reserved98;
    u8 gdtr[16];
    u8 idtr[16];
    u64 rbx;
    u64 rbp;
    u64 rsi;
    u64 rdi;
    u64 r12;
    u64 r13;
    u64 r14;
    u64 r15;
    u64 dr6;
    u64 s_cet;
    u64 pl0_ssp;
    u64 interrupt_ssp_table;
    u64 xcr0;
    u64 xss;
    u64 entry_kind;
    u64 reserved[9];
    u64 unwind_r13;
};

static_assert(sizeof(NativeL2Transition) == 0xB0);
static_assert(offsetof(NativeL2Transition, raw_exit_reason) == 0x30);
static_assert(offsetof(NativeL2Transition, pending_nmi) == 0x80);
static_assert(offsetof(NativeL2Transition, result) == 0x88);
static_assert(offsetof(NativeL2Transition, read_mask) == 0x90);
static_assert(offsetof(NativeL2Transition, probe_idtr) == 0xA0);
static_assert(sizeof(NativeL2RootFrame) == 0x188);
static_assert(offsetof(NativeL2RootFrame, gdtr) == 0xA0);
static_assert(offsetof(NativeL2RootFrame, idtr) == 0xB0);
static_assert(offsetof(NativeL2RootFrame, rbx) == 0xC0);
static_assert(offsetof(NativeL2RootFrame, r15) == 0xF8);
static_assert(offsetof(NativeL2RootFrame, entry_kind) == 0x130);
static_assert(offsetof(NativeL2RootFrame, unwind_r13) == 0x180);

inline bool IsNativeL2ExitObservationValid(const NativeL2Transition& observation) {
    return observation.result == NativeL2Return::Exited &&
           (observation.read_mask & kNativeL2ExitReadMask) == kNativeL2ExitReadMask &&
           (observation.raw_exit_reason & (1ULL << 31)) == 0 && observation.pending_nmi == 0 &&
           observation.entry_sequence != 0 && observation.expected_vmcs != 0 &&
           (observation.expected_vmcs & 0xFFFU) == 0 && observation.expected_eptp != 0 &&
           observation.observed_vmcs == observation.expected_vmcs &&
           observation.observed_eptp == observation.expected_eptp;
}

inline NativeL2EventDisposition ClassifyNativeL2Event(const NativeL2Transition& observation) {
    if (observation.pending_nmi != 0) {
        return observation.pending_nmi == 1 ? NativeL2EventDisposition::Nmi
                                            : NativeL2EventDisposition::Unknown;
    }
    if (observation.result == NativeL2Return::Exited) {
        if (!IsNativeL2ExitObservationValid(observation)) return NativeL2EventDisposition::Unknown;
        constexpr u64 identity_mask = 0x80000FFFULL;
        if (observation.raw_exit_reason == 0 &&
            (observation.interruption_info & identity_mask) == 0x80000202ULL) {
            return NativeL2EventDisposition::Nmi;
        }
        return NativeL2EventDisposition::None;
    }
    if (observation.result == NativeL2Return::VmfailInvalid ||
        observation.result == NativeL2Return::VmfailValid ||
        observation.result == NativeL2Return::EntryFailure ||
        observation.result == NativeL2Return::SetupFailure) return NativeL2EventDisposition::None;
    return NativeL2EventDisposition::Unknown;
}

inline bool NativeL2NeedsNmiHandoff(const NativeL2Transition& observation) {
    return ClassifyNativeL2Event(observation) == NativeL2EventDisposition::Nmi;
}

inline bool IsNativeL2NmiHandoffAcknowledged(u32 exit_reason, u32 vectoring_info) {
    constexpr u32 event_identity_mask = 0x800007FFU;
    return (exit_reason & 0x80000000U) == 0 && exit_reason != 2 && exit_reason != 41 &&
           (vectoring_info & event_identity_mask) != 0x80000202U;
}

extern "C" u64 HvEnterNativeL2(NativeL2Transition* transition, u32 entry_kind);
extern "C" void HvNativeL2Vmexit();
extern "C" void HvNativeL2RootNmiAbort();
extern "C" void HvNativeL2Epilog();

}  // namespace knhv
