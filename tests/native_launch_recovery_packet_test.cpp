#include "vmm_internal.h"
#include <array>
#include <cstring>
#include <iostream>

namespace {
using namespace knhv;
using V = NativeLaunchValue;
VcpuContext cpu;
alignas(4096) u8 idt[0x2000]{};
std::array<u8, 0x3B0> stack{};
constexpr u64 kInner = 0xFFFF800000408000ULL, kEpoch = 9;
int checks = 0, failed = 0, irql = IPI_LEVEL;
u32 current_cpu = 0, reads = 0, maps = 0, late_calls = 0;
bool held = true, late = true, mappings = true, readable = true;
u32 fail_late = 0;
void Check(const char* label, bool good) {
    ++checks; if (!good) { ++failed; std::cout << "FAIL " << label << '\n'; }
}
void Put(u32 offset, u64 value) { std::memcpy(stack.data() + offset, &value, sizeof(value)); }
u64 Word(const u8* bytes) { u64 value = 0; std::memcpy(&value, bytes, 8); return value; }
void Initialize(u64 mode = 2) {
    RtlZeroMemory(&cpu, sizeof(cpu)); RtlZeroMemory(idt, sizeof(idt)); stack.fill(0);
    cpu.VmcsPhys = 0x5000; cpu.NativeRecoveryVmcsPhys = 0x6000;
    cpu.NativeRecoveryVmcsVirt = reinterpret_cast<void*>(0x6000);
    cpu.VmxHostIdtBase = reinterpret_cast<u64>(idt); cpu.State = VcpuVmxOn; cpu.VmcsCurrent = 1;
    cpu.OriginalCr0 = 0x80010001; cpu.OriginalCr4 = 0xA0;
    auto& binding = cpu.NativeLaunch.binding;
    binding = {reinterpret_cast<u64>(&cpu), cpu.VmcsPhys, 0xFFFF800000500000ULL, kEpoch, 4, 0, 1, 3};
    cpu.NativeLaunch.phase = NativeLaunchPhase::Bound;
    auto& current = cpu.NativeLaunchCurrent;
    current.ready = true; current.Set(V::Owner, binding.owner); current.Set(V::Vmcs, binding.vmcs);
    current.Set(V::Cpu, 0); current.Set(V::LinearBits, 48); current.Set(V::PhysicalBits, 48);
    current.Set(V::Cr0, 0x80010021); current.Set(V::Cr3, 0x1234000); current.Set(V::Cr4, 0x2020);
    current.Set(V::Efer, 0xD01); current.Set(V::Pat, 0x0007040600070406ULL);
    current.Set(V::FsBase, 0xFFFF800000100000ULL); current.Set(V::GsBase, 0xFFFF800000200000ULL);
    current.Set(V::KernelGs, 0xFFFF800000300000ULL); current.Set(V::Dr7, 0x400);
    current.Set(V::Debugctl, 0x40); current.Set(V::SysenterCs, 0x10);
    current.Set(V::SysenterEsp, 0xFFFF800000100008ULL); current.Set(V::SysenterEip, 0xFFFF800000101000ULL);
    current.Set(V::GdtBase, 0xFFFF800000600000ULL); current.Set(V::GdtLimit, 0x7F);
    current.Set(V::IdtBase, 0xFFFF800000601000ULL); current.Set(V::IdtLimit, 0xFFF);
    current.Set(V::Xcr0, mode == 0 ? 0 : 3); current.Set(V::Xss, mode == 2 ? 0x900 : 0);
    current.Set(V::SCet, 0); current.Set(V::Ist, 0xFFFF800000700000ULL);
    current.Set(V::UCet, 0x20); current.Set(V::Pl0, 0xFFFF800000701000ULL);
    current.Set(V::Pl1, 0xFFFF800000702000ULL); current.Set(V::Pl2, 0xFFFF800000703000ULL);
    current.Set(V::Pl3, 0x00007FF000001000ULL); current.Set(V::Pt, 0x200);
    current.Set(V::Xfd, 0); current.Set(V::XfdError, 0);
    current.features = mode == 0 ? 0 : NativeLaunchXsave;
    if (mode == 2) current.features = 0x1FF;
    current.segments[0].selector = 0x2B; current.segments[1].selector = 0x10;
    current.segments[2].selector = 0x18; current.segments[3].selector = 0x2B;
    current.segments[4].selector = 0; current.segments[5].selector = 0;
    current.segments[7].selector = 0x40; current.segments[7].base = 0xFFFF800000800000ULL;
    current.segments[7].limit = 0x67; current.segments[7].ar = 0x8B;
    cpu.HostTrBase = current.segments[7].base; cpu.HostTrLimit = 0x67; cpu.HostTrAr = 0x8B;
    cpu.HostSegmentSelectorsHigh = 0x40ULL << 48;
    current.root_count = 5;
    current.root[0] = {kVmcsFieldEntryControls, 0xD3FF}; current.root[1] = {kVmcsFieldExitControls, 0x3FEFFF};
    current.root[2] = {kVmcsFieldExitMsrStoreCount, 0}; current.root[3] = {kVmcsFieldExitMsrLoadCount, 0};
    current.root[4] = {kVmcsFieldVmentryMsrLoadCount, 0};
    auto& source = cpu.NativeLaunchSource;
    source.ready = source.stack_locked = true; source.owner = binding.owner; source.vmcs = binding.vmcs;
    source.cpu = 0; source.prepared_attempt = binding.attempt - 1; source.frozen_epoch = kEpoch;
    source.range_count = 4; source.range_epoch = kEpoch; source.source_cr3 = 0x1234018;
    source.stack_low = kInner - 0x4000; source.stack_high = kInner + 0x2000;
    auto& backing = cpu.NativeRecovery;
    backing.prepared = backing.safe_to_release = true; backing.binding = binding;
    backing.program.planned = backing.program.ready = true;
    backing.program.count = backing.program.written = backing.program.verified = 1;
    auto* control = NativeLaunchRecoveryState(cpu);
    control->signature = kNativeLaunchRecoverySignature; control->size = sizeof(*control); control->version = 1;
    control->owner = binding.owner; control->cpu = 0; control->idtr = cpu.VmxHostIdtBase;
    control->epoch = binding.epoch; control->attempt = binding.attempt; control->sequence = 0;
    control->first_frame = binding.root_frame;
    control->state = static_cast<u64>(NativeLaunchRecoveryPhase::Prepared);
    control->native = reinterpret_cast<u64>(&backing.native); control->native_bytes = sizeof(backing.native);
    control->vmcs01 = binding.vmcs; control->recovery_vmcs = cpu.NativeRecoveryVmcsPhys;
    auto& attempt = cpu.NativeLaunchAttempt;
    attempt.binding = binding; attempt.root_sequence = 0; attempt.expected_cs = 0x10; attempt.expected_ss = 0x18;
    auto& capture = attempt.capture;
    capture.phase = 1; capture.owner = binding.owner; capture.vmcs = binding.vmcs;
    capture.epoch = binding.epoch; capture.attempt = binding.attempt;
    capture.inner_frame = kInner; capture.image = reinterpret_cast<u64>(attempt.image);
    capture.mode = mode; capture.image_bytes = mode == 0 ? 512 : 0x1000; capture.xsaves = mode == 2 ? 1 : 0;
    capture.user_mask = mode == 0 ? 0 : 7; capture.supervisor_mask = mode == 2 ? 0x1900 : 0;
    capture.native_user = current.Get(V::Xcr0); capture.native_supervisor = current.Get(V::Xss);
    capture.expected_far_return = reinterpret_cast<u64>(HvNativeLaunchFarReturn);
    cpu.NativeLaunchPlan.ready = true; cpu.NativeLaunchPlan.frame = kInner; cpu.NativeLaunchPlan.flags = 0x202;
    current_cpu = 0; irql = IPI_LEVEL; held = late = mappings = readable = true;
    fail_late = reads = maps = late_calls = 0;
    g_VcpuData = &cpu; g_ProcessorCount = 1; g_HvLifecycle = kHvLifecycleStarting;
}
void Captured() {
    auto& capture = cpu.NativeLaunchAttempt.capture;
    capture.phase = 2; capture.near_rsp = kInner - 0x28; capture.far_rsp = kInner - 0x228;
    capture.post_rsp = kInner - 0x218; capture.rbp = kInner + 0x80;
    capture.far_return = capture.expected_far_return; capture.cs = 0x10; capture.ss = 0x18; capture.rflags = 2;
    cpu.NativeLaunch.phase = NativeLaunchPhase::Armed; cpu.State = VcpuLaunched;
    cpu.NativeLaunch.source.frame = kInner; cpu.NativeLaunch.source.flags = 0x202;
    cpu.NativeLaunch.source.root_sequence = 0;
    NativeLaunchRecoveryState(cpu)->state = static_cast<u64>(NativeLaunchRecoveryPhase::Committed);
    Put(0, capture.far_return); Put(8, capture.cs); Put(0x10, capture.rflags);
    Put(0x18, capture.post_rsp); Put(0x20, capture.ss); Put(0x200, reinterpret_cast<u64>(HvNativeLaunchReturned));
    Put(0x328, 0x15151515); Put(0x330, 0x14141414); Put(0x338, 0x13131313); Put(0x340, 0x12121212);
    Put(0x368, 0xD1D1D1D1); Put(0x370, 0x51515151); Put(0x378, 0xB0B0B0B0);
    Put(0x380, 0xB1B1B1B1); Put(0x3A0, 0x202); Put(0x3A8, 0xB0B0B0B0);
    Put(0x68, 0x51515151); Put(0x70, 0xD1D1D1D1); Put(0x78, 0x14141414); Put(0x80, 0x15151515);
}
}
VcpuContext* g_VcpuData = &cpu;
u32 g_ProcessorCount = 1;
volatile LONG g_HvLifecycle = kHvLifecycleStarting;
const u8* HvNativeLaunchRecoveryNativeBegin = reinterpret_cast<const u8*>(0xFFFF800000010000ULL);
const u8* HvNativeLaunchRecoveryNativeEnd = reinterpret_cast<const u8*>(0xFFFF800000010800ULL);
const u8* HvNativeLaunchFarReturn = reinterpret_cast<const u8*>(0xFFFF800000012000ULL);
const u8* HvNativeLaunchReturned = reinterpret_cast<const u8*>(0xFFFF800000012700ULL);
u32 CurrentProcessorIndex() { return current_cpu; }
int KeGetCurrentIrql() { return irql; }
bool MatchesFrozenNativeLaunch(u32 index, u64 epoch) { return held && index == 0 && epoch == kEpoch; }
bool ValidateNativeLaunchLateSource(const VcpuContext& vcpu) { return &vcpu == &cpu && ++late_calls != fail_late && late; }
bool ValidateFrozenNativeLaunchReturnMappings(VcpuContext&) { ++maps; return mappings; }
bool ReadFrozenNativeLaunchStack(VcpuContext& vcpu, u64 address, void* buffer, u32 bytes) {
    ++reads;
    if (!readable || &vcpu != &cpu || address != cpu.NativeLaunchAttempt.capture.far_rsp ||
        buffer != cpu.NativeRecovery.source || bytes != stack.size()) return false;
    std::memcpy(buffer, stack.data(), bytes); return true;
}
u64 HvVmPtrSt(u64* current) { *current = cpu.VmcsPhys; return 0; }

void Positive() {
    for (const u64 mode : {0ULL, 1ULL, 2ULL}) {
        Initialize(mode);
        Check("actual CPP seeds independent native state at the original IPI boundary", SeedNativeLaunchRecoveryPacket(cpu));
        const auto& n = cpu.NativeRecovery.native;
        Check("Original control registers raw CR3 and adjusted live registers have distinct sources",
            n.cr0 == cpu.OriginalCr0 && n.cr4 == cpu.OriginalCr4 && n.cr3 == 0x1234018 &&
            n.live_cr0 == cpu.NativeLaunchCurrent.Get(V::Cr0) && n.live_cr4 == 0x2020 &&
            n.image == reinterpret_cast<u64>(cpu.NativeLaunchAttempt.image) && n.xstate_mode == mode && n.xsaves == (mode == 2 ? 1U : 0U));
        Check("the exact native table images and original 01 controls are preserved",
            Word(n.gdtr + 2) == cpu.NativeLaunchCurrent.Get(V::GdtBase) && n.gdtr[0] == 0x7F &&
            Word(n.idtr + 2) == cpu.NativeLaunchCurrent.Get(V::IdtBase) && n.idtr[0] == 0xFF && n.idtr[1] == 0xF &&
            n.entry_controls == 0xD3FF && n.exit_controls == 0x3FEFFF && n.tr_selector == 0x40 &&
            n.tr_base == cpu.HostTrBase && n.tr_limit == 0x67 && n.tr_ar == 0x8B && n.token == kNativeLaunchRecoveredToken);
        Check("optional native fields follow sealed physical feature gates",
            n.s_cet == 0 && n.ist == (mode == 2 ? cpu.NativeLaunchCurrent.Get(V::Ist) : 0) &&
            n.pl3 == (mode == 2 ? cpu.NativeLaunchCurrent.Get(V::Pl3) : 0) &&
            n.u_cet == (mode == 2 ? cpu.NativeLaunchCurrent.Get(V::UCet) : 0));
        Captured();
        Check("actual CPP authenticates original physical far and inner stack bytes", CaptureNativeLaunchRecoveryReturn(cpu));
        Check("a native IRET consumes the real far frame without inventing a whole GuestContext",
            n.iret[0] == reinterpret_cast<u64>(HvNativeLaunchFarReturn) && n.iret[1] == 0x10 && n.iret[2] == 2 &&
            n.iret[3] == kInner - 0x218 && n.iret[4] == 0x18 && n.rbp == kInner + 0x80 &&
            n.rbx == 0xB1B1B1B1 && n.rsi == 0x51515151 && n.rdi == 0xD1D1D1D1 &&
            n.r12 == 0x12121212 && n.r13 == 0x13131313 && n.r14 == 0x14141414 && n.r15 == 0x15151515 &&
            n.flags == 2 && cpu.NativeLaunch.source.flags == 0x202 && reads == 1 && maps == 1);
    }
    Initialize(1);
    cpu.NativeLaunchCurrent.features = NativeLaunchXsave | NativeLaunchCet | NativeLaunchUserIbt;
    Check("IBT-only capability preserves U_CET without claiming PL or IST MSR existence",
        SeedNativeLaunchRecoveryPacket(cpu) && cpu.NativeRecovery.native.u_cet == 0x20 &&
        cpu.NativeRecovery.native.ist == 0 && cpu.NativeRecovery.native.pl0 == 0 &&
        cpu.NativeRecovery.native.pl1 == 0 && cpu.NativeRecovery.native.pl2 == 0 && cpu.NativeRecovery.native.pl3 == 0);
}
void Negative() {
    for (u32 fault = 0; fault < 18; ++fault) {
        Initialize();
        if (fault == 0) cpu.NativeLaunchCurrent.ready = false;
        if (fault == 1) cpu.NativeLaunchCurrent.segments[6].selector = 8;
        if (fault == 2) cpu.NativeLaunchCurrent.segments[7].base += 0x1000;
        if (fault == 3) cpu.NativeLaunchCurrent.segments[7].limit = 0x68;
        if (fault == 4) cpu.NativeLaunchCurrent.segments[7].ar = 0x89;
        if (fault == 5) cpu.HostSegmentSelectorsHigh = 0x48ULL << 48;
        if (fault == 6) cpu.NativeLaunchAttempt.capture.phase = 2;
        if (fault == 7) cpu.NativeLaunchAttempt.capture.image += 64;
        if (fault == 8) cpu.NativeRecovery.binding.epoch++;
        if (fault == 9) cpu.NativeLaunchCurrent.root[1].field = kVmcsFieldEntryControls;
        if (fault == 10) irql = HIGH_LEVEL;
        if (fault == 11) held = false;
        if (fault == 12) cpu.NativeLaunchCurrent.Set(V::SCet, 1);
        if (fault == 13) cpu.NativeLaunchCurrent.Set(V::GdtLimit, 0x10000);
        if (fault == 14) NativeLaunchRecoveryState(cpu)->first_frame += 16;
        if (fault == 15) --cpu.NativeLaunchSource.prepared_attempt;
        if (fault == 16) NativeLaunchRecoveryState(cpu)->sequence = 1;
        if (fault == 17) cpu.NativeLaunchSource.source_cr3 += 0x1000;
        Check("seed rejects unbound or unreproducible native source before touching the packet", !SeedNativeLaunchRecoveryPacket(cpu));
    }
    for (u32 fault = 0; fault < 18; ++fault) {
        Initialize(); (void)SeedNativeLaunchRecoveryPacket(cpu); Captured();
        if (fault < 5) Put(fault * 8, 0xDEAD);
        if (fault == 5) Put(0x200, 0xDEAD);
        if (fault == 6) Put(0x3A0, 2);
        if (fault == 7) Put(0x3A8, 0xDEAD);
        if (fault == 8) Put(0x68, 0xDEAD);
        if (fault == 9) cpu.NativeLaunchAttempt.capture.inner_frame += 16;
        if (fault == 10) cpu.NativeLaunchAttempt.capture.far_rsp -= 8;
        if (fault == 11) cpu.NativeLaunchSource.range_count = 3;
        if (fault == 12) cpu.NativeLaunchSource.range_epoch++;
        if (fault == 13) mappings = false;
        if (fault == 14) readable = false;
        if (fault == 15) late = false;
        if (fault == 16) cpu.NativeLaunch.source.flags = 2;
        if (fault == 17) cpu.NativeRecovery.binding.attempt++;
        Check("actual CPP refuses mismatched saved bytes stale geometry range receipts and return authority", !CaptureNativeLaunchRecoveryReturn(cpu));
    }
}
void Ranges() {
    Initialize();
    std::array<NativeLaunchSourceRangeInput, 4> ranges{};
    Check("four stable code and data resources are returned by the actual callback",
        NativeLaunchRecoverySourceRanges(cpu, ranges.data(), 4) == 4 && ranges[0].flags == 5 && ranges[1].flags == 3 &&
        ranges[1].base == reinterpret_cast<u64>(&cpu.NativeRecovery.native) && ranges[1].bytes == 0x200 &&
        ranges[2].base == reinterpret_cast<u64>(NativeLaunchRecoveryState(cpu)) && ranges[2].bytes == 0x280 && ranges[3].flags == 5);
    const auto before = ranges;
    Check("insufficient capacity never publishes partial source ranges", NativeLaunchRecoverySourceRanges(cpu, ranges.data(), 3) == 0 &&
        std::memcmp(before.data(), ranges.data(), sizeof(ranges)) == 0);
    const auto saved = HvNativeLaunchFarReturn;
    HvNativeLaunchFarReturn = reinterpret_cast<const u8*>(reinterpret_cast<u64>(HvNativeLaunchReturned) + 0x100);
    Check("far-return code range uses bounded min max rather than assuming label order",
        NativeLaunchRecoverySourceRanges(cpu, ranges.data(), 4) == 4 && ranges[3].base == reinterpret_cast<u64>(HvNativeLaunchReturned) && ranges[3].bytes == 0x120);
    HvNativeLaunchFarReturn = saved;
    const auto end = HvNativeLaunchRecoveryNativeEnd;
    HvNativeLaunchRecoveryNativeEnd = reinterpret_cast<const u8*>(~u64{0} - 1);
    Check("overflow or excessively wide code extents never authorize a range", NativeLaunchRecoverySourceRanges(cpu, ranges.data(), 4) == 0);
    HvNativeLaunchRecoveryNativeEnd = end;
}
int main() {
    Positive(); Negative(); Ranges();
    std::cout << checks - failed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
