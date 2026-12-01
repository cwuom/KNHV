#pragma once

#include <algorithm>
#include <cstring>

namespace {
knhv_native::HostWindow root_window{};
bool late_valid = true, root_context_valid = true;
u32 native_reads = 0, table_reads = 0, data_reads = 0, last_spans = 0, unknown_reads = 0;
u32 late_checks = 0, fail_late_check = 0, fail_native_read = 0, short_native_read = 0;
u64 denied_frame = 0;
knhv::NativeLaunchSourceRangeInput return_inputs[knhv::kNativeLaunchSourceRangeCapacity]{};
u32 return_count = 0;
void SetReturnRanges(u32 count = 3) {
    return_count = count;
    return_inputs[0] = {kLow + 0x8000, 0x100, 5};
    return_inputs[1] = {kLow + 0xC000, 0x500, 3};
    return_inputs[2] = {kLow + 0x10000, 0x800, 3};
    return_inputs[3] = {kLow + 0x18FF8, 0x2000, 5};
}
void StartRootRead() {
    g_VcpuData = &cpu; knhv_native::g_native_host_memory = &memory;
    g_HvLifecycle = kHvLifecycleStarting; memory.supports_1gb = false;
    Initialize();
    Check("root read begins from actual DPC source preparation", PrepareNativeLaunchSource(cpu));
    Bound(); knhv::NativeLaunchStackGuard guard{};
    Check("root read keeps the actual frozen source epoch", ValidateFrozenNativeLaunchSource(cpu, guard));
    cpu.NativeLaunch.phase = knhv::NativeLaunchPhase::Armed; cpu.State = VcpuLaunched;
    memory.root = 0x9000; cr3 = memory.root;
    RtlZeroMemory(&root_window, sizeof(root_window));
    root_window.ready = 1; root_window.cpu = 0; root_window.vcpu = &cpu;
    root_window.host_cr0 = FixtureReadCr0(); memory.windows[0] = &root_window;
    late_valid = root_context_valid = true;
    native_reads = table_reads = data_reads = last_spans = unknown_reads = late_checks = 0;
    fail_late_check = fail_native_read = short_native_read = 0; denied_frame = 0;
    for (std::size_t index = 0; index < stack_bytes.size(); ++index)
        stack_bytes[index] = static_cast<u8>((index * 17 + 3) & 0xFFU);
}
void EndRootRead() {
    g_VcpuData = &cpu; knhv_native::g_native_host_memory = &memory;
    g_ProcessorCount = 1; g_HvLifecycle = kHvLifecycleStarting;
    cpu.VmcsPhys = cpu.NativeLaunchSource.vmcs;
    Cleanup();
}
u32 WindowsCalls() {
    return allocations + probes + maps + unlocks + frees + validity_reads + physical_reads +
        process_reads + direct_reads;
}
}

bool ValidateNativeLaunchLateSource(const VcpuContext& vcpu) {
    return &vcpu == &cpu && ++late_checks != fail_late_check && late_valid;
}
u32 NativeLaunchRecoverySourceRanges(const VcpuContext& vcpu, knhv::NativeLaunchSourceRangeInput* ranges, u32 capacity) {
    if (&vcpu != &cpu || ranges == nullptr) return 0;
    for (u32 index = 0; index < return_count && index < capacity; ++index) ranges[index] = return_inputs[index];
    return return_count;
}
namespace knhv_native {
knhv::NativeMemoryStatus CheckNativePhysicalContext(const HostWindow& window, u64 source_cr0) {
    return root_context_valid && &window == &root_window && window.ready == 1 &&
        (cr3 & knhv::kNativePagingAddressMask) == memory.root && source_cr0 == window.host_cr0 ?
        knhv::NativeMemoryStatus::Success : knhv::NativeMemoryStatus::HostFailure;
}
knhv::NativeMemoryResult ReadNativePhysical(HostWindow& window, const knhv::NativePhysicalSpan* spans,
    u32 count, void* destination, u32 length, u64 source_cr0, bool selftest) {
    ++native_reads;
    if (selftest || native_reads == fail_native_read || destination == nullptr ||
        !knhv::native_memory_detail::ValidSpans(spans, count, length) ||
        CheckNativePhysicalContext(window, source_cr0) != knhv::NativeMemoryStatus::Success)
        return {knhv::NativeMemoryStatus::HostFailure, 0};
    const u8* inputs[2]{};
    bool data = false;
    for (u32 index = 0; index < count; ++index) {
        const auto& span = spans[index];
        const u64 frame = span.address & ~0xFFFULL;
        if (frame == denied_frame) return {knhv::NativeMemoryStatus::HostPolicyDenied, 0};
        if (span.cache_type != 6) return {knhv::NativeMemoryStatus::UnsupportedCache, 0};
        if (frame >= kRoot && frame < kRoot + 4 * PAGE_SIZE)
            inputs[index] = reinterpret_cast<const u8*>(tables[frame / PAGE_SIZE - 1].data()) + (span.address & 0xFFFU);
        else if (frame >= 0x100000 && frame < 0x140000) {
            inputs[index] = stack_bytes.data() + (span.address - 0x100000); data = true;
        } else { ++unknown_reads; return {knhv::NativeMemoryStatus::HostFailure, 0}; }
    }
    if (data) { ++data_reads; last_spans = count; } else ++table_reads;
    auto* output = static_cast<u8*>(destination);
    for (u32 index = 0; index < count; ++index) {
        std::memcpy(output, inputs[index], spans[index].length); output += spans[index].length;
    }
    return {knhv::NativeMemoryStatus::Success, native_reads == short_native_read ? length - 1 : length};
}
}

namespace {
void RootReadPositive() {
    for (const int level : {IPI_LEVEL, HIGH_LEVEL}) {
        for (const u32 bytes : {1U, 8U, 0x3B0U}) {
            StartRootRead(); irql = level;
            std::array<u8, 0x3B0> output{};
            const u32 before = WindowsCalls();
            const u64 address = kLow + (bytes == 0x3B0 ? 0xF80 : 0);
            Check("actual root reader copies original pinned physical bytes across at most two spans",
                ReadFrozenNativeLaunchStack(cpu, address, output.data(), bytes) &&
                std::memcmp(output.data(), stack_bytes.data() + address - kLow, bytes) == 0 &&
                data_reads == 1 && last_spans == (bytes == 0x3B0 ? 2U : 1U) && unknown_reads == 0);
            Check("late root reading never allocates maps probes unlocks or inspects Windows VA aliases",
                WindowsCalls() == before && allocated.size() == 1 && invalid_calls == 0);
            EndRootRead();
        }
    }
    StartRootRead();
    const auto pinned = cpu.NativeLaunchSource;
    cpu.NativeLaunchSource.stack_mdl = reinterpret_cast<void*>(1);
    cpu.NativeLaunchSource.stack_alias = reinterpret_cast<void*>(1);
    std::array<u8, 0x3B0> output{};
    Check("unmapped MDL objects and system aliases are opaque in the actual root reader",
        ReadFrozenNativeLaunchStack(cpu, kLow + 0xF80, output.data(), static_cast<u32>(output.size())) &&
        std::memcmp(output.data(), stack_bytes.data() + 0xF80, output.size()) == 0);
    cpu.NativeLaunchSource = pinned;
    knhv::NativeLaunchStackGuard guard{};
    Check("late read support never relaxes the original Windows-path frozen identity",
        !ValidateFrozenNativeLaunchSource(cpu, guard) && guard.epoch == 0);
    EndRootRead();
    StartRootRead();
    for (auto& table : tables) for (auto& entry : table) if ((entry & 1U) != 0) entry |= 0x60;
    Check("physical source rereads tolerate hardware accessed and dirty updates",
        ReadFrozenNativeLaunchStack(cpu, kLow, output.data(), 8));
    EndRootRead();
}
void RootReadFailures() {
    for (u32 fault = 0; fault < 54; ++fault) {
        StartRootRead();
        auto& source = cpu.NativeLaunchSource;
        const auto saved = source;
        switch (fault) {
        case 0: source.ready = false; break;
        case 1: source.preparing = true; break;
        case 2: source.stack_locked = false; break;
        case 3: source.stack_mdl = nullptr; break;
        case 4: source.stack_alias = nullptr; break;
        case 5: ++source.frozen_epoch; break;
        case 6: ++source.prepared_attempt; break;
        case 7: source.owner += 8; break;
        case 8: ++source.cpu; break;
        case 9: source.vmcs += 0x1000; break;
        case 10: source.paging.root += 0x1000; break;
        case 11: source.stack_pages = 0; break;
        case 12: source.stack_pages = 65; break;
        case 13: source.table_count = 0; break;
        case 14: source.table_count = 33; break;
        case 15: source.tables[0].verified = false; break;
        case 16: source.tables[0].level = 0; break;
        case 17: source.tables[0].address = 0; break;
        case 18: source.stack_pfns[0] ^= 1; break;
        case 19: source.tables[0].frame += 0x9000; break;
        case 20: source.failure = knhv::NativeLaunchSourceFailure::Walk; break;
        case 21: current_cpu = 1; break;
        case 22: cpu.State = VcpuVmxOn; break;
        case 23: cpu.NativeLaunch.phase = knhv::NativeLaunchPhase::Bound; break;
        case 24: held = false; break;
        case 25: late_valid = false; break;
        case 26: root_context_valid = false; break;
        case 27: memory.ready = 0; break;
        case 28: root_window.ready = 0; break;
        case 29: root_window.cpu = 1; break;
        case 30: root_window.vcpu = nullptr; break;
        case 31: memory.windows[0] = nullptr; break;
        case 32: cr3 = kRoot; break;
        case 33: irql = DISPATCH_LEVEL; break;
        case 34: irql = HIGH_LEVEL + 1; break;
        case 35: g_HvLifecycle = 2; break;
        case 36: ++cpu.NativeLaunch.binding.epoch; break;
        case 37: ++cpu.NativeLaunch.binding.attempt; break;
        case 38: cpu.NativeLaunch.binding.work_generation = 0; break;
        case 39: cpu.NativeLaunch.binding.cpu_count = 0; break;
        case 40: g_VcpuData = nullptr; break;
        case 41: knhv_native::g_native_host_memory = nullptr; break;
        case 42: source.stack_high = source.stack_low; break;
        case 43: source.stack_low = 0; break;
        case 44: source.stack_high = ~u64{0}; break;
        case 45: source.stack_pfns[0] |= 1ULL << 60; break;
        case 46: source.tables[4] = source.tables[0]; source.table_count = 5; break;
        case 47: source.tables[0].path = 1; break;
        case 48: source.tables[0].address ^= 0x1000; break;
        case 49: current_thread += 0x1000; break;
        case 50: source.thread += 0x1000; break;
        case 51: source.tables[3].level = 2; break;
        case 52: source.tables[3].path ^= 1; break;
        case 53: source.tables[3].verified = false; break;
        }
        const u32 windows_before = WindowsCalls();
        std::array<u8, 0x3B0> output; output.fill(0xA5);
        Check("root read rejects stale authority invalid pin proofs and root context without returning bytes",
            !ReadFrozenNativeLaunchStack(cpu, kLow, output.data(), 8) && data_reads == 0 &&
            std::all_of(output.begin(), output.end(), [](u8 value) { return value == 0xA5; }));
        if (fault == 25) Check("failed real late-prefix authorization prevents every physical read", native_reads == 0);
        Check("every late rejection avoids Windows MM process and recursive VA reads",
            WindowsCalls() == windows_before && invalid_calls == 0);
        source = saved; EndRootRead();
    }
    for (u32 fault = 0; fault < 7; ++fault) {
        StartRootRead(); std::array<u8, 0x3B0> output{};
        u64 address = kLow; u32 bytes = 8; void* destination = output.data();
        if (fault == 0) address = kLow - 1;
        if (fault == 1) address = kHigh - 4;
        if (fault == 2) address = ~u64{0} - 3;
        if (fault == 3) bytes = 0;
        if (fault == 4) bytes = 0x3B1;
        if (fault == 5) bytes = ~u32{0};
        if (fault == 6) destination = nullptr;
        Check("raw stack and maximum transfer bounds are checked before any physical read",
            !ReadFrozenNativeLaunchStack(cpu, address, destination, bytes) && native_reads == 0);
        EndRootRead();
    }
}
void RootReadPhysicalFailures() {
    for (u32 fault = 0; fault < 8; ++fault) {
        StartRootRead();
        if (fault == 0) tables[0][256] = 0x9000 | 3;
        if (fault == 1) tables[3][32] &= ~2ULL;
        if (fault == 2) { tables[0][256] |= 4; tables[1][0] |= 4; tables[2][0] |= 4; tables[3][32] |= 4; }
        if (fault == 3) tables[3][32] ^= 0x1000;
        if (fault == 4) tables[3][32] |= 8;
        if (fault == 5) tables[0][kSelf] ^= 0x1000;
        if (fault == 6) tables[0][256] |= 8;
        if (fault == 7) denied_frame = kRoot;
        std::array<u8, 8> output{};
        Check("actual physical walker rejects unpinned tables PFN drift permissions cache and protected frames",
            !ReadFrozenNativeLaunchStack(cpu, kLow, output.data(), 8) && data_reads == 0 && unknown_reads == 0);
        EndRootRead();
    }
    for (u32 point = 1; point <= 11; ++point) {
        StartRootRead(); fail_native_read = point;
        std::array<u8, 0x3B0> output{};
        Check("every physical table or payload read failure retains owned source resources",
            !ReadFrozenNativeLaunchStack(cpu, kLow + 0xF80, output.data(), static_cast<u32>(output.size())) && allocated.size() == 1);
        EndRootRead();
    }
    StartRootRead(); std::array<u8, 0x3B0> output{};
    Check("late identity sweep baseline uses the actual reader", ReadFrozenNativeLaunchStack(cpu, kLow, output.data(), 8));
    const u32 checks_count = late_checks; EndRootRead();
    for (u32 point = 1; point <= checks_count; ++point) {
        StartRootRead(); fail_late_check = point;
        Check("authorization is rechecked around every physical walk and the final payload transfer",
            !ReadFrozenNativeLaunchStack(cpu, kLow, output.data(), 8) && allocated.size() == 1);
        EndRootRead();
    }
    StartRootRead(); short_native_read = 1;
    Check("short successful physical reads cannot authorize stale table values",
        !ReadFrozenNativeLaunchStack(cpu, kLow, output.data(), 8));
    EndRootRead();
}
void ReturnRangePositive() {
    for (const u32 count : {3U, 4U}) {
        SetReturnRanges(count); StartRootRead();
        const auto& source = cpu.NativeLaunchSource;
        Check("actual source preparation pins every requested native return resource",
            source.range_count == count && source.range_epoch == kEpoch && allocated.size() == 1 + count &&
            source.ranges[0].input.flags == 5 && source.ranges[0].locked && source.ranges[0].pages == 1);
        if (count == 4) Check("an unaligned 0x2000-byte range has exactly three pinned pages",
            source.ranges[3].pages == 3 && source.ranges[3].pfns[2] == 0x11A);
        const auto before = WindowsCalls();
        Check("late root authenticates the frozen return mappings by physical page walks",
            ValidateFrozenNativeLaunchReturnMappings(cpu) && table_reads != 0 && data_reads == 0 &&
            WindowsCalls() == before && unknown_reads == 0);
        denied_frame = 0x108000;
        Check("return mapping proofs never read protected native resource payloads",
            ValidateFrozenNativeLaunchReturnMappings(cpu) && data_reads == 0);
        const auto saved = cpu.NativeLaunchSource;
        for (auto& range : cpu.NativeLaunchSource.ranges) if (range.locked) range.mdl = reinterpret_cast<void*>(1);
        Check("late return mapping validation never dereferences original Windows MDLs or aliases",
            ValidateFrozenNativeLaunchReturnMappings(cpu));
        cpu.NativeLaunchSource = saved;
        EndRootRead(); return_count = 0;
    }
    for (const u32 count : {0U, 1U, 2U}) {
        SetReturnRanges(count); StartRootRead();
        std::array<u8, 8> output{};
        Check("the independent stack reader does not require recovery resources",
            ReadFrozenNativeLaunchStack(cpu, kLow, output.data(), 8));
        Check("fewer than three frozen return ranges cannot authorize native recovery",
            !ValidateFrozenNativeLaunchReturnMappings(cpu));
        EndRootRead(); return_count = 0;
    }
}
void ReturnRangeFailures() {
    for (u32 fault = 0; fault < 9; ++fault) {
        SetReturnRanges(); Initialize();
        if (fault == 0) return_count = 5;
        if (fault == 1) return_inputs[0].base = 0;
        if (fault == 2) return_inputs[0].bytes = 0;
        if (fault == 3) return_inputs[0].bytes = 0x2001;
        if (fault == 4) return_inputs[0].flags = 1;
        if (fault == 5) return_inputs[0].flags = 7;
        if (fault == 6) return_inputs[0].base = 0x0000800000000000ULL;
        if (fault == 7) { return_inputs[0].base = ~u64{0} - 3; return_inputs[0].bytes = 8; }
        if (fault == 8) tables[3][40] |= knhv::kNativePagingNx;
        Check("invalid return source ranges never publish or leak partial pinning",
            !PrepareNativeLaunchSource(cpu) && allocated.empty() && !cpu.NativeLaunchSource.ready);
        if (!allocated.empty()) Cleanup();
        return_count = 0;
    }
    for (u32 kind = 0; kind < 5; ++kind) for (u32 point = 1; point <= (kind == 4 ? 1U : 4U); ++point) {
        SetReturnRanges(); Initialize();
        if (kind == 0) fail_allocate = point;
        if (kind == 1) fail_probe = point;
        if (kind == 2) { fail_probe = point; partial_probe = true; }
        if (kind == 3) fail_pfn = point;
        if (kind == 4) fail_map = point;
        Check("return resource and stack pin failures release every actual MDL",
            !PrepareNativeLaunchSource(cpu) && allocated.empty() && invalid_calls == 0);
        if (!allocated.empty()) Cleanup();
        return_count = 0;
    }
    for (u32 fault = 0; fault < 12; ++fault) {
        SetReturnRanges(); StartRootRead();
        const auto saved = cpu.NativeLaunchSource;
        if (fault == 0) ++cpu.NativeLaunchSource.range_epoch;
        if (fault == 1) cpu.NativeLaunchSource.range_count = 2;
        if (fault == 2) ++return_inputs[0].base;
        if (fault == 3) ++return_inputs[1].bytes;
        if (fault == 4) return_inputs[0].flags = 3;
        if (fault == 5) cpu.NativeLaunchSource.ranges[0].locked = false;
        if (fault == 6) cpu.NativeLaunchSource.ranges[1].pfns[0] ^= 1;
        if (fault == 7) tables[3][40] |= knhv::kNativePagingNx;
        if (fault == 8) tables[3][44] &= ~2ULL;
        if (fault == 9) tables[3][48] |= 8;
        if (fault == 10) late_valid = false;
        if (fault == 11) cpu.NativeLaunchSource.stack_locked = false;
        Check("late return mappings reject stale ranges epochs PFNs and changed permissions",
            !ValidateFrozenNativeLaunchReturnMappings(cpu) && data_reads == 0);
        cpu.NativeLaunchSource = saved; EndRootRead(); return_count = 0;
    }
    SetReturnRanges(); Initialize();
    Check("pre-freeze range drift starts with pinned return resources", PrepareNativeLaunchSource(cpu));
    Bound(); ++return_inputs[0].base;
    knhv::NativeLaunchStackGuard guard{};
    Check("frozen stack validation refuses changed recovery resource identities",
        !ValidateFrozenNativeLaunchSource(cpu, guard) && guard.epoch == 0 && cpu.NativeLaunchSource.range_epoch == 0);
    Cleanup(); return_count = 0;
    SetReturnRanges(4); StartRootRead();
    cpu.NativeLaunchSource.ranges[3].pfns[2] ^= 1;
    Check("late proof checks the final PFN of a three-page return resource",
        !ValidateFrozenNativeLaunchReturnMappings(cpu));
    cpu.NativeLaunchSource.ranges[3].pfns[2] ^= 1;
    EndRootRead(); return_count = 0;
}
}
