#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_nested_entry.h"
#include "knhv_native_vmcs_region.h"
#include "../src/nested/nested_internal.h"

#include <array>
#include <cstring>
#include <memory>

namespace knhv_tests {
namespace {

using namespace knhv;

struct PersistenceFixture {
    std::array<u8, 0x30000> bytes{};
    NestedVcpu cpus[2]{};
    bool reject_write = false;
    bool reject_read = false;
    bool native = false;
    bool short_read = false;
    bool short_write = false;
    NativeMemoryStatus backend_status = NativeMemoryStatus::Success;
    VmxOpcode active_opcode = VmxOpcode::Vmxoff;
    NestedEntryCoordinator owners[2]{};
    nested_internal::NativeOperandContext operands{};
    NativeGuestResult transfer{};
    static constexpr u64 kOperand = 0x100;
    static constexpr u64 kRegion = 0x4000;

    PersistenceFixture() {
        NestedCapabilities caps{};
        InitializeNestedCapabilities(&caps);
        NestedMemory memory{this, Translate, Read, Write};
        NestedAdmissionDecision admission{};
        BuildSyntheticNestedAdmission(1, &admission);
        for (u32 index = 0; index < 2; ++index) {
            InitializeNestedVcpu(&cpus[index], &caps, &memory);
            BindNestedAdmission(&cpus[index], &admission);
            cpus[index].vmxe_enabled = 1;
            BindNestedEntryCoordinator(owners[index], cpus[index], 1, index);
            const u64 vmxon = 0x2000 + index * 0x1000;
            Store(vmxon, u32{1});
            Point(index, VmxOpcode::Vmxon, vmxon);
        }
        Store(kRegion, u32{1});
    }

    template<typename T> void Store(u64 offset, T value) {
        std::memcpy(bytes.data() + offset, &value, sizeof(value));
    }
    static bool Translate(void*, u64 linear, u64* physical, u32) {
        *physical = linear;
        return linear < 0x30000;
    }
    static bool Read(void* context, u64 address, void* target, u32 length) {
        auto& self = *static_cast<PersistenceFixture*>(context);
        if (address >= self.bytes.size() || length > self.bytes.size() - address ||
            (self.reject_read && address >= kRegion + 8)) return false;
        std::memcpy(target, self.bytes.data() + address, length);
        return true;
    }
    static bool Write(void* context, u64 address, const void* source, u32 length) {
        auto& self = *static_cast<PersistenceFixture*>(context);
        if (self.reject_write || address >= self.bytes.size() || length > self.bytes.size() - address) return false;
        std::memcpy(self.bytes.data() + address, source, length);
        return true;
    }
    NestedResult Run(u32 cpu, const VmxInstruction& instruction) {
        if (native) {
            active_opcode = instruction.opcode;
            operands = {this, Read, WriteLinear, ReadHeader, false};
            operands.read_vmcs_region = ReadStorage;
            operands.write_vmcs_region = WriteStorage;
            NestedEntryTicket ticket{};
            return nested_internal::DispatchNestedPreparedWithOperands(owners[cpu], &instruction, ticket, &operands);
        }
        return DispatchNestedInstruction(&cpus[cpu], &instruction);
    }
    static bool WriteLinear(void* context, u64 address, u64 value) {
        return Write(context, address, &value, sizeof(value));
    }
    static bool ReadHeader(void* context, u64 address, u32* revision) {
        return (address & 0xFFFU) == 0 && address <= 0x2F000 &&
            Read(context, address, revision, sizeof(*revision));
    }
    static NativeMemoryResult PhysicalRead(void* context, const NativePhysicalSpan* spans,
        u32 count, void* target, u32 length) {
        auto& self = *static_cast<PersistenceFixture*>(context);
        if (count != 1 || spans[0].length != length || spans[0].cache_type != 6)
            return {NativeMemoryStatus::InvalidRange, 0};
        if (self.backend_status != NativeMemoryStatus::Success) return {self.backend_status, 0};
        const u32 actual = self.short_read ? length - 1 : length;
        return Read(context, spans[0].address, target, actual) ?
            NativeMemoryResult{NativeMemoryStatus::Success, actual} : NativeMemoryResult{NativeMemoryStatus::HostFailure, 0};
    }
    static NativeMemoryResult PhysicalWrite(void* context, const NativePhysicalSpan* spans,
        u32 count, const void* source, u32 length) {
        auto& self = *static_cast<PersistenceFixture*>(context);
        if (count != 1 || spans[0].length != length || spans[0].cache_type != 6)
            return {NativeMemoryStatus::InvalidRange, 0};
        if (self.backend_status != NativeMemoryStatus::Success) return {self.backend_status, 0};
        const u32 actual = self.short_write ? length - 1 : length;
        return Write(context, spans[0].address, source, actual) ?
            NativeMemoryResult{NativeMemoryStatus::Success, actual} : NativeMemoryResult{NativeMemoryStatus::HostFailure, 0};
    }
    NativeGuestIo Io() { return {this, nullptr, PhysicalRead, PhysicalWrite, nullptr}; }
    static bool ReadStorage(void* context, u64 address, void* target, u32 length) {
        auto& self = *static_cast<PersistenceFixture*>(context);
        self.transfer = ReadNativeVmcsRegion(self.Io(), self.active_opcode, address, target, length);
        return self.transfer.outcome == NativeGuestOutcome::Success;
    }
    static bool WriteStorage(void* context, u64 address, const void* source, u32 length) {
        auto& self = *static_cast<PersistenceFixture*>(context);
        self.transfer = WriteNativeVmcsRegion(self.Io(), self.active_opcode, address, source, length);
        return self.transfer.outcome == NativeGuestOutcome::Success;
    }
    NestedResult Point(u32 cpu, VmxOpcode opcode, u64 region = kRegion) {
        Store(kOperand, region);
        auto instruction = NestedFixture::Instruction(opcode);
        instruction.linear_operand = kOperand;
        return Run(cpu, instruction);
    }
    bool Put(u32 cpu, u32 field, u64 value) {
        auto instruction = NestedFixture::Instruction(VmxOpcode::Vmwrite);
        instruction.encoding = field;
        instruction.source = value;
        return Run(cpu, instruction).status == HvStatus::Success;
    }
    bool Has(u32 cpu, u32 field, u64 expected) {
        auto instruction = NestedFixture::Instruction(VmxOpcode::Vmread);
        instruction.encoding = field;
        instruction.flags = kInstructionOperandIsRegister;
        const auto result = Run(cpu, instruction);
        return result.status == HvStatus::Success && result.value == expected;
    }
};

void CheckMigration(TestState& state, bool native) {
    auto fixture = std::make_unique<PersistenceFixture>();
    auto& f = *fixture;
    f.native = native;
    if (native) for (auto& cpu : f.cpus) cpu.memory = {};
    const bool loaded = f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success;
    const bool written = f.Put(0, kVmcsFieldGuestRip, 0x12345678) &&
        f.Put(0, kVmcsFieldTscOffset, 0x1234567887654321ULL);
    const bool cleared = f.Point(0, VmxOpcode::Vmclear).status == HvStatus::Success;
    const bool migrated = f.Point(1, VmxOpcode::Vmptrld).status == HvStatus::Success;
    Check(state, "cleared VMCS fields survive migration to another logical CPU",
        loaded && written && cleared && migrated && f.Has(1, kVmcsFieldGuestRip, 0x12345678) &&
        f.Has(1, kVmcsFieldTscOffset, 0x1234567887654321ULL));
    const bool changed = f.Put(1, kVmcsFieldGuestRip, 0x87654321) &&
        f.Point(1, VmxOpcode::Vmclear).status == HvStatus::Success;
    Check(state, "return migration reloads the newer state instead of an old CPU cache",
        changed && f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success &&
        f.Has(0, kVmcsFieldGuestRip, 0x87654321));
    const bool off = f.Point(0, VmxOpcode::Vmclear).status == HvStatus::Success &&
        f.Run(0, NestedFixture::Instruction(VmxOpcode::Vmxoff)).status == HvStatus::Success;
    Check(state, "cleared VMCS state survives VMXOFF and VMXON while launch state stays clear",
        off && f.Point(0, VmxOpcode::Vmxon, 0x2000).status == HvStatus::Success &&
        f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success &&
        f.Has(0, kVmcsFieldGuestRip, 0x87654321) &&
        f.Run(0, NestedFixture::Instruction(VmxOpcode::Vmresume)).instruction_error == 5);
}

void CheckReuse(TestState& state, bool native) {
    auto fixture = std::make_unique<PersistenceFixture>();
    auto& f = *fixture;
    f.native = native;
    bool reused = true;
    for (u32 index = 0; index < 24; ++index) {
        const u64 region = PersistenceFixture::kRegion + index * 0x1000;
        f.Store(region, u32{1});
        reused &= f.Point(0, VmxOpcode::Vmptrld, region).status == HvStatus::Success &&
            f.Put(0, kVmcsFieldGuestRip, 0x1000 + index) &&
            f.Point(0, VmxOpcode::Vmclear, region).status == HvStatus::Success;
    }
    Check(state, "sequentially cleared VMCS regions do not consume the active slot capacity",
        reused && f.cpus[0].vmcs_count == 0 && f.cpus[0].current_vmcs_gpa == ~u64{0});
}

void CheckBackendClassification(TestState& state) {
    for (const auto status : {NativeMemoryStatus::Reentrant, NativeMemoryStatus::UnsupportedCache}) {
        auto fixture = std::make_unique<PersistenceFixture>();
        auto& f = *fixture;
        f.native = true;
        const bool loaded = f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success &&
            f.Put(0, kVmcsFieldGuestRip, 0x2345);
        f.backend_status = status;
        const auto result = f.Point(0, VmxOpcode::Vmclear);
        const auto expected = status == NativeMemoryStatus::Reentrant ?
            NativeGuestOutcome::Retry : NativeGuestOutcome::Unsupported;
        Check(state, "VMCS storage retains backend failure classification without consuming the owner",
            loaded && result.status == HvStatus::Busy && f.operands.failed &&
            f.transfer.backend == status && f.transfer.outcome == expected &&
            f.cpus[0].current_vmcs_gpa == PersistenceFixture::kRegion &&
            f.Has(0, kVmcsFieldGuestRip, 0x2345));
    }
}

void CheckWriteFailure(TestState& state) {
    auto fixture = std::make_unique<PersistenceFixture>();
    auto& f = *fixture;
    const bool loaded = f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success &&
        f.Put(0, kVmcsFieldGuestRip, 0xABCDEF);
    f.reject_write = true;
    const auto failed = f.Point(0, VmxOpcode::Vmclear);
    Check(state, "failed VMCLEAR writeback retains the current VMCS and its live fields",
        loaded && failed.status != HvStatus::Success &&
        f.cpus[0].current_vmcs_gpa == PersistenceFixture::kRegion &&
        f.Has(0, kVmcsFieldGuestRip, 0xABCDEF));
}

void CheckNativeFailures(TestState& state) {
    for (const bool short_transfer : {false, true}) {
        auto fixture = std::make_unique<PersistenceFixture>();
        auto& f = *fixture;
        f.native = true;
        const bool loaded = f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success &&
            f.Put(0, kVmcsFieldGuestRip, 0x55667788);
        f.reject_write = !short_transfer;
        f.short_write = short_transfer;
        const auto failed = f.Point(0, VmxOpcode::Vmclear);
        const bool failed_io = f.operands.failed && f.transfer.outcome == NativeGuestOutcome::HostFailure;
        Check(state, "native failed or short VMCLEAR write retains the complete live owner",
            loaded && failed.status == HvStatus::Busy && failed.rflags == 0 && failed_io &&
            f.cpus[0].current_vmcs_gpa == PersistenceFixture::kRegion && f.cpus[0].vmcs_count == 1 &&
            f.Has(0, kVmcsFieldGuestRip, 0x55667788));
        f.reject_write = f.short_write = false;
        Check(state, "native VMCLEAR can retry after the backend failed without losing fields",
            f.Point(0, VmxOpcode::Vmclear).status == HvStatus::Success &&
            f.Point(1, VmxOpcode::Vmptrld).status == HvStatus::Success &&
            f.Has(1, kVmcsFieldGuestRip, 0x55667788));
    }
    for (const bool short_transfer : {false, true}) {
        auto fixture = std::make_unique<PersistenceFixture>();
        auto& f = *fixture;
        f.native = true;
        const u64 other = PersistenceFixture::kRegion + 0x1000;
        f.Store(other, u32{1});
        const bool previous = f.Point(0, VmxOpcode::Vmptrld, other).status == HvStatus::Success &&
            f.Put(0, kVmcsFieldGuestRip, 0xAABBCCDD);
        f.reject_read = !short_transfer;
        f.short_read = short_transfer;
        const auto failed = f.Point(0, VmxOpcode::Vmptrld);
        const bool failed_io = f.operands.failed;
        Check(state, "native failed or short VMPTRLD read preserves the previously current VMCS",
            previous && failed.status == HvStatus::Busy && failed.rflags == 0 && failed_io &&
            f.cpus[0].current_vmcs_gpa == other && f.cpus[0].vmcs_count == 1 &&
            f.Has(0, kVmcsFieldGuestRip, 0xAABBCCDD));
    }
}

void CheckRegionIntegrity(TestState& state) {
    for (const u32 corrupt : {16U, 20U, 24U, 40U}) {
        auto fixture = std::make_unique<PersistenceFixture>();
        auto& f = *fixture;
        f.native = true;
        f.Store(PersistenceFixture::kRegion + 4, u32{0xAABBCCDD});
        const bool stored = f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success &&
            f.Put(0, kVmcsFieldGuestRip, 0xBEEF) && f.Point(0, VmxOpcode::Vmclear).status == HvStatus::Success;
        u64 header = 0;
        std::memcpy(&header, f.bytes.data() + PersistenceFixture::kRegion, sizeof(header));
        Check(state, "VMCS storage preserves the revision and abort indicator",
            stored && header == 0xAABBCCDD00000001ULL);
        f.bytes[PersistenceFixture::kRegion + corrupt] ^= 0x80;
        const auto rejected = f.Point(1, VmxOpcode::Vmptrld);
        Check(state, "damaged VMCS version size checksum or payload cannot become a fresh successful VMCS",
            rejected.status == HvStatus::RecoveryRequired && f.cpus[1].current_vmcs_gpa == ~u64{0} &&
            f.cpus[1].vmcs_count == 0);
    }
    auto fixture = std::make_unique<PersistenceFixture>();
    auto& f = *fixture;
    u64 buffer = 0;
    Check(state, "native storage refuses writes to the architectural header and non VMCLEAR operations",
        WriteNativeVmcsRegion(f.Io(), VmxOpcode::Vmclear, PersistenceFixture::kRegion, &buffer, sizeof(buffer)).outcome !=
            NativeGuestOutcome::Success &&
        WriteNativeVmcsRegion(f.Io(), VmxOpcode::Vmptrld, PersistenceFixture::kRegion + 8, &buffer, sizeof(buffer)).outcome !=
            NativeGuestOutcome::Success);
}

void CheckNoncurrentClear(TestState& state) {
    auto fixture = std::make_unique<PersistenceFixture>();
    auto& f = *fixture;
    f.native = true;
    const u64 other = PersistenceFixture::kRegion + 0x1000;
    f.Store(other, u32{1});
    const bool prepared = f.Point(0, VmxOpcode::Vmptrld).status == HvStatus::Success &&
        f.Put(0, kVmcsFieldGuestRip, 0x1111) &&
        f.Point(0, VmxOpcode::Vmptrld, other).status == HvStatus::Success &&
        f.Put(0, kVmcsFieldGuestRip, 0x2222);
    f.reject_write = true;
    const auto failed = f.Point(0, VmxOpcode::Vmclear);
    Check(state, "failed clearing a noncurrent active VMCS retains both slots and the current pointer",
        prepared && failed.status == HvStatus::Busy && f.cpus[0].vmcs_count == 2 &&
        f.cpus[0].current_vmcs_gpa == other && f.Has(0, kVmcsFieldGuestRip, 0x2222));
    f.reject_write = false;
    Check(state, "clearing a noncurrent active VMCS preserves current state and transfers only the selected region",
        f.Point(0, VmxOpcode::Vmclear).status == HvStatus::Success && f.cpus[0].vmcs_count == 1 &&
        f.cpus[0].current_vmcs_gpa == other && f.Has(0, kVmcsFieldGuestRip, 0x2222) &&
        f.Point(1, VmxOpcode::Vmptrld).status == HvStatus::Success && f.Has(1, kVmcsFieldGuestRip, 0x1111));
}

void CheckLaunchedClear(TestState& state) {
    NestedFixture f;
    const bool launched = f.Start() && f.EntryState() &&
        f.Run(VmxOpcode::Vmlaunch).action == NestedAction::EnterL2 && f.Exit();
    const bool cleared = f.Point(VmxOpcode::Vmclear, NestedFixture::kVmcsAOperand).status == HvStatus::Success &&
        f.Point(VmxOpcode::Vmptrld, NestedFixture::kVmcsAOperand).status == HvStatus::Success;
    Check(state, "persisted clear discards launch state while retaining the runnable guest and host fields",
        launched && cleared && f.Run(VmxOpcode::Vmresume).instruction_error == 5 &&
        f.ReadField(kVmcsFieldHostRip).value == 0x7000 &&
        f.Run(VmxOpcode::Vmlaunch).action == NestedAction::EnterL2 && f.Exit());
}

void CheckInactiveClearAtCapacity(TestState& state) {
    auto fixture = std::make_unique<PersistenceFixture>();
    auto& f = *fixture;
    f.native = true;
    bool filled = true;
    for (u32 index = 0; index < 16; ++index) {
        const u64 region = PersistenceFixture::kRegion + index * 0x1000;
        f.Store(region, u32{1});
        filled &= f.Point(0, VmxOpcode::Vmptrld, region).status == HvStatus::Success;
    }
    const u64 current = f.cpus[0].current_vmcs_gpa;
    f.Store(0x20000, u32{1});
    Check(state, "clearing a nonresident region needs no spare active VMCS slot",
        filled && f.Point(0, VmxOpcode::Vmclear, 0x20000).status == HvStatus::Success &&
        f.cpus[0].current_vmcs_gpa == current && f.cpus[0].vmcs_count == 16);
}

}  // namespace

void RunNestedPersistenceContract(TestState& state) {
    CheckMigration(state, false);
    CheckMigration(state, true);
    CheckReuse(state, false);
    CheckReuse(state, true);
    CheckWriteFailure(state);
    CheckNativeFailures(state);
    CheckRegionIntegrity(state);
    CheckBackendClassification(state);
    CheckNoncurrentClear(state);
    CheckLaunchedClear(state);
    CheckInactiveClearAtCapacity(state);
}

}  // namespace knhv_tests
