#pragma once

#include "knhv_nested.h"
#include <cstddef>

namespace knhv {

struct NestedEntryCoordinator;

struct NestedEntryTicket {
    NestedEntryTicket() = default;
    NestedEntryTicket(const NestedEntryTicket&) = delete;
    NestedEntryTicket& operator=(const NestedEntryTicket&) = delete;

    const NestedEntryCoordinator* owner = nullptr;
    u64 epoch = 0;
    u64 sequence = 0;
    u32 logical_index = ~u32{0};
};

// the native CPU owner serializes all model access from preparation through completion
struct NestedEntryCoordinator {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    NestedVcpu* vcpu = nullptr;
    u64 epoch = 0;
    u64 sequence = 0;
    u32 logical_index = ~u32{0};
    bool pending = false;
    bool quarantined = false;
    u64 vmxon_gpa = 0;
    u32 generation = 0;
    u32 slot = kNestedVmcsSlots;
    NestedAdmissionDecision admission{};
    VmxOpcode opcode = VmxOpcode::Vmlaunch;
    NestedVmcs12 frozen{};
};

enum class NestedEntryCompletion : u32 { Cancelled, Vmfail, FailedEntry, NormalExit };

bool BindNestedEntryCoordinator(NestedEntryCoordinator& coordinator, NestedVcpu& vcpu,
                                u64 epoch, u32 logical_index);
NestedResult DispatchNestedInstructionPrepared(NestedEntryCoordinator& coordinator,
                                                const VmxInstruction* instruction,
                                                NestedEntryTicket& ticket);
bool CompleteNestedEntry(NestedEntryCoordinator& coordinator, const NestedEntryTicket& ticket,
                         NestedEntryCompletion completion, u32 raw_exit_reason = 0);
bool ValidatePreparedNestedEntry(const NestedEntryCoordinator& coordinator, const NestedEntryTicket& ticket);
bool ValidateQuarantinedNestedEntry(const NestedEntryCoordinator& coordinator, const NestedEntryTicket& ticket);
bool IsNestedEntryQuiescent(const NestedEntryCoordinator& coordinator);

}  // namespace knhv
