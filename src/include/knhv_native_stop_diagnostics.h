#pragma once
#include "knhv_abi.h"

namespace knhv {
enum class NativeStopReturnStage : u32 {
    NotCalled, Arguments, Owner, Binding, Window, Mapping, Proof, Identity, Ready
};
struct NativeStopReturnDiagnostic {
    NativeStopReturnStage stage = NativeStopReturnStage::NotCalled;
    u32 mapping_status = ~u32{0}, proof_phase = 0, plan_pages = 0;
    u64 guest_cr3 = 0, host_cr3 = 0, rsp = 0, ssp = 0, handoff_attempt = 0;
};
}

// the record belongs to the serialized frozen-stop attempt, never a guest ABI
knhv::NativeStopReturnDiagnostic* NativeStopReturnDiagnosticForCpu(knhv::u32 cpu);
