#pragma once

#include "knhv_nested.h"

// fixture-only entry state setup; this header is never part of the driver
namespace knhv {
bool BuildSyntheticNestedAdmission(u64 generation, NestedAdmissionDecision* decision);
NestedResult DispatchNestedInstruction(NestedVcpu* vcpu, const VmxInstruction* instruction);
NestedResult ReflectNestedExit(NestedVcpu* vcpu, const NestedExitRecord* exit_record);
}  // namespace knhv
