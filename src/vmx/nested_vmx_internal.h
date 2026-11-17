#pragma once

#include "vmm_internal.h"
#include "knhv_nested.h"
#include "knhv_vmx_decode.h"

namespace knhv_native {

struct DecodedInstruction {
    knhv::VmxInstruction model;
    u8 destination_register;
    u8 writes_register;
    u16 reserved;
    knhv::VmxExitOperandDetails operand;
    bool metadata_read_failed;
};

bool DecodeInstruction(const GuestContext* context, u32 exit_length,
                       u32 exit_reason, DecodedInstruction* decoded);

}  // namespace knhv_native
