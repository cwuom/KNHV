#pragma once

#include "knhv_abi.h"

namespace knhv {
constexpr u64 kNativeCallStackBytes = 0x200;
constexpr u64 kNativeCallReturnRspOffset = 0x10;
constexpr u64 kNativeCallFrameOffset = 0x40;
constexpr u64 kNativeCallIretBytes = 0x28;
constexpr u64 kNativeCallSpillOffset = kNativeCallFrameOffset + kNativeCallIretBytes;
constexpr u64 kNativeCallSpillBytes = 0x100;
constexpr u64 kNativeCallUsedEnd = kNativeCallSpillOffset + kNativeCallSpillBytes;
constexpr u64 kNativeCallMappedBytes = kNativeCallStackBytes + sizeof(u64);
static_assert(kNativeCallSpillOffset == 0x68 && kNativeCallUsedEnd == 0x168);
static_assert(kNativeCallUsedEnd <= kNativeCallStackBytes);

struct NativeCallLayout {
    u64 stack_base = 0, iret_frame = 0, spill = 0, used_end = 0, caller_return = 0, mapping_end = 0;
    u64 return_rsp = 0;
};

constexpr bool IsNativeCallUpperAddress(u64 address, u32 linear_bits) {
    if (linear_bits != 48 && linear_bits != 57) return false;
    const u64 upper = ~u64{0} << (linear_bits - 1);
    return (address & upper) == upper;
}

constexpr bool BuildNativeCallLayout(u64 rsp, u32 linear_bits, NativeCallLayout& output) {
    output = {};
    if ((rsp & 0xFU) != 8 || !IsNativeCallUpperAddress(rsp, linear_bits) ||
        rsp > ~u64{0} - kNativeCallMappedBytes || !IsNativeCallUpperAddress(rsp + kNativeCallMappedBytes, linear_bits)) return false;
    output = {rsp, rsp + kNativeCallFrameOffset, rsp + kNativeCallSpillOffset, rsp + kNativeCallUsedEnd,
        rsp + kNativeCallStackBytes, rsp + kNativeCallMappedBytes, rsp + kNativeCallReturnRspOffset};
    return true;
}

constexpr bool IsNativeCallSource(u64 instruction, u64 continuation, u32 length, u64 expected_instruction, u64 expected_continuation) {
    return expected_instruction != 0 && expected_instruction <= ~u64{0} - 3 && length == 3 &&
        expected_continuation == expected_instruction + 3 && instruction == expected_instruction && continuation == expected_continuation;
}
}  // namespace knhv
