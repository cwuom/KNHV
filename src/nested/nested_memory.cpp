#include "nested_internal.h"

namespace knhv {
namespace nested_internal {

bool TranslateLinear(const NestedMemory& memory, u64 linear, u32 access,
                     u64* guest_physical) {
    if (guest_physical == nullptr || memory.translate == nullptr) return false;
    return memory.translate(memory.context, linear, guest_physical, access);
}

bool ReadLinear(const NestedMemory& memory, u64 linear, void* buffer,
                u32 length, u32 access) {
    if (buffer == nullptr || length == 0 || memory.read == nullptr ||
        memory.translate == nullptr) {
        return false;
    }
    u8* destination = static_cast<u8*>(buffer);
    u32 remaining = length;
    u64 current = linear;
    while (remaining != 0) {
        u64 guest_physical = 0;
        if (!TranslateLinear(memory, current, access, &guest_physical)) {
            return false;
        }
        // split at the linear page boundary because a guest mapping may
        // translate adjacent linear pages to non-adjacent physical pages
        const u32 page_offset = static_cast<u32>(
            current & (static_cast<u64>(kNestedPageSize) - 1ULL));
        const u32 chunk = (remaining < kNestedPageSize - page_offset)
                              ? remaining
                              : kNestedPageSize - page_offset;
        if (chunk == 0 || !memory.read(memory.context, guest_physical,
                                       destination, chunk)) {
            return false;
        }
        destination += chunk;
        remaining -= chunk;
        if (remaining != 0) {
            if (current > ~static_cast<u64>(0) - chunk) return false;
            current += chunk;
        }
    }
    return true;
}

bool WriteLinearU64(const NestedMemory& memory, u64 linear, u64 value) {
    constexpr u32 width = sizeof(value);
    if (memory.write == nullptr || linear > ~0ULL - (width - 1U)) {
        return false;
    }
    const u32 offset = static_cast<u32>(linear & (kNestedPageSize - 1U));
    const u32 available = kNestedPageSize - offset;
    const u32 first_length = width < available ? width : available;
    const u32 second_length = width - first_length;
    constexpr u32 access = static_cast<u32>(NestedMemoryAccess::Write);
    u64 first_physical = 0;
    u64 second_physical = 0;
    // resolve both pages before modifying either page of the operand
    if (!TranslateLinear(memory, linear, access, &first_physical) ||
        (second_length != 0 &&
         !TranslateLinear(memory, linear + first_length, access,
                          &second_physical))) {
        return false;
    }
    // the backing owns write failure semantics after translation succeeds
    const auto* bytes = reinterpret_cast<const u8*>(&value);
    return memory.write(memory.context, first_physical, bytes, first_length) &&
           (second_length == 0 ||
            memory.write(memory.context, second_physical, bytes + first_length,
                         second_length));
}

bool ReadOperandLinear(const NestedVcpu& vcpu, u64 linear, void* buffer,
                       u32 length, NativeOperandContext* operands) {
    if (operands != nullptr) {
        if (operands->failed) return false;
        const bool read = operands->read_linear != nullptr &&
            operands->read_linear(operands->context, linear, buffer, length);
        operands->failed = !read;
        return read;
    }
    return IsLinearRangeCanonical(&vcpu, linear, length) &&
        ReadLinear(vcpu.memory, linear, buffer, length, static_cast<u32>(NestedMemoryAccess::Read));
}

bool WriteOperandU64(const NestedVcpu& vcpu, u64 linear, u64 value, NativeOperandContext* operands) {
    if (operands != nullptr) {
        if (operands->failed) return false;
        const bool written = operands->write_linear_u64 != nullptr &&
            operands->write_linear_u64(operands->context, linear, value);
        operands->failed = !written;
        return written;
    }
    return IsLinearRangeCanonical(&vcpu, linear, sizeof(value)) && WriteLinearU64(vcpu.memory, linear, value);
}

bool ReadOperandRegion(NativeOperandContext& operands, u64 physical, u32* revision) {
    if (operands.failed) return false;
    const bool read = operands.read_region != nullptr &&
        operands.read_region(operands.context, physical, revision);
    operands.failed = !read;
    return read;
}

}  // namespace nested_internal
}  // namespace knhv
