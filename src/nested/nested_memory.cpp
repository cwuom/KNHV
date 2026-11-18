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

}  // namespace nested_internal
}  // namespace knhv
