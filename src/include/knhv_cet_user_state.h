#pragma once

#include "knhv_xstate_layout.h"

#include <cstring>

namespace knhv {
struct CetUserState { u64 control = 0, pl3_ssp = 0; };
struct CetUserContract {
    u32 linear_bits = 48;
    bool shadow_stack = false, ibt = false, preserved = false;
};
namespace cet_user_state_detail {
inline bool IsCanonical(u64 value, u32 bits) {
    if (bits != 48 && bits != 57) return false;
    const u64 upper = value >> (bits - 1);
    return upper == 0 || upper == (~u64{0} >> (bits - 1));
}
}  // namespace cet_user_state_detail

inline bool IsCetUserControlValid(u64 value, const CetUserContract& contract) {
    const u64 allowed = (contract.shadow_stack ? 3ULL : 0) |
        (contract.ibt ? (~0x3FFULL | 0x3CULL) : 0);
    return (value & ~allowed) == 0 && (value & 0xC00U) != 0xC00U &&
        cet_user_state_detail::IsCanonical(value, contract.linear_bits);
}
inline bool IsCetPl3SspValid(u64 value, u32 linear_bits) {
    return (value & 3U) == 0 && cet_user_state_detail::IsCanonical(value, linear_bits);
}
inline bool IsCetUserStateSafe(const CetUserState& value, const CetUserContract& contract) {
    return IsCetUserControlValid(value.control, contract) &&
        IsCetPl3SspValid(value.pl3_ssp, contract.linear_bits) &&
        (value.pl3_ssp == 0 || contract.shadow_stack) &&
        ((value.control == 0 && value.pl3_ssp == 0) || contract.preserved);
}

struct CetUserImageSource {
    const XstateCapabilities* capabilities = nullptr;
    u64 user = 0, supervisor = 0;
    u32 capacity = 0;
    CetUserContract contract{};
};
namespace cet_user_state_detail {
constexpr u64 kCetUserBit = 1ULL << 11;
constexpr u64 kCompactedBit = 1ULL << 63;
constexpr u32 kStateBitmapOffset = 512, kCompactedBitmapOffset = 520;
constexpr u32 kReservedOffset = 528, kPayloadOffset = 576;

inline u64 ReadWord(const u8* bytes, u32 offset) {
    u64 value = 0;
    std::memcpy(&value, bytes + offset, sizeof(value));
    return value;
}
inline void WriteWord(u8* bytes, u32 offset, u64 value) {
    std::memcpy(bytes + offset, &value, sizeof(value));
}

inline bool ComponentOffset(const CetUserImageSource& source, const void* image, u32& offset) {
    if (image == nullptr || (reinterpret_cast<u64>(image) & 63U) != 0 ||
        source.capacity < kPayloadOffset || source.capabilities == nullptr ||
        !source.contract.preserved ||
        (source.contract.linear_bits != 48 && source.contract.linear_bits != 57) ||
        (source.supervisor & kCetUserBit) == 0) return false;
    const auto& caps = *source.capabilities;
    if ((caps.instruction_features & 8U) == 0) return false;
    const auto& cet = caps.components[11];
    if (cet.size != 16 || cet.standard_offset != 0 || (cet.flags & ~3U) != 0 ||
        (cet.flags & 1U) == 0) return false;
    XstateLayout layout{};
    if (ComputeXstateLayout(caps, source.user, source.supervisor, layout) != XstateStatus::Success ||
        source.capacity < layout.compacted_bytes ||
        reinterpret_cast<u64>(image) > ~u64{0} - layout.compacted_bytes) return false;
    u32 cursor = kPayloadOffset;
    const u64 selected = source.user | source.supervisor;
    for (u32 index = 2; index <= 11; ++index) {
        if ((selected & (1ULL << index)) == 0) continue;
        const auto& component = caps.components[index];
        if ((component.flags & 2U) != 0) cursor = (cursor + 63U) & ~63U;
        if (index == 11) {
            offset = cursor;
            return true;
        }
        cursor += component.size;
    }
    return false;
}

inline bool DecodeImage(const CetUserImageSource& source, const void* image,
    u32& offset, u64& bitmap, CetUserState& state) {
    if (!ComponentOffset(source, image, offset)) return false;
    const auto* bytes = static_cast<const u8*>(image);
    const u64 selected = source.user | source.supervisor;
    bitmap = ReadWord(bytes, kStateBitmapOffset);
    if ((bitmap & ~selected) != 0 ||
        ReadWord(bytes, kCompactedBitmapOffset) != (kCompactedBit | selected)) return false;
    for (u32 index = kReservedOffset; index < kPayloadOffset; ++index) {
        if (bytes[index] != 0) return false;
    }
    // init state ignores stale component bytes, including invalid old MSR values
    state = {};
    if ((bitmap & kCetUserBit) != 0) {
        state = {ReadWord(bytes, offset), ReadWord(bytes, offset + 8)};
    }
    return IsCetUserStateSafe(state, source.contract);
}
}  // namespace cet_user_state_detail

inline bool ReadPrivateCetUserState(const CetUserImageSource& source, const void* image,
    CetUserState& result) {
    u32 offset = 0;
    u64 bitmap = 0;
    CetUserState value{};
    if (!cet_user_state_detail::DecodeImage(source, image, offset, bitmap, value)) return false;
    result = value;
    return true;
}
inline bool WritePrivateCetUserState(const CetUserImageSource& source, void* image,
    const CetUserState& replacement) {
    const CetUserState value = replacement;
    if (!IsCetUserStateSafe(value, source.contract)) return false;
    u32 offset = 0;
    u64 bitmap = 0;
    CetUserState original{};
    if (!cet_user_state_detail::DecodeImage(source, image, offset, bitmap, original)) return false;
    using namespace cet_user_state_detail;
    bitmap = value.control == 0 && value.pl3_ssp == 0 ? bitmap & ~kCetUserBit : bitmap | kCetUserBit;
    auto* bytes = static_cast<u8*>(image);
    WriteWord(bytes, offset, value.control);
    WriteWord(bytes, offset + 8, value.pl3_ssp);
    WriteWord(bytes, kStateBitmapOffset, bitmap);
    return true;
}
}  // namespace knhv
