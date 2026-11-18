#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

namespace knhv::preflight {

constexpr unsigned kAffinityBits = sizeof(KAFFINITY) * 8U;
constexpr auto kGroupOffset =
    offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group);
constexpr auto kGroupInfoOffset =
    kGroupOffset + offsetof(GROUP_RELATIONSHIP, GroupInfo);

struct LogicalProcessor {
    WORD group = 0;
    std::uint32_t number = 0;
    std::uint32_t index = 0;

    bool operator==(const LogicalProcessor& other) const noexcept {
        return group == other.group && number == other.number &&
               index == other.index;
    }
};

inline bool DecodeActiveProcessorTopology(
    const void* record, std::size_t byte_count, WORD expected_groups,
    std::vector<LogicalProcessor>& processors) {
    if (record == nullptr || byte_count < kGroupInfoOffset ||
        expected_groups == 0) {
        return false;
    }

    const auto* bytes = static_cast<const std::uint8_t*>(record);
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX header{};
    GROUP_RELATIONSHIP groups{};
    std::memcpy(&header, bytes, kGroupOffset);
    std::memcpy(&groups, bytes + kGroupOffset, kGroupInfoOffset - kGroupOffset);
    if (header.Relationship != RelationGroup || header.Size != byte_count ||
        groups.ActiveGroupCount != expected_groups ||
        groups.ActiveGroupCount > groups.MaximumGroupCount ||
        expected_groups > (byte_count - kGroupInfoOffset) / sizeof(PROCESSOR_GROUP_INFO)) {
        return false;
    }

    std::vector<LogicalProcessor> decoded;
    for (WORD group = 0; group < expected_groups; ++group) {
        PROCESSOR_GROUP_INFO info{};
        const auto offset = kGroupInfoOffset + group * sizeof(info);
        std::memcpy(&info, bytes + offset, sizeof(info));
        if (info.ActiveProcessorCount == 0 ||
            info.ActiveProcessorCount > info.MaximumProcessorCount ||
            info.MaximumProcessorCount > kAffinityBits) {
            return false;
        }
        const auto start = decoded.size();
        for (std::uint32_t number = 0; number < kAffinityBits; ++number) {
            if ((info.ActiveProcessorMask & (static_cast<KAFFINITY>(1) << number)) != 0) {
                decoded.push_back({group, number, static_cast<std::uint32_t>(decoded.size())});
            }
        }
        if (decoded.size() - start != info.ActiveProcessorCount) return false;
    }
    processors = std::move(decoded);
    return true;
}

}  // namespace knhv::preflight
