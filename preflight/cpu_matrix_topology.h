#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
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

struct ProcessorTopology {
    std::vector<LogicalProcessor> processors;
    std::uint32_t expected_count = 0;
    DWORD error = ERROR_SUCCESS;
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

inline DWORD TopologyQueryError() {
    const DWORD error = GetLastError();
    return error == ERROR_SUCCESS ? ERROR_INVALID_DATA : error;
}

inline ProcessorTopology QueryActiveProcessorTopology() {
    ProcessorTopology topology;
    const WORD group_count = GetActiveProcessorGroupCount();
    topology.expected_count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (topology.expected_count == 0) {
        topology.error = TopologyQueryError();
        return topology;
    }
    if (group_count == 0) {
        topology.error = ERROR_INVALID_DATA;
        return topology;
    }

    DWORD bytes = 0;
    if (GetLogicalProcessorInformationEx(RelationGroup, nullptr, &bytes)) {
        topology.error = ERROR_INVALID_DATA;
        return topology;
    }
    const DWORD size_error = TopologyQueryError();
    if (size_error != ERROR_INSUFFICIENT_BUFFER) {
        topology.error = size_error;
        return topology;
    }
    constexpr auto max_bytes = kGroupInfoOffset +
        (std::numeric_limits<WORD>::max)() * sizeof(PROCESSOR_GROUP_INFO);
    if (bytes < kGroupInfoOffset || bytes > max_bytes) {
        topology.error = ERROR_INVALID_DATA;
        return topology;
    }
    const DWORD capacity = bytes;
    std::vector<KAFFINITY> buffer(
        (static_cast<std::size_t>(capacity) + sizeof(KAFFINITY) - 1U) / sizeof(KAFFINITY));
    if (!GetLogicalProcessorInformationEx(RelationGroup,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buffer.data()), &bytes)) {
        topology.error = TopologyQueryError();
        return topology;
    }
    if (bytes > capacity ||
        !DecodeActiveProcessorTopology(buffer.data(), bytes, group_count, topology.processors)) {
        topology.error = ERROR_INVALID_DATA;
        return topology;
    }
    // compare with the independent total so a partial group list cannot qualify
    if (topology.processors.size() != topology.expected_count) {
        topology.error = ERROR_RETRY;
    }
    return topology;
}

}  // namespace knhv::preflight
