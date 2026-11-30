#pragma once

#include "knhv_abi.h"

namespace knhv {

constexpr u64 kNativeCr4Cet = 1ULL << 23;

struct NativeCetState {
    u64 cr4;
    u64 s_cet;
    u64 ssp;
    u64 interrupt_ssp_table;
};

struct NativeCetStatePair {
    NativeCetState root{};
    NativeCetState guest{};
};

inline u64 SelectNativeRootCr4(u64 source, bool owned) {
    return owned ? source & ~kNativeCr4Cet : source;
}

inline bool BuildNativeCetStatePair(const NativeCetState& source, bool owned,
    u64 fixed0, u64 fixed1, NativeCetStatePair& pair) {
    pair = {};
    const u64 root_cr4 = SelectNativeRootCr4(source.cr4, owned);
    if ((root_cr4 & fixed0) != fixed0 || (root_cr4 & ~fixed1) != 0 ||
        (owned && (source.s_cet & 7U) != 0)) return false;
    pair.guest = source;
    pair.root = owned ? NativeCetState{root_cr4, 0, 0, 0} : source;
    return true;
}

}  // namespace knhv
