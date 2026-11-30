#pragma once

#include "knhv_abi.h"

namespace knhv { constexpr u32 kNativeTscAuxMsr = 0xC0000103U; }

// only the private root IDT can recover this probe; the output must be resident
// and writable, and a failed read leaves it unchanged
extern "C" bool HvRootReadMsr(knhv::u32 index, knhv::u64* output);
extern "C" bool HvRootWriteTscAux(knhv::u64 value);
