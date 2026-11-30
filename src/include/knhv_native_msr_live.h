#pragma once

#include "knhv_native_msr_transfer.h"
#include "knhv_native_msr_access.h"

namespace knhv {

enum class NativeMsrLiveOrigin : u32 { Normal01, Normal02 };
enum class NativeMsrLiveStatus : u32 { InvalidInput, Success, NoNormalExit, ReadFailed };
constexpr u32 kNativeMsrLiveValues = 12;

struct NativeMsrLiveIdentity {
    u64 capability_generation = 0;
    u64 epoch = 0;
    u64 sequence = 0;
    u64 serial = 0;
    u64 vmcs = 0;
    u32 cpu = ~u32{0};
    u32 model_generation = 0;
    NativeMsrLiveOrigin origin = NativeMsrLiveOrigin::Normal01;
};
struct NativeMsrLiveInput {
    NativeMsrLiveIdentity identity{};
    void* context = nullptr;
    bool (*read_field)(void*, u32, u64&) = nullptr;
    u64 kernel_gs = 0;
    u64 xss = 0;
    u32 exit_controls = 0;
    u32 exit_msr_load_count = 0;
    bool normal_exit = true;
    bool kernel_gs_known = false;
    bool xss_known = false;
    u64 tsc_aux = 0;
    bool tsc_aux_known = false;
    bool tsc_aux_required = false;
    u64 user_cet = 0;
    u64 pl3_ssp = 0;
    bool user_cet_known = false;
    bool pl3_ssp_known = false;
};
struct NativeMsrLiveSnapshot {
    NativeMsrLiveIdentity identity{};
    u64 values[kNativeMsrLiveValues]{};
    u32 known = 0;
    u32 failure_field = ~u32{0};
    NativeMsrLiveStatus status = NativeMsrLiveStatus::InvalidInput;
    bool ready = false;
    u64 tsc_aux = 0;
    bool tsc_aux_known = false;
};

NativeMsrLiveStatus CaptureNativeMsrLive(const NativeMsrLiveInput& input, NativeMsrLiveSnapshot& snapshot);
NativeMsrValueResult ReadNativeMsrLive(const NativeMsrLiveSnapshot& snapshot,
    const NativeMsrLiveIdentity& expected, u32 msr);
bool MatchNativeMsrLiveIdentity(const NativeMsrLiveIdentity& left, const NativeMsrLiveIdentity& right);

template <typename Context>
void SetNativeMsrLiveAssembly(NativeMsrLiveInput& input, const Context& context, bool prefix_valid, bool xss_frame_known) {
    input.kernel_gs = context.GuestKernelGsBase;
    input.xss = context.GuestXss;
    input.kernel_gs_known = prefix_valid;
    input.xss_known = input.kernel_gs_known && xss_frame_known;
}

template <typename Context>
bool ApplyNativeMsrLiveKernelGs(const NativeMsrLiveSnapshot& snapshot, const NativeMsrLiveIdentity& expected, Context& context) {
    const auto value = ReadNativeMsrLive(snapshot, expected, 0xC0000102U);
    if (value.status != NativeMsrValueStatus::Success) return false;
    context.GuestKernelGsBase = value.value;
    return true;
}

}  // namespace knhv
