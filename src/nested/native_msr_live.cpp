#include "knhv_native_msr_live.h"

namespace knhv {
namespace {

struct Field { u32 msr; u32 field; u32 save_control; };
constexpr Field kFields[] = {
    {0xC0000100U, kVmcsFieldGuestFsBase, 0}, {0xC0000101U, kVmcsFieldGuestGsBase, 0},
    {0x174, kVmcsFieldGuestSysenterCs, 0}, {0x175, kVmcsFieldGuestSysenterEsp, 0},
    {0x176, kVmcsFieldGuestSysenterEip, 0}, {0x1D9, kVmcsFieldGuestDebugctl, 1U << 2},
    {0x277, kVmcsFieldGuestPat, 1U << 18}, {0xC0000080U, kVmcsFieldGuestEfer, 1U << 20},
    {0xC0000102U, ~u32{0}, 0}, {0xDA0, ~u32{0}, 0},
    {0x6A0, ~u32{0}, 0}, {0x6A7, ~u32{0}, 0}
};
static_assert(sizeof(kFields) / sizeof(kFields[0]) == kNativeMsrLiveValues);

bool Valid(const NativeMsrLiveIdentity& id) {
    return id.capability_generation != 0 && id.epoch != 0 && id.serial != 0 && id.cpu != ~u32{0} &&
        id.vmcs != 0 && (id.vmcs & 0xFFFU) == 0 && (id.vmcs >> 52) == 0 &&
        (id.origin == NativeMsrLiveOrigin::Normal01 ||
         (id.origin == NativeMsrLiveOrigin::Normal02 && id.sequence != 0));
}
bool Same(const NativeMsrLiveIdentity& left, const NativeMsrLiveIdentity& right) {
    return left.capability_generation == right.capability_generation && left.epoch == right.epoch &&
        left.sequence == right.sequence && left.serial == right.serial && left.vmcs == right.vmcs &&
        left.cpu == right.cpu && left.model_generation == right.model_generation && left.origin == right.origin;
}

}  // namespace

bool MatchNativeMsrLiveIdentity(const NativeMsrLiveIdentity& left, const NativeMsrLiveIdentity& right) {
    return Valid(left) && Valid(right) && Same(left, right);
}

NativeMsrLiveStatus CaptureNativeMsrLive(const NativeMsrLiveInput& input, NativeMsrLiveSnapshot& snapshot) {
    snapshot = {};
    snapshot.identity = input.identity;
    if (!input.normal_exit) return snapshot.status = NativeMsrLiveStatus::NoNormalExit;
    if (!Valid(input.identity) || input.read_field == nullptr) return snapshot.status;
    if ((input.tsc_aux_known && !input.tsc_aux_required) ||
        (input.tsc_aux_required && (!input.tsc_aux_known || input.tsc_aux > 0xFFFFFFFFULL || input.exit_msr_load_count != 0)))
        return snapshot.status = NativeMsrLiveStatus::ReadFailed;
    NativeMsrLiveSnapshot candidate{};
    candidate.identity = input.identity;
    for (u32 index = 0; index < 8; ++index) {
        const auto& field = kFields[index];
        if (field.save_control != 0 && (input.exit_controls & field.save_control) == 0) continue;
        if (!input.read_field(input.context, field.field, candidate.values[index]) ||
            (field.field == kVmcsFieldGuestSysenterCs && candidate.values[index] > 0xFFFFFFFFULL)) {
            snapshot.failure_field = field.field;
            return snapshot.status = NativeMsrLiveStatus::ReadFailed;
        }
        candidate.known |= 1U << index;
    }
    if (input.exit_msr_load_count == 0) {
        if (input.kernel_gs_known) { candidate.values[8] = input.kernel_gs; candidate.known |= 1U << 8; }
        if (input.xss_known) { candidate.values[9] = input.xss; candidate.known |= 1U << 9; }
        if (input.user_cet_known) { candidate.values[10] = input.user_cet; candidate.known |= 1U << 10; }
        if (input.pl3_ssp_known) { candidate.values[11] = input.pl3_ssp; candidate.known |= 1U << 11; }
    }
    candidate.status = NativeMsrLiveStatus::Success;
    candidate.tsc_aux = input.tsc_aux_known ? input.tsc_aux : 0;
    candidate.tsc_aux_known = input.tsc_aux_known;
    candidate.ready = true;
    snapshot = candidate;
    return snapshot.status;
}
NativeMsrValueResult ReadNativeMsrLive(const NativeMsrLiveSnapshot& snapshot, const NativeMsrLiveIdentity& expected, u32 msr) {
    if (!snapshot.ready || snapshot.status != NativeMsrLiveStatus::Success || !Valid(expected) ||
        !Same(snapshot.identity, expected) || (snapshot.known & ~0xFFFU) != 0 || (snapshot.known & 0x1FU) != 0x1FU) return {};
    if (snapshot.tsc_aux_known && snapshot.tsc_aux > 0xFFFFFFFFULL) return {};
    if (msr == kNativeTscAuxMsr)
        return snapshot.tsc_aux_known ? NativeMsrValueResult{NativeMsrValueStatus::Success, snapshot.tsc_aux} :
            NativeMsrValueResult{NativeMsrValueStatus::Unsupported, 0};
    for (u32 index = 0; index < kNativeMsrLiveValues; ++index) {
        if (kFields[index].msr != msr) continue;
        if ((snapshot.known & (1U << index)) != 0) return {NativeMsrValueStatus::Success, snapshot.values[index]};
        break;
    }
    return {NativeMsrValueStatus::Unsupported, 0};
}

}  // namespace knhv
