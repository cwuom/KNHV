#include "test_support.h"
#include "vmx_probe_backing_fixture.h"

#include "knhv_vmx_probe_ept.h"
#include "knhv_ept12_walk.h"
#include "knhv_vmx_probe_guest.h"
#include "knhv_vmx_probe_payload.h"
#include "knhv_vmx_probe_preflight.h"

#include <memory>
#include <string.h>

namespace knhv_tests {
namespace {

using knhv::VmxProbePageRole;

constexpr knhv::VmxProbeEptIdentity kIdentity{{31, 5, 0}, 17, 2};
constexpr knhv::u64 kControlRoot = kProbeBackingRoot;
constexpr knhv::u32 kPhysicalBits = 48;

knhv::VmxProbePageInventory MakeInventory() {
    knhv::VmxProbePageInventory inventory = {};
    inventory.identity = kIdentity;
    inventory.count = 9;
    inventory.pages[0] = {0x1000, 0x11000, VmxProbePageRole::Code};
    inventory.pages[1] = {0x2000, 0x12000, VmxProbePageRole::Stack};
    inventory.pages[2] = {0x3000, 0x13000, VmxProbePageRole::Result};
    for (knhv::u32 index = 3; index < 7; ++index) {
        const auto offset = static_cast<knhv::u64>(index) * knhv::kEptPageSize;
        inventory.pages[index] = {0x1000 + offset, 0x11000 + offset,
                                  VmxProbePageRole::GuestTable};
    }
    inventory.pages[7] = {0, kControlRoot, VmxProbePageRole::Control};
    inventory.pages[8] = {0, 0x19000, VmxProbePageRole::Control};
    return inventory;
}

knhv::EptpConfig MakeEptp() {
    return {sizeof(knhv::EptpConfig), knhv::kEptContractVersion, kControlRoot,
            knhv::kEptMemoryTypeWb, knhv::kEptMinWalkLength, 0, 0, kIdentity.generation};
}

bool Build(const knhv::VmxProbePageInventory& inventory, knhv::VmxProbeEptPlan& plan) {
    return knhv::BuildVmxProbeEptPlan(inventory, kIdentity, MakeEptp(), kPhysicalBits, plan);
}

knhv::EptCompositionStatus Resolve(const knhv::VmxProbeEptPlan& plan,
                                    knhv::u64 gpa, knhv::EptAccess access) {
    const knhv::EptMapping l1{sizeof(knhv::EptMapping), knhv::kEptContractVersion,
        gpa, gpa, 1, 0, knhv::kEptPermissionKnownMask, knhv::kEptMemoryTypeWb,
        knhv::kEptMappingFlagPresent, kIdentity.generation};
    const knhv::EptCompositionQuery query{sizeof(knhv::EptCompositionQuery),
        knhv::kEptCompositionContractVersion, kIdentity.generation, gpa,
        static_cast<knhv::u32>(access), knhv::kEptCompositionRequireMemoryTypeMatch, {}};
    return static_cast<knhv::EptCompositionStatus>(
        knhv::ResolveEptComposition(&l1, 1, plan.mappings, plan.count, &query).status);
}

void CheckPermissions(TestState& state) {
    using knhv::EptAccess;
    using knhv::EptCompositionStatus;
    knhv::VmxProbeEptPlan plan = {};
    const bool prepared = Build(MakeInventory(), plan);
    Check(state, "probe EPT plan carries the complete session and the owned root",
          prepared && plan.count == knhv::kVmxProbeGuestPageCount &&
              plan.identity.session.client_id == kIdentity.session.client_id &&
              plan.identity.session.generation == kIdentity.session.generation &&
              plan.identity.generation == kIdentity.generation &&
              plan.identity.logical_index == kIdentity.logical_index &&
              plan.eptp.root_physical == kControlRoot);
    Check(state, "probe code is readable and executable but not writable",
          Resolve(plan, 0x1000, EptAccess::Execute) == EptCompositionStatus::Hit &&
              Resolve(plan, 0x1000, EptAccess::Read) == EptCompositionStatus::Hit &&
              Resolve(plan, 0x1000, EptAccess::Write) == EptCompositionStatus::PermissionDenied);
    for (knhv::u32 index = 2; index <= 7; ++index) {
        const auto gpa = static_cast<knhv::u64>(index) * knhv::kEptPageSize;
        Check(state, "probe writable guest pages cannot execute",
              Resolve(plan, gpa, EptAccess::Write) == EptCompositionStatus::Hit &&
                  Resolve(plan, gpa, EptAccess::Read) == EptCompositionStatus::Hit &&
                  Resolve(plan, gpa, EptAccess::Execute) == EptCompositionStatus::PermissionDenied);
    }
    Check(state, "probe controls and unmapped holes are outside the guest EPT view",
          Resolve(plan, 0, EptAccess::Read) == EptCompositionStatus::NotPresent &&
              Resolve(plan, 0x8000, EptAccess::Read) == EptCompositionStatus::NotPresent);
}

void CheckOwnersAndControls(TestState& state) {
    const auto inventory = MakeInventory();
    auto eptp = MakeEptp();
    knhv::VmxProbeEptPlan plan = {};
    const auto rejects = [&](const knhv::VmxProbeEptIdentity& expected) {
        plan = {};
        plan.count = 1;
        plan.mappings[0].host_physical = 0x11000;
        return !knhv::BuildVmxProbeEptPlan(inventory, expected, eptp, kPhysicalBits, plan) &&
               plan.count == 0 && plan.eptp.root_physical == 0 &&
               plan.identity.generation == 0 && plan.mappings[0].host_physical == 0;
    };
    auto other = kIdentity;
    ++other.session.client_id;
    Check(state, "probe EPT plan rejects a different session", rejects(other));
    other = kIdentity;
    ++other.session.generation;
    Check(state, "probe EPT plan rejects a recycled session epoch", rejects(other));
    other = kIdentity;
    ++other.generation;
    Check(state, "probe EPT plan rejects a stale mapping generation", rejects(other));
    other = kIdentity;
    ++other.logical_index;
    Check(state, "probe EPT plan rejects a different processor", rejects(other));
    eptp.root_physical = inventory.pages[0].backing_physical;
    Check(state, "EPT root cannot designate an executable payload page", rejects(kIdentity));
    eptp = MakeEptp();
    eptp.flags = knhv::kEptpFlagAccessDirty;
    Check(state, "initial probe EPT plan requires EPT A/D disabled", rejects(kIdentity));
    eptp = MakeEptp();
    ++eptp.generation;
    Check(state, "probe EPT root must belong to the current mapping generation", rejects(kIdentity));
    eptp = MakeEptp();
    eptp.root_physical = 0x1A000;
    Check(state, "an unregistered control root cannot be used", rejects(kIdentity));
}

void CheckInvalidInventory(TestState& state) {
    knhv::VmxProbeEptPlan plan = {};
    auto inventory = MakeInventory();
    inventory.pages[1].guest_physical = inventory.pages[0].guest_physical;
    Check(state, "duplicate probe guest pages are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[1].backing_physical = inventory.pages[0].backing_physical;
    Check(state, "writable aliases of the probe code page are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[2].backing_physical = inventory.pages[8].backing_physical;
    Check(state, "aliases of the private probe control pages are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[4].role = VmxProbePageRole::Stack;
    Check(state, "missing guest tables and duplicate stack roles are rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    ++inventory.pages[4].backing_physical;
    Check(state, "misaligned probe backing is rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[4].backing_physical = 1ULL << kPhysicalBits;
    Check(state, "probe backing outside the physical width is rejected", !Build(inventory, plan));
    inventory = MakeInventory();
    inventory.pages[4].guest_physical = 1ULL << 48U;
    Check(state, "four-level probe EPT limits the guest address even with a wider host",
          !knhv::BuildVmxProbeEptPlan(inventory, kIdentity, MakeEptp(), 52U, plan));
    inventory = MakeInventory();
    inventory.pages[4].backing_physical = 1ULL << 48U;
    Check(state, "an in-range host page can use more than 48 address bits",
          knhv::BuildVmxProbeEptPlan(inventory, kIdentity, MakeEptp(), 52U, plan));
}

constexpr knhv::u64 kImageWindow = (1ULL << 39U) | (2ULL << 30U) | (3ULL << 21U);
constexpr knhv::VmxProbeEptTableFrames kTableFrames{{kControlRoot, 0x27000, 0x19000, 0x40000}};
constexpr knhv::u64 kCodeGpa = kImageWindow + 0x1000;
constexpr knhv::u64 kStackGpa = kImageWindow + 0x2000;

knhv::VmxProbePageInventory MakeImageInventory() {
    auto inventory = MakeInventory();
    for (knhv::u32 index = 0; index < knhv::kVmxProbeGuestPageCount; ++index) {
        inventory.pages[index].guest_physical += kImageWindow;
    }
    inventory.pages[inventory.count++] = {0, kTableFrames.physical[1], VmxProbePageRole::Control};
    inventory.pages[inventory.count++] = {0, kTableFrames.physical[3], VmxProbePageRole::Control};
    return inventory;
}

bool ReadImageEntry(void* context, knhv::u64 physical, void* destination, knhv::u32 size) {
    if (context == nullptr || destination == nullptr || size != sizeof(knhv::u64) ||
        (physical % sizeof(knhv::u64)) != 0) return false;
    const auto& image = *static_cast<const knhv::VmxProbeEptImage*>(context);
    for (knhv::u32 level = 0; level < knhv::kVmxProbeEptTableCount; ++level) {
        const auto base = image.frames.physical[level];
        if (physical < base || physical - base >= knhv::kEptPageSize) continue;
        *static_cast<knhv::u64*>(destination) =
            image.entries[level][(physical - base) / sizeof(knhv::u64)];
        return true;
    }
    return false;
}

knhv::Ept12WalkResult WalkImage(knhv::VmxProbeEptImage& image, knhv::u64 gpa, knhv::u32 access) {
    const knhv::Ept12WalkRequest request{
        image.ept_pointer, gpa, knhv::kVmxEptVpidCapBasicEpt, kPhysicalBits, access, 0};
    const knhv::Ept12Memory memory{&image, ReadImageEntry};
    return knhv::WalkEpt12(&request, &memory);
}

void CheckTreeImage(TestState& state) {
    using knhv::Ept12WalkKind;
    auto image = std::make_unique<knhv::VmxProbeEptImage>();
    const auto inventory = MakeImageInventory();
    const bool ready = knhv::BuildVmxProbeEptImage(
        inventory, kIdentity, MakeEptp(), kPhysicalBits, kTableFrames, *image);
    Check(state, "probe EPT image binds an owned root to the current session",
          ready && image->ept_pointer != 0 &&
              image->identity.generation == kIdentity.generation &&
              image->frames.physical[3] == kTableFrames.physical[3]);
    const auto code = WalkImage(*image, kCodeGpa + 0x123, knhv::kEptPermissionExecute);
    Check(state, "the walker decodes a private four-level probe image to its intended leaf",
          code.kind == Ept12WalkKind::Mapping && code.path_count == 4 &&
              code.dependency_count == 4 && code.page_size == knhv::kEptPageSize &&
              code.l1_gpa == inventory.pages[0].backing_physical + 0x123 &&
              code.dependency_pages[0] == kTableFrames.physical[0] &&
              code.dependency_pages[2] == kTableFrames.physical[2] &&
              code.memory_type == knhv::kEptMemoryTypeWb && !code.ad_enabled);
    Check(state, "encoded probe leaves enforce W^X through the walker",
          WalkImage(*image, kCodeGpa, knhv::kEptPermissionWrite).kind == Ept12WalkKind::Violation &&
              WalkImage(*image, kStackGpa, knhv::kEptPermissionWrite).kind == Ept12WalkKind::Mapping &&
              WalkImage(*image, kStackGpa, knhv::kEptPermissionExecute).kind == Ept12WalkKind::Violation);
    Check(state, "probe image preserves holes and leaves the adjacent window unmapped",
          WalkImage(*image, kImageWindow, knhv::kEptPermissionRead).kind == Ept12WalkKind::Violation &&
              WalkImage(*image, kCodeGpa + (1ULL << 21U), knhv::kEptPermissionRead).kind ==
                  Ept12WalkKind::Violation);
    Check(state, "the control root has no identity mapping in the probe image",
          WalkImage(*image, kControlRoot, knhv::kEptPermissionRead).kind == Ept12WalkKind::Violation);
    for (knhv::u32 index = 0; index < knhv::kVmxProbeGuestPageCount; ++index) {
        const auto& page = inventory.pages[index];
        const auto first = WalkImage(*image, page.guest_physical, knhv::kEptPermissionRead);
        const auto last = WalkImage(*image, page.guest_physical + knhv::kEptPageSize - 1U,
                                    knhv::kEptPermissionRead);
        Check(state, "every probe leaf resolves both ends of its owned 4 KiB page",
              first.kind == Ept12WalkKind::Mapping && last.kind == Ept12WalkKind::Mapping &&
                  first.l1_gpa == page.backing_physical &&
                  last.l1_gpa == page.backing_physical + knhv::kEptPageSize - 1U &&
                  first.page_size == knhv::kEptPageSize && last.page_size == knhv::kEptPageSize);
    }
}

void CheckTreeImageRejections(TestState& state) {
    auto image = std::make_unique<knhv::VmxProbeEptImage>();
    auto inventory = MakeImageInventory();
    auto frames = kTableFrames;
    const auto rejects = [&] {
        image->ept_pointer = kControlRoot;
        image->entries[0][1] = ~0ULL;
        image->entries[3][1] = ~0ULL;
        return !knhv::BuildVmxProbeEptImage(
                   inventory, kIdentity, MakeEptp(), kPhysicalBits, frames, *image) &&
               image->ept_pointer == 0 && image->entries[0][1] == 0 &&
               image->entries[3][1] == 0;
    };
    frames.physical[3] = 0x41000;
    Check(state, "an unowned table frame cannot receive the image", rejects());
    frames = kTableFrames;
    frames.physical[1] = inventory.pages[0].backing_physical;
    Check(state, "an executable payload page cannot become a table frame", rejects());
    frames = kTableFrames;
    frames.physical[3] = frames.physical[2];
    Check(state, "EPT table levels require distinct frames", rejects());
    frames = kTableFrames;
    frames.physical[0] = kTableFrames.physical[3];
    frames.physical[3] = kControlRoot;
    Check(state, "the first table frame must be the EPTP root", rejects());
    frames = kTableFrames;
    inventory.pages[2].guest_physical += 1ULL << 21U;
    Check(state, "pages in a second table window require independent preparation", rejects());
    inventory = MakeImageInventory();
    ++inventory.identity.generation;
    Check(state, "changing the owned-page generation clears the previous image", rejects());
}

void CheckProbeImagePhysicalWidth(TestState& state) {
    using namespace knhv;
    auto inventory = MakeImageInventory();
    for (u32 index = 0; index < kVmxProbeGuestPageCount; ++index) {
        inventory.pages[index].guest_physical -= kImageWindow;
    }
    const auto eptp = MakeEptp();
    VmxProbeEptPlan plan{};
    auto image = std::make_unique<VmxProbeEptImage>();
    Check(state, "probe EPT plan and image accept the minimum observed physical width",
          BuildVmxProbeEptPlan(inventory, kIdentity, eptp, 32U, plan) &&
              BuildVmxProbeEptImage(inventory, kIdentity, eptp, 32U, kTableFrames, *image) &&
              image->ept_pointer != 0);
    Check(state, "probe EPT plan below the observed width floor is cleared",
          !BuildVmxProbeEptPlan(inventory, kIdentity, eptp, 31U, plan) &&
              plan.count == 0 && plan.eptp.root_physical == 0);
    Check(state, "probe EPT image below the observed width floor cannot expose an EPTP",
          !BuildVmxProbeEptImage(inventory, kIdentity, eptp, 31U, kTableFrames, *image) &&
              image->ept_pointer == 0 && image->frames.physical[0] == 0 &&
              image->entries[3][1] == 0);
}

void CheckTableReadback(TestState& state) {
    auto image = std::make_unique<knhv::VmxProbeEptImage>();
    const auto inventory = MakeImageInventory();
    const bool prepared = knhv::BuildVmxProbeEptImage(
        inventory, kIdentity, MakeEptp(), kPhysicalBits, kTableFrames, *image);
    auto resident = std::make_unique<knhv::VmxProbeEptImage>(*image);
    const knhv::Ept12Memory readback{resident.get(), ReadImageEntry};
    knhv::VmxProbeVerifiedEpt verified;
    const auto verify = [&] {
        return knhv::VerifyVmxProbeEptTableCopy(inventory, *image, kTableFrames,
                                               kPhysicalBits, readback, &verified);
    };
    Check(state, "probe EPT readback compares the independently copied table pages",
          prepared && verify() && verified.Matches(kIdentity, image->ept_pointer));
    resident->entries[3][1] ^= knhv::kEptPermissionWrite;
    Check(state, "probe EPT readback detects a changed leaf permission", !verify());
    resident->entries[3][1] = image->entries[3][1];
    resident->entries[0][0] = resident->entries[0][1];
    Check(state, "probe EPT readback checks unused entries for unexpected links", !verify());
    resident->entries[0][0] = 0;
    const auto last = knhv::kVmxProbeEptEntriesPerTable - 1U;
    resident->entries[3][last] = 1U;
    Check(state, "probe EPT readback checks the last entry of the last control page", !verify());
    resident->entries[3][last] = 0;
    image->entries[3][last] = resident->entries[3][last] = resident->entries[3][3];
    Check(state, "matching table copies cannot add a leaf beyond the registered inventory",
          !verify() && !verified.Matches(kIdentity, image->ept_pointer));
    image->entries[3][last] = resident->entries[3][last] = 0;
    Check(state, "restoring the registered table entries allows a fresh verification",
          verify() && verified.EptPointer() != 0);
    resident->frames.physical[3] = 0;
    Check(state, "an unavailable control frame clears the preceding verification result",
          !verify() && verified.EptPointer() == 0);
    const knhv::Ept12Memory missing{nullptr, nullptr};
    Check(state, "probe EPT readback requires a bounded reader",
          !knhv::VerifyVmxProbeEptTableCopy(inventory, *image, kTableFrames,
                                            kPhysicalBits, missing));
}

void CheckTableReadbackFrames(TestState& state) {
    using namespace knhv;
    constexpr u32 width = 40;
    constexpr u64 last_frame = (1ULL << width) - kEptPageSize;
    auto frames = kTableFrames;
    frames.physical[3] = last_frame;
    auto inventory = MakeImageInventory();
    inventory.pages[inventory.count - 1U].backing_physical = last_frame;
    auto image = std::make_unique<VmxProbeEptImage>();
    const bool prepared = BuildVmxProbeEptImage(inventory, kIdentity, MakeEptp(), width,
                                                frames, *image);
    auto resident = std::make_unique<VmxProbeEptImage>(*image);
    struct ReadbackFixture {
        VmxProbeEptImage* image;
        u32 reads;
    } fixture{resident.get(), 0};
    const Ept12Memory readback{&fixture,
        [](void* context, u64 physical, void* destination, u32 size) {
            auto& reader = *static_cast<ReadbackFixture*>(context);
            ++reader.reads;
            return ReadImageEntry(reader.image, physical, destination, size);
        }};
    const auto rejects_without_reads = [&](u32 physical_bits) {
        fixture.reads = 0;
        return !VerifyVmxProbeEptTableCopy(inventory, *image, frames, physical_bits, readback) &&
               fixture.reads == 0;
    };
    Check(state, "EPT readback covers the full last page within the observed width",
          prepared && VerifyVmxProbeEptTableCopy(inventory, *image, frames, width, readback) &&
              fixture.reads == kVmxProbeEptTableCount * kVmxProbeEptEntriesPerTable);
    ++image->identity.logical_index;
    Check(state, "readback rejects scratch image identity from another CPU before any read",
          rejects_without_reads(width));
    image->identity = kIdentity;
    const u64 original_eptp = image->ept_pointer;
    auto other_root = MakeEptp();
    other_root.root_physical = frames.physical[2];
    const bool changed_root = BuildEptPointer(&other_root, &image->ept_pointer);
    Check(state, "an EPTP redirected to another registered page is rejected before any read",
          changed_root && rejects_without_reads(width));
    image->ept_pointer = original_eptp;
    Check(state, "an unavailable physical width is rejected before EPT readback",
          rejects_without_reads(0));
    image->frames.physical[3] = frames.physical[2];
    Check(state, "an image frame that differs from the independent registration is rejected",
          rejects_without_reads(width));
    image->frames.physical[3] = frames.physical[3] = 0;
    Check(state, "an invalid last EPT frame is rejected before the first read",
          rejects_without_reads(width));
    image->frames.physical[3] = frames.physical[3] = 1ULL << width;
    Check(state, "a late EPT frame outside the observed width is rejected before any read",
          rejects_without_reads(width));
    image->frames.physical[3] = frames.physical[3] = kTableFrames.physical[3] + sizeof(u64);
    Check(state, "a misaligned last EPT frame is rejected before any read",
          rejects_without_reads(width));

    image->frames.physical[3] = frames.physical[3] = frames.physical[2];
    resident->frames = frames;
    memcpy(image->entries[3], image->entries[2], sizeof(image->entries[3]));
    Check(state, "identical rows cannot authorize reading one EPT frame twice",
          rejects_without_reads(width));
}

void CheckGuestPageTables(TestState& state) {
    auto tables = std::make_unique<knhv::VmxProbeGuestPageTables>();
    tables->entries[0][511] = 1;
    tables->entries[3][511] = 1;
    const auto space = knhv::PrepareVmxProbeGuestTables(*tables);
    Check(state, "probe guest CR3 and links use the private GPA range",
          space.cr3 == 0x4000 && tables->entries[0][0] == 0x5003 &&
              tables->entries[1][0] == 0x6003 && tables->entries[2][0] == 0x7003);
    Check(state, "probe guest mappings contain only the supervisor payload pages",
          tables->entries[3][1] == 0x1001 &&
              tables->entries[3][2] == 0x8000000000002003ULL &&
              tables->entries[3][3] == 0x8000000000003003ULL &&
              tables->entries[3][0] == 0 && tables->entries[3][4] == 0 &&
              tables->entries[0][511] == 0 && tables->entries[3][511] == 0);
    Check(state, "probe guest walker accepts the isolated supervisor translations",
          knhv::VerifyVmxProbeGuestTranslations(space, *tables));

    tables->entries[3][1] = 0x1003;
    Check(state, "probe guest verification rejects writable code",
          !knhv::VerifyVmxProbeGuestTranslations(space, *tables));
    tables->entries[3][1] = 0x1005;
    Check(state, "probe guest verification rejects a user-accessible code leaf",
          !knhv::VerifyVmxProbeGuestTranslations(space, *tables));
    tables->entries[3][1] = 0x1001;
    tables->entries[3][2] = 0x2003;
    Check(state, "probe guest verification rejects executable stack",
          !knhv::VerifyVmxProbeGuestTranslations(space, *tables));
    tables->entries[3][2] = 0x8000000000002003ULL;
    tables->entries[3][3] = 0x8000000000002003ULL;
    Check(state, "probe guest verification rejects a result GPA alias",
          !knhv::VerifyVmxProbeGuestTranslations(space, *tables));
    tables->entries[3][3] = 0x8000000000003003ULL;
    tables->entries[3][4] = 0x8000000000004003ULL;
    Check(state, "probe guest verification rejects direct table mapping",
          !knhv::VerifyVmxProbeGuestTranslations(space, *tables));
    tables->entries[3][4] = 0;
    tables->entries[0][0] = 0x8003;
    Check(state, "probe guest verification rejects walking outside its owned table pages",
          !knhv::VerifyVmxProbeGuestTranslations(space, *tables));
}

struct CombinedProbeReadback {
    knhv::VmxProbeEptImage& ept;
    const knhv::VmxProbePageInventory& registration;
    knhv::VmxProbeGuestPageTables& guest;
    knhv::u32 guest_reads = 0;
    knhv::u64 tracked_frame = 0;
    knhv::u32 tracked_reads = 0;
};

bool ReadCombinedEntry(void* context, knhv::u64 physical, void* destination, knhv::u32 size) {
    using namespace knhv;
    auto& view = *static_cast<CombinedProbeReadback*>(context);
    if (view.tracked_frame != 0 && physical >= view.tracked_frame &&
        physical - view.tracked_frame < kEptPageSize) ++view.tracked_reads;
    if (ReadImageEntry(&view.ept, physical, destination, size)) return true;
    if (destination == nullptr || size != sizeof(u64) || physical % sizeof(u64) != 0) return false;
    for (u32 level = 0; level < kVmxProbeGuestTablePages; ++level) {
        const auto frame = view.registration.pages[kVmxProbePayloadPageCount + level].backing_physical;
        if (physical < frame || physical - frame >= kEptPageSize) continue;
        ++view.guest_reads;
        memcpy(destination, &view.guest.entries[level][(physical - frame) / sizeof(u64)], size);
        return true;
    }
    return false;
}

void CheckCombinedProbeTranslations(TestState& state) {
    auto inventory = MakeImageInventory();
    for (knhv::u32 index = 0; index < knhv::kVmxProbeGuestPageCount; ++index) {
        inventory.pages[index].guest_physical -= kImageWindow;
    }
    auto tables = std::make_unique<knhv::VmxProbeGuestPageTables>();
    const auto space = knhv::PrepareVmxProbeGuestTables(*tables);
    auto resident = std::make_unique<knhv::VmxProbeEptImage>();
    const auto eptp = MakeEptp();
    const bool prepared = knhv::BuildVmxProbeEptImage(
        inventory, kIdentity, eptp, kPhysicalBits, kTableFrames, *resident);
    const auto registration = inventory;
    auto resident_tables = std::make_unique<knhv::VmxProbeGuestPageTables>(*tables);
    CombinedProbeReadback readback{*resident, registration, *resident_tables};
    const knhv::Ept12Memory memory{&readback, ReadCombinedEntry};
    const auto verify = [&] {
        return knhv::VerifyVmxProbeCombinedTranslations(
            space, *tables, inventory, eptp, kPhysicalBits, memory);
    };
    Check(state, "combined probe walk resolves private page tables and final payload frames",
          prepared && verify() && readback.guest_reads >=
              knhv::kVmxProbeGuestTablePages * knhv::kVmxProbeEptEntriesPerTable);
    for (knhv::u32 index = 0; index < registration.count; ++index) {
        const auto& page = registration.pages[index];
        if (page.role != VmxProbePageRole::Control || page.backing_physical == eptp.root_physical) {
            continue;
        }
        inventory.pages[index] = inventory.pages[--inventory.count];
        readback.tracked_frame = page.backing_physical;
        readback.tracked_reads = 0;
        Check(state, "combined probe rejects a missing non-root EPT frame without reading it",
              prepared && !verify() && readback.tracked_reads == 0);
        inventory = registration;
    }
    auto& top_link = resident->entries[0][0];
    const auto original_link = top_link;
    readback.tracked_frame = registration.pages[knhv::kVmxProbePayloadPageCount].backing_physical;
    readback.tracked_reads = 0;
    top_link = readback.tracked_frame | knhv::kEptPermissionKnownMask;
    Check(state, "combined probe rejects a registered guest page as EPT control without reading it",
          prepared && !verify() && readback.tracked_reads == 0);
    top_link = original_link;
    readback.tracked_frame = 0;
    const auto verify_resident_as_expectation = [&] {
        return knhv::VerifyVmxProbeCombinedTranslations(
            space, *resident_tables, inventory, eptp, kPhysicalBits, memory);
    };
    auto& resident_root = resident_tables->entries[0][0];
    const auto original_root = resident_root;
    resident_root |= 1ULL << 2;
    Check(state, "combined probe rejects broadened ancestor permissions when both views alias",
          !verify_resident_as_expectation());
    resident_root = original_root | (1ULL << 5);
    auto& resident_result = resident_tables->entries[3][3];
    const auto original_result = resident_result;
    resident_result |= (1ULL << 5) | (1ULL << 6);
    Check(state, "combined probe accepts CPU accessed and dirty bits on the prepared layout",
          verify_resident_as_expectation());
    Check(state, "combined probe accepts additional CPU bits with an independent template",
          verify());
    resident_root = original_root;
    tables->entries[3][3] = original_result | (1ULL << 5);
    resident_result = original_result;
    Check(state, "combined probe rejects clearing an accessed bit from the retained template",
          !verify());
    tables->entries[3][3] = original_result;
    resident_result = original_result | (1ULL << 3);
    Check(state, "combined probe rejects a memory type change despite matching readback",
          !verify_resident_as_expectation());
    resident_result = original_result;
    const knhv::Ept12Memory ept_only{resident.get(), ReadImageEntry};
    Check(state, "combined probe walk requires readable guest backing beyond the EPT control pages",
          prepared && !knhv::VerifyVmxProbeCombinedTranslations(
              space, *tables, inventory, eptp, kPhysicalBits, ept_only));

    auto wider_space = space;
    ++wider_space.max_physical_address_bits;
    Check(state, "combined probe walk rejects a different physical width on the guest side",
          !knhv::VerifyVmxProbeCombinedTranslations(
              wider_space, *tables, inventory, eptp, kPhysicalBits, memory));
    const auto guest_root = resident_tables->entries[0][0];
    resident_tables->entries[0][0] = 0;
    Check(state, "a valid guest-table image cannot mask an invalid resident root", !verify());
    resident_tables->entries[0][0] = guest_root;
    const auto last = knhv::kVmxProbeEptEntriesPerTable - 1U;
    resident_tables->entries[3][last] = resident_tables->entries[3][3];
    Check(state, "combined readback checks unused entries in the last resident guest table",
          !verify());
    resident_tables->entries[3][last] = 0;

    auto& leaves = resident->entries[3];
    const auto root = leaves[4];
    leaves[4] = leaves[5];
    Check(state, "combined probe walk rejects a guest table routed to another owned table",
          !verify());
    leaves[4] = root;
    const auto result = leaves[3];
    leaves[3] = leaves[2];
    Check(state, "combined probe walk rejects a result routed to the equally writable stack",
          !verify());
    leaves[3] = result & ~knhv::kEptPermissionWrite;
    Check(state, "combined probe walk requires EPT write access for the result",
          !verify());
    leaves[3] = result;
    leaves[1] |= knhv::kEptPermissionWrite;
    Check(state, "combined probe walk rejects an overly permissive EPT code leaf",
          !verify());
    leaves[1] &= ~knhv::kEptPermissionWrite;
    tables->entries[0][0] = 0x2003;
    Check(state, "combined probe walk rejects a payload page as a guest table",
          !verify());
    tables->entries[0][0] = 0x5003;
    inventory.pages[1].guest_physical = 0x4000;
    inventory.pages[3].guest_physical = 0x2000;
    const bool rebuilt = knhv::BuildVmxProbeEptImage(
        inventory, kIdentity, eptp, kPhysicalBits, kTableFrames, *resident);
    Check(state, "combined probe walk rejects swapped guest-table and stack registrations",
          rebuilt && !verify());
}

void CheckProbePayload(TestState& state) {
    using namespace knhv;
    VmxProbePayloadPage code;
    VmxProbePayloadPage result;
    memset(code, 0x5A, sizeof(code));
    memset(result, 0xA5, sizeof(result));
    constexpr u32 ticket = 0x12345678U;
    Check(state, "probe payload rejects zero and all-ones tickets without touching pages",
          !PrepareVmxProbePayload(0, code, result) &&
              !PrepareVmxProbePayload(0xFFFFFFFFU, code, result) &&
              code[0] == 0x5A && result[0] == 0xA5);
    Check(state, "probe payload rejects a result page aliased with its code",
          !PrepareVmxProbePayload(ticket, code, code) && code[0] == 0x5A);

    constexpr u8 expected[] = {
        0xC7, 0x05, 0xF6, 0x1F, 0, 0, 0x78, 0x56, 0x34, 0x12, 0x0F, 0xA2,
        0xC7, 0x05, 0xEE, 0x1F, 0, 0, 0x87, 0xA9, 0xCB, 0xED, 0x0F, 0xA2,
        0x0F, 0x0B,
    };
    static_assert(sizeof(expected) == kVmxProbePayloadCodeBytes);
    const bool prepared = PrepareVmxProbePayload(ticket, code, result);
    Check(state, "probe payload has two isolated writes and exact CPUID continuation offsets",
          prepared && memcmp(code, expected, sizeof(expected)) == 0);
    Check(state, "probe payload preparation resets the whole result page and pads its code",
          result[0] == 0 && result[sizeof(result) - 1U] == 0 &&
              code[sizeof(expected)] == 0xCC && code[sizeof(code) - 1U] == 0xCC &&
              VerifyVmxProbePreparedPayload(ticket, code, result));

    code[2] ^= 1U;
    Check(state, "probe payload readback rejects a changed marker destination",
          !VerifyVmxProbePreparedPayload(ticket, code, result));
    code[2] = expected[2];
    Check(state, "probe payload readback rejects an image from a different ticket",
          !VerifyVmxProbePreparedPayload(ticket + 1U, code, result));
    result[4] = 1U;
    Check(state, "probe payload readback rejects result bytes left over from a prior attempt",
          !VerifyVmxProbePreparedPayload(ticket, code, result));
    Check(state, "probe payload can be prepared again with a fresh ticket",
          PrepareVmxProbePayload(ticket + 1U, code, result) &&
              VerifyVmxProbePreparedPayload(ticket + 1U, code, result) &&
              !VerifyVmxProbePreparedPayload(ticket, code, result));
    code[sizeof(code) - 1U] = 0;
    Check(state, "probe payload readback rejects unexpected code beyond the intended program",
          !VerifyVmxProbePreparedPayload(ticket + 1U, code, result));
}

void CheckObservedAddressWidth(TestState& state) {
    using namespace knhv;
    constexpr u32 nx = 1U << 20;
    const auto absent = DecodeVmxProbeAddressSample(0x80000000U, nx, 48, 17, 2);
    Check(state, "missing CPUID leaves cannot return a fallback physical width or NX state",
          absent.physical_bits == 0 && absent.nx == VmxProbeNxState::Unknown);
    const auto nx_only = DecodeVmxProbeAddressSample(0x80000001U, nx, 48, 17, 2);
    Check(state, "the NX observation survives when the address-size leaf is unavailable",
          nx_only.nx == VmxProbeNxState::Supported && nx_only.physical_bits == 0);
    const auto no_nx = DecodeVmxProbeAddressSample(0x80000008U, 0, 0x3028U, 17, 2);
    Check(state, "physical width is the low CPUID byte and NX absence is explicit",
          no_nx.physical_bits == 40 && no_nx.nx == VmxProbeNxState::Unsupported &&
              no_nx.logical_index == 2 && no_nx.generation == 17);
    const auto decode_width = [](u32 bits) {
        return DecodeVmxProbeAddressSample(0x80000008U, 0, bits, 17, 2).physical_bits;
    };
    Check(state, "decoded widths must fit the private walker contract",
          decode_width(31) == 0 && decode_width(32) == 32 &&
              decode_width(52) == 52 && decode_width(53) == 0);

    auto image = std::make_unique<VmxProbeEptImage>();
    auto inventory = MakeImageInventory();
    inventory.pages[0].backing_physical = (1ULL << 40) - kEptPageSize;
    Check(state, "the last complete backing page in the observed width can be registered",
          BuildVmxProbeEptImage(inventory, kIdentity, MakeEptp(), no_nx.physical_bits,
                                kTableFrames, *image));
    inventory.pages[0].backing_physical += kEptPageSize;
    Check(state, "the first backing page beyond the observed width is rejected",
          !BuildVmxProbeEptImage(inventory, kIdentity, MakeEptp(), no_nx.physical_bits,
                                 kTableFrames, *image) && image->ept_pointer == 0);
}

}  // namespace

ProbeBackingFixture::ProbeBackingFixture(const knhv::VmxProbeEptIdentity& identity,
                                          const knhv::VmxProbePayloadPage& code_page,
                                          const knhv::VmxProbePayloadPage& result_page)
    : code(&code_page), result(&result_page), inventory_(MakeImageInventory()) {
    inventory_.identity = identity;
    for (knhv::u32 index = 0; index < knhv::kVmxProbeGuestPageCount; ++index) {
        inventory_.pages[index].guest_physical -= kImageWindow;
    }
    auto eptp = MakeEptp();
    eptp.generation = identity.generation;
    (void)knhv::BuildVmxProbeEptImage(inventory_, identity, eptp, kPhysicalBits, kTableFrames, image_);
    ept_copy = image_;
    space_ = knhv::PrepareVmxProbeGuestTables(guest_tables_);
    space_.max_physical_address_bits = kPhysicalBits;
    guest_copy = guest_tables_;

    using namespace knhv;
    auto& sample = vmcs_observation.sample;
    sample.size = sizeof(sample);
    sample.version = kVmxCapabilityContractVersion;
    sample.logical_index = identity.logical_index;
    sample.processor_number = identity.logical_index;
    sample.generation = identity.generation;
    sample.status = kVmxCapabilitySampleCollected;
    sample.vmx_basic = 1ULL | kVmxBasicTrueControls |
        (static_cast<u64>(kEptPageSize) << 32U) | (6ULL << 50U);
    sample.feature_control = kVmxFeatureControlLock | kVmxFeatureControlVmxonOutsideSmx;
    sample.ept_vpid_cap = kVmxEptVpidCapBasicEpt | kVmxEptVpidCapFullInvept;
    const VmxControlCapability pair{
        sizeof(VmxControlCapability), kVmxCapabilityContractVersion,
        static_cast<u32>(VmxControlEncoding::Pair32), 0, 0, 0xFFFFFFFFU};
    sample.pin_controls = sample.primary_controls = sample.secondary_controls =
        sample.exit_controls = sample.entry_controls = pair;
    sample.tertiary_controls = pair;
    sample.tertiary_controls.encoding = static_cast<u32>(VmxControlEncoding::AllowedOne64);
    sample.cr0_fixed1 = sample.cr4_fixed1 = ~0ULL;
    vmcs_observation.address = {identity.generation, identity.logical_index, kPhysicalBits,
                                VmxProbeNxState::Supported};
    (void)DecodeVmxProbeTimerCapability(sample, kProbeBackingTimerRateShift, vmcs_observation.timer);
    (void)PrepareVmxProbeVmcsPage(vmcs_observation, inventory_, kProbeVmcsFrame, vmcs_page);
}

knhv::VmxProbeResidentBacking ProbeBackingFixture::View() const {
    return {inventory_, image_, kTableFrames, space_, guest_tables_, readback_, Lookup, true, &vmcs_};
}

bool ProbeBackingFixture::Read(void* context, knhv::u64 physical, void* destination,
                               knhv::u32 length) {
    auto& fixture = *static_cast<ProbeBackingFixture*>(context);
    ++fixture.read_calls;
    CombinedProbeReadback view{fixture.ept_copy, fixture.inventory_, fixture.guest_copy};
    return ReadCombinedEntry(&view, physical, destination, length);
}

const knhv::VmxProbePayloadPage* ProbeBackingFixture::Lookup(void* context, knhv::u64 frame) {
    auto& fixture = *static_cast<ProbeBackingFixture*>(context);
    ++fixture.lookup_calls;
    if (frame == fixture.inventory_.pages[0].backing_physical) return fixture.code;
    if (frame == fixture.inventory_.pages[2].backing_physical) return fixture.result;
    return nullptr;
}

void RunVmxProbeEptContract(TestState& state) {
    CheckPermissions(state);
    CheckOwnersAndControls(state);
    CheckInvalidInventory(state);
    CheckTreeImage(state);
    CheckTreeImageRejections(state);
    CheckProbeImagePhysicalWidth(state);
    CheckTableReadback(state);
    CheckTableReadbackFrames(state);
    CheckGuestPageTables(state);
    CheckCombinedProbeTranslations(state);
    CheckProbePayload(state);
    CheckObservedAddressWidth(state);
}

}  // namespace knhv_tests
