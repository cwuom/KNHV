#include "vmm_internal.h"
#include <iostream>
#include <map>
#include <string>
#include <memory>
namespace {
struct Park {};
int passed = 0, failed = 0;
u32 cpu = 0, irql = DISPATCH_LEVEL;
u64 current = 0x2000;
u32 clears = 0, loads = 0, ptrs = 0, writes = 0, reads = 0;
u32 fail_clear = 0, fail_load = 0, fail_ptr = 0, fail_write = 0, fail_read = 0, bad_read = 0;
u32 mutate_load = 0, mutate_clear = 0;
bool planner_failure = false, planner_current_drift = false, freeze = false;
std::map<u64, std::map<u32,u64>> vmcs;
constexpr u64 upper = 0xFFFF800000000000ULL;
std::unique_ptr<VcpuContext> owned;
alignas(4096) u8 recovery[0x1000]{}, original[0x1000]{}, idt[0x2000]{}, host_stack[0x8000]{};
void Check(const char* name, bool good) {
    if (good) ++passed; else { ++failed; std::cout << "FAIL " << name << '\n'; }
}
knhv::NativeLaunchRecoveryControl& Control() {
    return *reinterpret_cast<knhv::NativeLaunchRecoveryControl*>(idt + knhv::kNativeLaunchRecoveryOffset);
}
void Set(u32 field,u64 value) {
    auto& s = owned->NativeLaunchPrepared;
    for (u32 i=0;i<s.root_count;++i) if(s.root[i].field==field) {s.root[i].value=value; return;}
}
void Reset() {
    owned=std::make_unique<VcpuContext>(); g_VcpuData=owned.get(); g_ProcessorCount=1;
    cpu=0;irql=DISPATCH_LEVEL;current=0x2000;g_HvLifecycle=kHvLifecycleStarting;
    clears=loads=ptrs=writes=reads=0;fail_clear=fail_load=fail_ptr=fail_write=fail_read=bad_read=0;
    mutate_load=mutate_clear=0;
    planner_failure=planner_current_drift=freeze=false;vmcs.clear();std::memset(idt,0,sizeof(idt));
    auto& v=*owned;
    v.VmxOnPhys=0x1000;v.VmcsVirt=original;v.VmcsPhys=0x2000;
    v.NativeVmcs02Phys=0x3000;v.MsrBitmapPhys=0x4000;
    v.NativeRecoveryVmcsVirt=recovery;v.NativeRecoveryVmcsPhys=0x6000;
    v.VmxHostIdt=idt;v.VmxHostIdtBase=reinterpret_cast<u64>(idt);
    v.HostStack=host_stack;v.HostStackTop=reinterpret_cast<u64>(host_stack+sizeof(host_stack));
    v.RevisionId=1;v.VmxBasic=(0x1000ULL<<32)|(6ULL<<50)|1;
    auto& c=v.NestedCapabilitySample;
    c.size=sizeof(c);c.version=1;c.status=knhv::kVmxCapabilitySampleCollected;c.generation=9;c.vmx_basic=v.VmxBasic;
    c.feature_control=5;
    const knhv::VmxControlCapability pair{sizeof(knhv::VmxControlCapability),1,1,0,0,0xFFFFFFFF};
    c.pin_controls=c.primary_controls=c.secondary_controls=c.entry_controls=c.exit_controls=pair;
    c.tertiary_controls={sizeof(knhv::VmxControlCapability),1,2,0,0,~u64{0}};
    c.cr0_fixed0=0x80000021;c.cr0_fixed1=0xFFFFFFFF;c.cr4_fixed0=0x2020;c.cr4_fixed1=0xFFFFFFFF;
    auto& s=v.NativeLaunchPrepared;s.ready=true;s.cpu_linear_bits=48;
    s.Set(knhv::NativeLaunchValue::LinearBits,48);s.Set(knhv::NativeLaunchValue::PhysicalBits,48);
    s.Set(knhv::NativeLaunchValue::Cr0,0x80010033);s.Set(knhv::NativeLaunchValue::Cr4,0x2020);
    s.Set(knhv::NativeLaunchValue::Cr3,0x7000);s.Set(knhv::NativeLaunchValue::Vmcs,v.VmcsPhys);
    s.Set(knhv::NativeLaunchValue::Owner,reinterpret_cast<u64>(&v));
    s.Set(knhv::NativeLaunchValue::GdtBase,upper+0x4000);s.Set(knhv::NativeLaunchValue::GdtLimit,0x7F);
    s.root_count=knhv::kNativeLaunchRootBaseCount;
    for(u32 i=0;i<s.root_count;++i)s.root[i]={knhv::kNativeLaunchRootBaseFields[i],0};
    Set(knhv::kVmcsFieldHostCr0,0x80010033);Set(knhv::kVmcsFieldHostCr3,0x9000);Set(knhv::kVmcsFieldHostCr4,0x2020);
    Set(knhv::kVmcsFieldHostEfer,0xD01);Set(knhv::kVmcsFieldHostPat,0x0007040600070406ULL);
    Set(knhv::kVmcsFieldHostCsSelector,0x10);Set(knhv::kVmcsFieldHostTrSelector,0x40);
    Set(knhv::kVmcsFieldHostTrBase,upper+0x7000);Set(knhv::kVmcsFieldHostGdtrBase,upper+0x4000);
    Set(knhv::kVmcsFieldHostIdtrBase,upper+0x9000);Set(knhv::kVmcsFieldHostGsBase,upper+0xA000);
    s.segments[1]={0,{0x00AF9B000000FFFFULL,0},0xFFFFFFFF,0xA09B,0x10};
    s.segments[6].ar=0x10000;s.segments[7]={upper+0x7000,{0x8B0070000067ULL,0xFFFF8000},0x67,0x8B,0x40};
    v.NativeLaunchSource.ready=true;v.NativeLaunchSource.source_cr3=0x7000;
    knhv::InitializeNativeVmEntryControl(v.entry,reinterpret_cast<u64>(&v),v.VmcsPhys);
}
bool Initialize() {
    const bool okay=InitializeNativeLaunchRecovery(*owned,0);
    Check("actual initialization binds an unused recovery region",okay);
    owned->State=VcpuVmxOn;owned->VmcsCurrent=VmcsCurrentStateActive;
    return okay;
}
void Positive() {
    Reset();Initialize();
    Check("initialized unused recovery does not block source admission",CanReleaseNativeLaunchRecovery(*owned));
    owned->NativeLaunchSource.ready=false;
    const bool result=PrepareNativeLaunchRecovery(*owned);
    Check("actual DPC prepare programs and returns original current",result&&current==owned->VmcsPhys);
    Check("prepare records full checked programming and clear receipts",owned->NativeRecovery.prepared&&
        !owned->NativeRecovery.active&&owned->NativeRecovery.safe_to_release&&owned->NativeRecovery.program.ready&&
        clears==2&&loads==2&&writes==owned->NativeRecovery.program.count&&reads==writes);
    Check("prepared inactive recovery remains releasable",CanReleaseNativeLaunchRecovery(*owned));
    Control().state=static_cast<u64>(knhv::NativeLaunchRecoveryPhase::Committed);
    owned->canonical=true;owned->State=VcpuLaunched;
    Check("unused committed recovery cannot block a normal generic engine",CanReleaseNativeLaunchRecovery(*owned));
    Control().state=static_cast<u64>(knhv::NativeLaunchRecoveryPhase::Loading);owned->NativeRecovery.active=true;
    Check("an active recovery cannot be released",!CanReleaseNativeLaunchRecovery(*owned));
}
void ReleaseReceipts() {
    for(u32 fault=0;fault<8;++fault) {
        Reset();Initialize();Check("receipt fixture uses a real prepared transaction",PrepareNativeLaunchRecovery(*owned));
        owned->State=VcpuStopped;owned->VmcsCurrent=VmcsCurrentStateNone;current=~u64{0};
        auto& control=Control();control.state=static_cast<u64>(knhv::NativeLaunchRecoveryPhase::Consumed);
        control.operations_valid=knhv::kNativeLaunchRecoveryComplete;control.attempt=9;
        control.normal_receipt=9;control.native_receipt=knhv::kNativeLaunchRecoveredToken;
        Check("a consumed recovery requires the complete existing runtime receipt",CanReleaseNativeLaunchRecovery(*owned));
        if(fault==0)control.native_receipt=1;
        if(fault==1)control.normal_receipt=8;
        if(fault==2)control.clear01_flags=1;
        if(fault==3)control.clear_recovery_flags=1;
        if(fault==4)control.off_flags=1;
        if(fault==5){control.attempt=0;control.normal_receipt=0;}
        if(fault==6)control.operations_valid&=~knhv::kNativeLaunchRecoveryOff;
        if(fault==7)control.native_receipt=0;
        Check("malformed consumed receipts cannot release recovery resources",!CanReleaseNativeLaunchRecovery(*owned));
    }
}
void MutationBoundaries() {
    for(u32 fault=0;fault<3;++fault) {
        Reset();Initialize();
        if(fault==0){mutate_load=1;fail_load=1;}
        if(fault==1)mutate_clear=2;
        if(fault==2)mutate_load=2;
        bool parked=false;try{(void)PrepareNativeLaunchRecovery(*owned);}catch(const Park&){parked=true;}
        Check("owner loss at a VMCS mutation boundary quarantines the operation",parked&&owned->NativeRecovery.active&&
            !owned->NativeRecovery.safe_to_release&&owned->State==VcpuParked);
        Check("owner loss never authorizes an extra restoration load",loads==(fault==0?1U:fault==1?1U:2U));
    }
}
void RetainedInitialization() {
    Reset();owned->NativeRecovery.active=true;
    Check("initialization cannot erase an unresolved allocation owner",
        !InitializeNativeLaunchRecovery(*owned,0)&&owned->NativeRecovery.active);
}
void EarlyFailureCurrent() {
    Reset();Initialize();planner_failure=true;planner_current_drift=true;
    bool parked=false;try{(void)PrepareNativeLaunchRecovery(*owned);}catch(const Park&){parked=true;}
    Check("an early rejection cannot return cleanup with a foreign current VMCS",
        parked&&current==0x3000&&owned->NativeRecovery.active&&!owned->NativeRecovery.safe_to_release);
}
void Failures() {
    for(u32 fault=0;fault<9;++fault) {
        Reset();Initialize();
        if(fault==0)planner_failure=true;
        if(fault==1)fail_load=1;
        if(fault==2)fail_write=1;
        if(fault==3)fail_read=1;
        if(fault==4)bad_read=1;
        if(fault==5)fail_clear=1;
        if(fault==6)fail_clear=2;
        if(fault==7)fail_load=2;
        if(fault==8)current=0x3000;
        bool result=false,parked=false;try{result=PrepareNativeLaunchRecovery(*owned);}catch(const Park&){parked=true;}
        const bool unsafe=fault>=5;
        Check("prepare failure either restores original ownership or parks",!result&&parked==unsafe&&
            (parked||current==owned->VmcsPhys));
        Check("only safe cleanup may release a failed recovery",CanReleaseNativeLaunchRecovery(*owned)!=unsafe);
        if(unsafe)Check("unresolved hardware ownership publishes quarantine",g_HvLifecycle==kHvLifecycleQuarantined&&
            owned->State==VcpuParked&&owned->NativeRecovery.active&&!owned->NativeRecovery.safe_to_release);
    }
    for(u32 fault=0;fault<4;++fault) {
        Reset();Initialize();
        if(fault==0)cpu=1;if(fault==1)irql=3;if(fault==2)freeze=true;if(fault==3)owned->NativeLaunchPrepared.ready=false;
        Check("invalid DPC source never selects a recovery VMCS",!PrepareNativeLaunchRecovery(*owned)&&clears==0&&loads==0);
    }
}
}
VcpuContext* g_VcpuData=nullptr;u32 g_ProcessorCount=0;volatile LONG g_HvLifecycle=kHvLifecycleStarting;
bool g_CetVmcsEnabled=true;
extern "C" const u8 HvNativeLaunchRecoveryGuest[]={0};
extern "C" const u8 HvNativeLaunchRecoveryInstruction[]={0};
extern "C" const u8 HvNativeLaunchRecoveryExit[]={0};
u32 CurrentProcessorIndex(){return cpu;}u32 KeGetCurrentIrql(){return irql;}
u64 FixtureReadCr0(){return 0x80010033;}u64 FixtureReadCr3(){return 0x7000;}u64 FixtureReadCr4(){return 0x2020;}
u64 NormalizeCr3(u64 value,u64){return value;}
void FixtureDisable(){throw Park{};}
PHYSICAL_ADDRESS MmGetPhysicalAddress(void* p){PHYSICAL_ADDRESS result{};
    const auto value=reinterpret_cast<u64>(p),first=reinterpret_cast<u64>(recovery);
    if(value>=first&&value<first+sizeof(recovery))result.QuadPart=static_cast<LONGLONG>(0x6000+value-first);
    return result;}
bool HasNativeFirstExitCanonicalRoot(const VcpuContext& v){return v.canonical;}
bool NativeLaunchFreezeHeld(){return freeze;}
u64 HvVmClear(u64* p){++clears;if(clears==mutate_clear)g_HvLifecycle=kHvLifecycleQuarantined;
    if(clears==fail_clear)return 1;if(current==*p)current=~u64{0};return 2;}
u64 HvVmPtrLd(u64* p){++loads;if(loads==mutate_load)g_HvLifecycle=kHvLifecycleQuarantined;
    if(loads==fail_load)return 1;current=*p;return 2;}
u64 HvVmPtrSt(u64* p){if(++ptrs==fail_ptr)return 1;*p=current;return 2;}
u64 HvVmWrite(u64 field,u64 value){if(++writes==fail_write)return 1;vmcs[current][static_cast<u32>(field)]=value;return 2;}
u64 HvVmReadChecked(u64 field,u64* value){if(++reads==fail_read)return 1;
    *value=vmcs[current][static_cast<u32>(field)]^(reads==bad_read?1ULL:0ULL);return 2;}
namespace knhv {
bool BuildNativeLaunchRecoveryProgram(const NativeLaunchRecoveryProgramInput& input,NativeLaunchRecoveryProgram& output){
    if(planner_failure){if(planner_current_drift)current=0x3000;return false;}
    // the hosted link boundary substitutes kernel endpoints without simulating hardware entry
    auto adapted=input;adapted.guest_rip=upper+0x10000;adapted.guest_rsp=upper+0x20000;
    adapted.host_rip=upper+0x30000;adapted.host_rsp=upper+0x40000;
    return HostedAddressIndependentPlanner(adapted,output);
}
}
int main(){Positive();Failures();ReleaseReceipts();MutationBoundaries();RetainedInitialization();EarlyFailureCurrent();
    std::cout<<"RESULT "<<passed<<" passed, "<<failed<<" failed\n";return failed==0?0:1;}
