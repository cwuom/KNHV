#include "native_launch_source_fixture/vmm_internal.h"
#include "../src/vmx/native_host_memory_internal.h"
#include <array>
#include <iostream>
#include <map>

namespace {
constexpr u64 kLow = 0xFFFF800000020000ULL, kHigh = kLow + 0x4000;
constexpr u64 kRoot = 0x1000, kEpoch = 9;
constexpr u32 kSelf = 510;
alignas(4096) std::array<std::array<u64,512>,4> tables{};
alignas(4096) std::array<u8,0x40000> stack_bytes{};
VcpuContext cpu{};
knhv_native::HostMemory memory{};
std::map<u64,u32> aliases;
std::map<PMDL,bool> allocated;
int checks = 0, failures = 0, irql = DISPATCH_LEVEL;
u32 current_cpu = 0, allocations = 0, probes = 0, maps = 0;
u32 unlocks = 0, frees = 0, invalid_calls = 0;
u32 validity_reads = 0, physical_reads = 0, identity_reads = 0;
u32 direct_reads = 0, process_reads = 0, thread_reads = 0;
u32 change_thread_after_read = 0, change_process_after_read = 0;
u32 change_thread_during_physical = 0;
u32 fail_allocate = 0, fail_probe = 0, fail_map = 0, fail_pfn = 0;
u32 fail_validity = 0, fail_physical = 0, fail_identity = 0;
u64 cr3 = kRoot, stack_low = kLow, stack_high = kHigh;
u64 current_thread = 0xFFFF900000001000ULL;
u64 current_process = 0xFFFF900000002000ULL;
bool partial_probe = false;
bool held = false;
bool reject_recursive_mdl = false;
u32 recursive_mdl_calls = 0;
void Check(const char* name, bool good) {
    ++checks;
    if (!good) { ++failures; std::cout << "FAIL " << name << '\n'; }
}
void Initialize() {
    cpu = {}; memory.ready = 1; memory.self_slot = kSelf;
    memory.physical_bits = 48; memory.cpu_count = 1;
    cpu.VmcsPhys = 0x8000; cpu.State = VcpuVmxOn;
    cpu.VmcsCurrent = VmcsCurrentStateActive;
    cpu.NativeLaunchPrepared.ready = true;
    tables = {}; aliases.clear();
    tables[0][kSelf] = kRoot | 3;
    tables[0][256] = 0x2000 | 3;
    tables[1][0] = 0x3000 | 3;
    tables[2][0] = 0x4000 | 3;
    for (u32 i=0;i<64;++i) tables[3][32+i] = (0x100000 + i*4096ULL) | 3;
    for (u32 level=4,path=0;level!=0;--level) {
        u64 alias = 0;
        (void)knhv::NativeRecursiveTableVa(kSelf,level,path,alias);
        aliases[alias] = 4-level;
        path = (path<<9) | (level==4 ? 256U : 0U);
    }
    irql=DISPATCH_LEVEL; current_cpu=0; held=false; cr3=kRoot;
    allocations=probes=maps=unlocks=frees=invalid_calls=0;
    validity_reads=physical_reads=identity_reads=0;
    direct_reads=process_reads=thread_reads=0;
    change_thread_after_read=change_process_after_read=change_thread_during_physical=0;
    current_thread=0xFFFF900000001000ULL;current_process=0xFFFF900000002000ULL;
    fail_allocate=fail_probe=fail_map=fail_pfn=fail_validity=fail_physical=fail_identity=0;
    partial_probe=false;stack_low=kLow;stack_high=kHigh;g_ProcessorCount=1;
    reject_recursive_mdl=false;recursive_mdl_calls=0;
}
void Bound() {
    auto& record=cpu.NativeLaunch;
    record.phase=knhv::NativeLaunchPhase::Bound;
    record.binding={reinterpret_cast<u64>(&cpu),cpu.VmcsPhys,0x9000,kEpoch,1,0,1,1};
    irql=IPI_LEVEL; held=true;
}
void Cleanup() {
    held=false;irql=DISPATCH_LEVEL;current_cpu=0;
    cpu.NativeLaunch.phase=knhv::NativeLaunchPhase::Joined;
    Check("joined cleanup retains balanced MDL ownership",ReleaseNativeLaunchSource(cpu)&&allocated.empty()&&invalid_calls==0);
}
}
VcpuContext* g_VcpuData=&cpu;
u32 g_ProcessorCount=1,g_LinearAddressBits=48;
volatile LONG g_HvLifecycle=kHvLifecycleStarting;
namespace knhv_native { HostMemory* g_native_host_memory=&memory; }
u32 CurrentProcessorIndex(){return ++identity_reads==fail_identity?1U:current_cpu;}
int KeGetCurrentIrql(){return irql;}
u64 FixtureReadCr0(){return 0x80010001;}
u64 FixtureReadCr3(){return cr3;}
u64 FixtureReadCr4(){return 0x2020;}
u64 FixtureReadMsr(u32 index){return index==MSR_IA32_PAT ? 0x0007040600070406ULL : 0xD00;}
void* FixtureReturnAddress(){return reinterpret_cast<void*>(kHigh-0x1008);}
void* KeGetCurrentThread(){++thread_reads;return reinterpret_cast<void*>(current_thread);}
void* PsGetCurrentProcess(){
    ++process_reads;if(cpu.State==VcpuLaunched)++invalid_calls;
    return reinterpret_cast<void*>(current_process);
}
LONG64 FixtureReadNoFence64(const volatile LONG64* address){
    ++direct_reads;
    if(cpu.State==VcpuLaunched)++invalid_calls;
    const u64 linear=reinterpret_cast<u64>(address);
    const auto found=aliases.find(linear&~0xFFFULL);
    if(found==aliases.end()||(linear&7U)!=0){++invalid_calls;return 0;}
    const u64 value=tables[found->second][(linear&0xFFFU)/sizeof(u64)];
    if(direct_reads==change_thread_after_read)current_thread+=0x1000;
    if(direct_reads==change_process_after_read)current_process+=0x1000;
    return static_cast<LONG64>(value);
}
void IoGetStackLimits(ULONG_PTR* low,ULONG_PTR* high){*low=stack_low;*high=stack_high;}
BOOLEAN MmIsAddressValid(void* address){
    if(irql>DISPATCH_LEVEL||cpu.State==VcpuLaunched)++invalid_calls;
    return ++validity_reads!=fail_validity&&aliases.count(reinterpret_cast<u64>(address))!=0;
}
PHYSICAL_ADDRESS MmGetPhysicalAddress(void* address){
    PHYSICAL_ADDRESS out{};
    if(cpu.State==VcpuLaunched)++invalid_calls;
    const auto found=aliases.find(reinterpret_cast<u64>(address));
    if(found!=aliases.end())out.QuadPart=(found->second+1)*4096LL;
    if(++physical_reads==fail_physical)out.QuadPart^=4096;
    if(physical_reads==change_thread_during_physical)current_thread+=0x1000;
    return out;
}
PMDL IoAllocateMdl(void* address,ULONG bytes,BOOLEAN secondary,BOOLEAN quota,void* irp){
    ++allocations;if(irql>DISPATCH_LEVEL||secondary||quota||irp)++invalid_calls;
    if(aliases.count(reinterpret_cast<u64>(address))!=0){
        ++recursive_mdl_calls;if(reject_recursive_mdl)return nullptr;
    }
    if(allocations==fail_allocate)return nullptr;
    auto* mdl=new MDL{};mdl->original=reinterpret_cast<u64>(address);mdl->bytes=bytes;
    allocated[mdl]=true;return mdl;
}
void MmProbeAndLockPages(PMDL mdl,KPROCESSOR_MODE mode,LOCK_OPERATION operation){
    ++probes;if(irql>DISPATCH_LEVEL||mode!=KernelMode||operation!=IoReadAccess)++invalid_calls;
    if(aliases.count(mdl->original)!=0){
        ++recursive_mdl_calls;
        if(reject_recursive_mdl){
            RaiseException(EXCEPTION_ACCESS_VIOLATION,0,0,nullptr);return;
        }
    }
    if(probes==fail_probe){
        if(partial_probe)mdl->MdlFlags=MDL_PAGES_LOCKED;
        RaiseException(EXCEPTION_ACCESS_VIOLATION,0,0,nullptr);return;
    }
    if(mdl->original>=kLow&&mdl->original<kLow+knhv::kNativeLaunchSourceStackBytes){
        mdl->mapped=stack_bytes.data()+mdl->original-kLow;
        for(u32 i=0;i<mdl->bytes/4096;++i)mdl->pfns[i]=0x100+(mdl->original-kLow)/4096+i;
    }else{
        const auto found=aliases.find(mdl->original);
        if(found==aliases.end()){RaiseException(EXCEPTION_ACCESS_VIOLATION,0,0,nullptr);return;}
        mdl->pfns[0]=found->second+1;mdl->mapped=tables[found->second].data();
    }
    if(probes==fail_pfn)mdl->pfns[0]^=1;
    mdl->MdlFlags=MDL_PAGES_LOCKED;
}
u64* MmGetMdlPfnArray(PMDL mdl){return mdl->pfns;}
ULONG MmGetMdlByteCount(PMDL mdl){return mdl->bytes;}
void* MmGetSystemAddressForMdlSafe(PMDL mdl,ULONG priority){
    ++maps;if(irql>DISPATCH_LEVEL||priority!=(NormalPagePriority|MdlMappingNoWrite|MdlMappingNoExecute))++invalid_calls;
    if(maps==fail_map)return nullptr;
    return mdl->mapped;
}
void MmUnlockPages(PMDL mdl){++unlocks;if(irql>DISPATCH_LEVEL||mdl->MdlFlags!=MDL_PAGES_LOCKED)++invalid_calls;mdl->MdlFlags=0;}
void IoFreeMdl(PMDL mdl){++frees;if(irql>DISPATCH_LEVEL||mdl->MdlFlags!=0||allocated.erase(mdl)!=1)++invalid_calls;delete mdl;}
bool NativeLaunchFreezeHeld(){return held;}
bool MatchesFrozenNativeLaunch(u32 index,u64 epoch){return held&&index==0&&epoch==kEpoch;}
u64 HvVmPtrSt(u64* vmcs){*vmcs=cpu.VmcsPhys;return 0;}
void Positive(){
    Initialize();
    Check("actual preparation pins the live stack and records page-table lineage",PrepareNativeLaunchSource(cpu));
    Check("preparation maps only the pinned stack read-only and NX",cpu.NativeLaunchSource.ready&&probes==1&&maps==1&&invalid_calls==0);
    Check("preparation binds the actual thread process and all four table paths",
        cpu.NativeLaunchSource.thread==current_thread&&cpu.NativeLaunchSource.process==current_process&&cpu.NativeLaunchSource.table_count==4);
    Bound();knhv::NativeLaunchStackGuard guard{};
    const auto before=allocations+probes+maps+validity_reads;
    Check("actual frozen validation supplies only the checked stack interval",ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.epoch==kEpoch&&guard.low==kLow&&guard.high==kHigh);
    Check("IPI validation never allocates probes maps or checks MmIsAddressValid",allocations+probes+maps+validity_reads==before&&invalid_calls==0);
    Check("a held native source cannot release its pinned backing",!CanReleaseNativeLaunchSource(cpu)&&!ReleaseNativeLaunchSource(cpu)&&unlocks==0);
    held=false;irql=DISPATCH_LEVEL;cpu.NativeLaunch.phase=knhv::NativeLaunchPhase::Joined;
    Check("joined owner releases every leaf probe and allocation",ReleaseNativeLaunchSource(cpu)&&unlocks==1&&frees==1&&allocated.empty()&&invalid_calls==0);
    Check("empty release is idempotent",CanReleaseNativeLaunchSource(cpu)&&ReleaseNativeLaunchSource(cpu));
    Initialize();stack_high=stack_low+knhv::kNativeLaunchSourceStackBytes;
    Check("the entire 64-page maximum normal stack is pinned",PrepareNativeLaunchSource(cpu)&&cpu.NativeLaunchSource.stack_pages==64);
    Bound();Check("the maximum stack rewalk uses the same production walker",ValidateFrozenNativeLaunchSource(cpu,guard));Cleanup();
    Initialize();Check("cross-CPU cleanup begins from a prepared source",PrepareNativeLaunchSource(cpu));
    current_cpu=1;cpu.NativeLaunch.phase=knhv::NativeLaunchPhase::Joined;
    Check("a drained coordinator can release another CPU source",ReleaseNativeLaunchSource(cpu)&&allocated.empty()&&invalid_calls==0);
    Initialize();stack_low+=8;stack_high-=24;
    Check("non-page-aligned real stack bounds can be pinned",PrepareNativeLaunchSource(cpu)&&cpu.NativeLaunchSource.stack_pages==4);
    Bound();guard={};
    Check("rounded MDL backing never expands the real published guard",ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.low==stack_low&&guard.high==stack_high);
    Cleanup();
    Initialize();stack_low+=8;stack_high=stack_low+knhv::kNativeLaunchSourceStackBytes;
    Check("rounding a legal byte span beyond 64 pages fails before pinning",!PrepareNativeLaunchSource(cpu)&&allocated.empty()&&allocations==0);
}
void PrepareFailures(){
    for(u32 kind=0;kind<5;++kind)for(u32 point=1;point<=1;++point){
        Initialize();
        if(kind==0)fail_allocate=point;
        if(kind==1)fail_probe=point;
        if(kind==2){fail_probe=point;partial_probe=true;}
        if(kind==3)fail_map=point;
        if(kind==4)fail_pfn=point;
        Check("every actual MDL failure rejects and unwinds partial preparation",!PrepareNativeLaunchSource(cpu)&&
            !cpu.NativeLaunchSource.ready&&allocated.empty()&&invalid_calls==0&&CanReleaseNativeLaunchSource(cpu));
    }
    for(u32 kind=0;kind<2;++kind)for(u32 point=1;point<=4;++point){
        Initialize();if(kind==0)fail_validity=point;else fail_physical=point;
        Check("DPC alias checks fail before unverified table dereference",!PrepareNativeLaunchSource(cpu)&&allocated.empty()&&invalid_calls==0);
    }
    for(u32 fault=0;fault<10;++fault){
        Initialize();
        if(fault==0)stack_low=0;
        if(fault==1)stack_high=stack_low;
        if(fault==2)stack_high=stack_low+0x41000;
        if(fault==3)stack_high=~u64{0};
        if(fault==4)stack_high=stack_low+0x1000;
        if(fault==5)irql=IPI_LEVEL;
        if(fault==6)cpu.NativeLaunchPrepared.ready=false;
        if(fault==7)memory.ready=0;
        if(fault==8)memory.self_slot=255;
        if(fault==9)memory.physical_bits=53;
        Check("invalid bounds source readiness IRQL and profile cannot publish",!PrepareNativeLaunchSource(cpu)&&!cpu.NativeLaunchSource.ready&&allocated.empty()&&invalid_calls==0);
    }
    Initialize();Check("identity baseline preparation succeeds",PrepareNativeLaunchSource(cpu));
    const u32 count=identity_reads;Cleanup();
    for(u32 point=1;point<=count;++point){
        Initialize();fail_identity=point;
        Check("each production DPC identity failure unwinds its own allocation",!PrepareNativeLaunchSource(cpu)&&allocated.empty()&&invalid_calls==0);
    }
}
void FrozenFailures(){
    for(u32 fault=0;fault<16;++fault){
        Initialize();Check("frozen fault starts from a real pinned cache",PrepareNativeLaunchSource(cpu));Bound();
        auto& s=cpu.NativeLaunchSource;
        auto* mdl=static_cast<PMDL>(s.stack_mdl);
        const auto old=s;
        const u32 api_before=allocations+probes+maps+validity_reads;
        if(fault==0)cr3|=1;
        if(fault==1)tables[0][256]=0x9000|3;
        if(fault==2)tables[3][32]&=~2ULL;
        if(fault==3){tables[0][256]|=4;tables[1][0]|=4;tables[2][0]|=4;tables[3][32]|=4;}
        if(fault==4)tables[3][32]^=0x1000;
        if(fault==5)tables[3][32]|=8;
        if(fault==6)tables[0][kSelf]^=0x1000;
        if(fault==7)++stack_high;
        if(fault==8)current_cpu=1;
        if(fault==9)++cpu.NativeLaunch.binding.attempt;
        if(fault==10)++cpu.NativeLaunch.binding.epoch;
        if(fault==11)s.table_count=33;
        if(fault==12)mdl->MdlFlags=0;
        if(fault==13)s.stack_locked=false;
        if(fault==14)s.tables[3].address=0;
        if(fault==15)s.ready=false;
        knhv::NativeLaunchStackGuard guard{77,1,2,3};
        Check("fresh IPI source drift never publishes a partial guard",!ValidateFrozenNativeLaunchSource(cpu,guard)&&
            guard.epoch==77&&guard.low==1&&guard.high==2&&guard.required_bytes==3);
        Check("every IPI rejection keeps its leaf MDL and never prepares memory",allocated.size()==1&&
            allocations+probes+maps+validity_reads==api_before&&invalid_calls==0);
        s=old;mdl->MdlFlags=MDL_PAGES_LOCKED;Cleanup();
    }
    Initialize();Check("A/D update starts from a pinned source",PrepareNativeLaunchSource(cpu));Bound();
    for(auto& table:tables)for(auto& entry:table)if((entry&1)!=0)entry|=0x60;
    knhv::NativeLaunchStackGuard guard{};
    Check("hardware A/D updates retain the live pinned PFNs",ValidateFrozenNativeLaunchSource(cpu,guard));
    const u32 count=identity_reads;Cleanup();
    Initialize();(void)PrepareNativeLaunchSource(cpu);Bound();identity_reads=0;
    (void)ValidateFrozenNativeLaunchSource(cpu,guard);const u32 frozen_count=identity_reads;Cleanup();
    for(u32 point=1;point<=frozen_count;++point){
        Initialize();(void)PrepareNativeLaunchSource(cpu);Bound();identity_reads=0;fail_identity=point;
        guard={};Check("every frozen identity failure leaves the source owned",!ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.epoch==0&&allocated.size()==1);
        fail_identity=0;Cleanup();
    }
    Check("identity sweeps exercise a nontrivial real call path",count>10&&frozen_count>10);
}
void ReleaseFailures(){
    for(u32 phase=0;phase<=static_cast<u32>(knhv::NativeLaunchPhase::Failed);++phase){
        Initialize();(void)PrepareNativeLaunchSource(cpu);
        cpu.NativeLaunch.phase=static_cast<knhv::NativeLaunchPhase>(phase);
        const bool allowed=phase==0||cpu.NativeLaunch.phase==knhv::NativeLaunchPhase::Joined||cpu.NativeLaunch.phase==knhv::NativeLaunchPhase::Cancelled;
        Check("release requires an idle cancelled or actually joined callback",CanReleaseNativeLaunchSource(cpu)==allowed);
        if(!allowed)Check("unresolved release retains every MDL",!ReleaseNativeLaunchSource(cpu)&&allocated.size()==1);
        Cleanup();
    }
    Initialize();(void)PrepareNativeLaunchSource(cpu);cpu.NativeLaunchSource.preparing=true;
    Check("in-progress preparation cannot be freed",!CanReleaseNativeLaunchSource(cpu)&&!ReleaseNativeLaunchSource(cpu));
    cpu.NativeLaunchSource.preparing=false;Cleanup();
    Initialize();(void)PrepareNativeLaunchSource(cpu);current_cpu=1;
    const auto owner=cpu.NativeLaunchSource.owner;
    Check("a foreign preparation cannot release another CPU source",!PrepareNativeLaunchSource(cpu)&&allocated.size()==1&&cpu.NativeLaunchSource.owner==owner);
    Cleanup();
}
void LineageFailures(){
    for(u32 fault=0;fault<11;++fault){
        Initialize();Check("lineage fault begins with actual source preparation",PrepareNativeLaunchSource(cpu));Bound();
        auto& source=cpu.NativeLaunchSource;const auto saved=source;
        const u64 saved_thread=current_thread,saved_process=current_process;
        const u32 before=allocations+probes+maps+validity_reads;
        if(fault==0)source.tables[0].level=3;
        if(fault==1)source.tables[0].path=1;
        if(fault==2)source.tables[0].address^=0x1000;
        if(fault==3)source.tables[0].verified=false;
        if(fault==4){source.tables[4]=source.tables[0];source.table_count=5;}
        if(fault==5)source.tables[0].frame^=0x1000;
        if(fault==6)current_thread+=0x1000;
        if(fault==7)current_process+=0x1000;
        if(fault==8)source.thread+=0x1000;
        if(fault==9)source.process+=0x1000;
        if(fault==10)source.table_count=0;
        knhv::NativeLaunchStackGuard guard{77,1,2,3};
        Check("IPI rejects forged lineage and thread or process drift without publishing authority",
            !ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.epoch==77&&guard.low==1&&guard.high==2&&
            guard.required_bytes==3&&source.frozen_epoch==0&&source.range_epoch==0&&allocated.size()==1);
        Check("lineage rejection never calls a DPC-only memory preparation API",
            allocations+probes+maps+validity_reads==before&&invalid_calls==0);
        source=saved;current_thread=saved_thread;current_process=saved_process;Cleanup();
    }
}
void DpcReadFailures(){
    Initialize();Check("native read fault sweep obtains the production DPC baseline",PrepareNativeLaunchSource(cpu));
    const u32 dpc_physical=physical_reads,dpc_direct=direct_reads,dpc_validity=validity_reads;Cleanup();
    for(u32 point=1;point<=dpc_physical;++point){
        Initialize();fail_physical=point;
        Check("each DPC physical identity check rejects a remapped recursive frame",
            !PrepareNativeLaunchSource(cpu)&&allocated.empty()&&!cpu.NativeLaunchSource.ready&&invalid_calls==0);
    }
    for(u32 point=1;point<=dpc_validity;++point){
        Initialize();fail_validity=point;
        Check("each DPC validity failure rejects before an invalid recursive dereference",
            !PrepareNativeLaunchSource(cpu)&&allocated.empty()&&!cpu.NativeLaunchSource.ready&&invalid_calls==0);
    }
    for(u32 kind=0;kind<2;++kind)for(u32 point=1;point<=dpc_direct;++point){
        Initialize();if(kind==0)change_thread_after_read=point;else change_process_after_read=point;
        Check("each DPC native table read rechecks thread and process before publishing",
            !PrepareNativeLaunchSource(cpu)&&allocated.empty()&&!cpu.NativeLaunchSource.ready&&invalid_calls==0);
    }
    Check("DPC failure sweeps cover each table load and both physical guards",
        dpc_direct>=20&&dpc_physical>dpc_direct*2);
}
void FrozenReadFailures(){
    Initialize();(void)PrepareNativeLaunchSource(cpu);Bound();physical_reads=direct_reads=0;
    knhv::NativeLaunchStackGuard guard{};
    Check("native read fault sweep obtains the production IPI baseline",ValidateFrozenNativeLaunchSource(cpu,guard));
    const u32 frozen_physical=physical_reads,frozen_direct=direct_reads;Cleanup();
    for(u32 point=1;point<=frozen_physical;++point){
        Initialize();(void)PrepareNativeLaunchSource(cpu);Bound();physical_reads=0;fail_physical=point;
        guard={};const u32 validity_before=validity_reads;
        Check("each IPI pre-read and post-read physical mismatch rejects cached frame reuse",
            !ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.epoch==0&&allocated.size()==1&&
            validity_reads==validity_before&&invalid_calls==0);
        fail_physical=0;Cleanup();
    }
    for(u32 kind=0;kind<2;++kind)for(u32 point=1;point<=frozen_direct;++point){
        Initialize();(void)PrepareNativeLaunchSource(cpu);Bound();direct_reads=0;
        if(kind==0)change_thread_after_read=point;else change_process_after_read=point;
        guard={};Check("each IPI native table read rechecks thread and process before publishing",
            !ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.epoch==0&&allocated.size()==1&&invalid_calls==0);
        Cleanup();
    }
    for(u32 kind=0;kind<2;++kind){
        Initialize();(void)PrepareNativeLaunchSource(cpu);Bound();physical_reads=direct_reads=0;
        change_thread_during_physical=kind+1;guard={};
        Check("native identity drift around the direct load cannot publish a guard",
            !ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.epoch==0&&direct_reads==kind&&allocated.size()==1);
        Cleanup();
    }
    Check("native failure sweeps cover each actual table load and both physical guards",
        frozen_direct>=20&&frozen_physical==frozen_direct*2);
}
#include "native_launch_source_fixture/read_cases.h"
int main(){
    for(const u32 ranges:{0U,4U}){
        SetReturnRanges(ranges);Initialize();reject_recursive_mdl=true;
        Check("0x1380 regression prepares stack and return resources without recursive page-table MDLs",
            PrepareNativeLaunchSource(cpu)&&recursive_mdl_calls==0&&allocations==ranges+1&&probes==ranges+1);
        Bound();knhv::NativeLaunchStackGuard guard{};
        Check("0x1380 regression validates recorded tables with no IPI MDL or validity calls",
            ValidateFrozenNativeLaunchSource(cpu,guard)&&guard.epoch==kEpoch&&recursive_mdl_calls==0&&invalid_calls==0);
        Cleanup();return_count=0;
    }
    Positive();PrepareFailures();FrozenFailures();ReleaseFailures();
    LineageFailures();DpcReadFailures();FrozenReadFailures();
    RootReadPositive();RootReadFailures();RootReadPhysicalFailures();
    ReturnRangePositive();ReturnRangeFailures();
    std::cout<<checks-failures<<" passed, "<<failures<<" failed\n";
    return failures==0?0:1;
}
