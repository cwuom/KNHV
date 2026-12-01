#include "test_support.h"
#include "knhv_native_launch_attempt.h"
#include "knhv_native_first_exit.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using Word = unsigned long long;
struct alignas(64) Model {
    std::array<Word,32> state{};
    std::array<Word,16> reads{};
    std::array<unsigned char,0x2000> idt{};
    knhv::NativeLaunchAttempt attempt{};
    std::array<unsigned char,0x200> prefix_stack{};
    std::array<unsigned char,0x1180> frame{};
    std::array<Word,5> nmi{};
};
static_assert(offsetof(Model, reads)==0x100);
static_assert(offsetof(Model, idt)==0x180);
extern "C" void HvTestNativeFirstExit(Model*);
extern "C" unsigned char firstTestEntry, firstTestNormal, firstTestEnd;
extern "C" unsigned char firstTestMode, firstTestXsaves;
void Store(void* where,std::size_t offset,Word value){std::memcpy(static_cast<unsigned char*>(where)+offset,&value,8);}
Word Load(const void* where,std::size_t offset){Word value=0;std::memcpy(&value,static_cast<const unsigned char*>(where)+offset,8);return value;}
void Initialize(Model& m,Word reason=10){
    m={};
    new(m.idt.data()+0x1980) knhv::NativeFirstExitControl{};
    const Word idt=reinterpret_cast<Word>(m.idt.data()),f=reinterpret_cast<Word>(m.frame.data());
    const Word owner=0xFFFF800000001000ULL,vmcs=0x2000;
    m.state[0]=idt;m.state[1]=f;m.state[2]=vmcs;m.state[3]=reason;m.state[4]=77;
    m.state[5]=reinterpret_cast<Word>(&firstTestEntry);m.state[6]=f;
    m.state[7]=0x9000;m.state[8]=0x2020;m.state[9]=3;m.state[10]=0x900;
    m.state[11]=0x400;m.state[12]=0;m.state[13]=0x123456780000ULL;
    m.state[26]=reinterpret_cast<Word>(m.nmi.data());
    m.frame.fill(0xA5);
    for(std::size_t offset=0x1158;offset<0x1180;offset+=8)Store(m.frame.data(),offset,0x11110000+offset);
    Store(m.frame.data(),0x1158,0x400);Store(m.frame.data(),0x1160,0);
    Store(m.frame.data(),0x1168,3);Store(m.frame.data(),0x1170,0x900);Store(m.frame.data(),0x1178,m.state[13]);
    auto put=[&](std::size_t offset,Word value){Store(m.idt.data(),offset,value);};
    put(0x1000,0x4B4E4856454E5452ULL);put(0x1008,0x100000040ULL);
    put(0x1020,owner);put(0x1028,vmcs);put(0x1030,vmcs);
    put(0x1040,0x4B4E48564E4D4931ULL);put(0x1048,0x100000040ULL);
    put(0x1050,owner);put(0x1058,idt);
    put(0x1080,0x4B4E48564E4D4944ULL);put(0x1088,0x100000080ULL);
    put(0x1090,owner);put(0x1098,idt);put(0x10A0,vmcs);put(0x10A8,f);
    const std::size_t c=0x1980;
    put(c,0x4B4E485646535431ULL);put(c+8,0x100000180ULL);put(c+0x10,owner);put(c+0x18,idt);
    put(c+0x20,f);put(c+0x28,f+0x1180);put(c+0x30,vmcs);put(c+0x40,7);put(c+0x48,9);
    put(c+0x50,reinterpret_cast<Word>(&m.attempt.capture));put(c+0x58,reinterpret_cast<Word>(m.attempt.image));
    put(c+0x68,1);put(c+0x88,reinterpret_cast<Word>(&firstTestEntry));put(c+0x90,reinterpret_cast<Word>(&firstTestNormal));
    put(c+0x98,7);put(c+0xC8,17);put(c+0xD0,m.state[7]);put(c+0xD8,m.state[8]);put(c+0xE0,f-0x200);
    m.attempt.binding={owner,vmcs,f,7,9,0,1,17};
    auto& capture=m.attempt.capture;
    capture.phase=2;capture.owner=owner;capture.vmcs=vmcs;capture.epoch=7;capture.attempt=9;
    capture.image=reinterpret_cast<Word>(m.attempt.image);capture.image_bytes=512;
    m.nmi={reinterpret_cast<Word>(&firstTestEntry),0x10,2,f,0};
    firstTestMode=0;firstTestXsaves=0;
}
void Positive(TestState& state){
    Model m;Initialize(m);HvTestNativeFirstExit(&m);
    Check(state,"normal first exit forwards only after canonical HOST fields",m.state[19]==1&&Load(m.idt.data(),0x19E8)==3);
    auto& control=*reinterpret_cast<knhv::NativeFirstExitControl*>(m.idt.data()+0x1980);
    const knhv::NativeFirstExitSeed seed{control.owner,control.idtr,control.frame,control.stack,control.vmcs,
        control.first_rip,control.normal_rip,control.stack_low,control.cpu};
    const knhv::NativeFirstExitArm arm{m.attempt.binding,0,reinterpret_cast<Word>(&m.attempt.capture),
        reinterpret_cast<Word>(m.attempt.image),0,m.state[7],m.state[8]};
    Check(state,"the actual ASM normal producer satisfies the shared canonical-publication input",
        knhv::IsNativeFirstExitNormalReceipt(control,seed,arm));
    bool gprs=true;for(std::size_t i=0;i<15;++i)gprs=gprs&&Load(m.frame.data(),0x1000+i*8)==0xA100+i;
    Check(state,"normal forwarding restores all fifteen candidate GPRs",gprs);
    Check(state,"normal classification reads only raw reason and canonical HOST readback",
        m.state[14]==3&&m.state[15]==2&&m.reads[0]==0x4402&&m.reads[1]==0x6C16&&m.reads[2]==0x6C14);
    for(const Word basic:{Word{33},Word{34}}){Initialize(m,0x80000000ULL|basic);HvTestNativeFirstExit(&m);
        Check(state,"late first exit establishes host readiness without guest reads",m.state[19]==2&&Load(m.idt.data(),0x19E8)==6);}
    Initialize(m);m.state[21]=1;HvTestNativeFirstExit(&m);
    Check(state,"latched first-entry NMI stays owned before canonical publication",m.state[19]==11&&Load(m.idt.data(),0x1068)==1&&
        (Load(m.idt.data(),0x19E8)&(Word{1}<<32))!=0);
}
void NmiCases(TestState& state){
    Model m;
    for(const Word phase:{Word{1},Word{2},Word{3},Word{5},Word{6},Word{7}}){
        Initialize(m);m.state[21]=1;Store(m.idt.data(),0x19E8,phase);
        HvTestNativeFirstExit(&m);
        Check(state,"every unpublished first-entry phase retains NMI ownership",m.state[19]==11&&
            Load(m.idt.data(),0x19E8)==((Word{1}<<32)|phase)&&Load(m.idt.data(),0x1068)==1&&Load(m.idt.data(),0x1070)==1);
        Check(state,"the NMI hook preserves its entry pointer hardware frame and stack",m.state[23]==m.state[0]+0x1000&&
            m.state[24]==m.state[26]&&m.state[25]==m.state[1]-0x88);
        bool gprs=true;for(std::size_t i=0;i<15;++i)gprs=gprs&&Load(m.frame.data(),0x1000+i*8)==0xA100+i;
        Check(state,"the actual latch hook and ISR restore preserve all fifteen GPRs",gprs);
    }
    Initialize(m);m.state[21]=1;Store(m.idt.data(),0x19E8,4);
    m.nmi[0]+=0x10000;HvTestNativeFirstExit(&m);
    Check(state,"a fabricated published phase cannot release ordinary NMI ownership",m.state[19]==0);
    Initialize(m);m.state[21]=1;Store(m.idt.data(),0x19E8,4);
    Store(m.idt.data(),0x19F0,10);Store(m.idt.data(),0x1A00,1);
    Store(m.idt.data(),0x1A20,7);Store(m.idt.data(),0x1A28,3);Store(m.idt.data(),0x1A40,7);
    m.nmi[0]+=0x10000;m.state[2]=0x3000;Store(m.idt.data(),0x1010,1);Store(m.idt.data(),0x1018,1);
    HvTestNativeFirstExit(&m);
    Check(state,"published NMI outside the forward range permits the later VMCS02 chain",m.state[19]==10&&Load(m.idt.data(),0x19E8)==4);
    Check(state,"the published range exemption performs no VMX ownership read",m.state[31]==0);
    Initialize(m);m.state[21]=1;Store(m.idt.data(),0x19E8,3);Store(m.idt.data(),0x1A20,7);
    HvTestNativeFirstExit(&m);
    Check(state,"phase3 retains NMI ownership while canonical revision precedes CAS",m.state[19]==11&&
        Load(m.idt.data(),0x19E8)==((Word{1}<<32)|3));
    Initialize(m);m.state[21]=1;Store(m.idt.data(),0x19E8,4);
    Store(m.idt.data(),0x19F0,10);Store(m.idt.data(),0x1A00,1);
    Store(m.idt.data(),0x1A20,7);Store(m.idt.data(),0x1A28,3);Store(m.idt.data(),0x1A40,7);
    HvTestNativeFirstExit(&m);
    Check(state,"phase4 still owns an NMI at the ASM forwarding boundary",m.state[19]==11&&
        Load(m.idt.data(),0x19E8)==((Word{1}<<32)|4));
}
void Failures(TestState& state){
    Model m;
    const std::array<std::size_t,24> offsets{0x1980,0x1988,0x1990,0x1998,0x19A0,0x19A8,
        0x19B0,0x19B8,0x19C0,0x19C8,0x19D0,0x19D8,0x19E0,0x1A08,0x1A10,
        0x1A18,0x1A30,0x1A48,0x1A50,0x1A58,0x1A60,0x1A68,0x1020,0x1058};
    for(const auto offset:offsets){
        Initialize(m);
        const Word value=offset==0x1A30?0x7FFFFFFFULL:offset==0x1A60?m.state[1]:Load(m.idt.data(),offset)^8;
        Store(m.idt.data(),offset,value);HvTestNativeFirstExit(&m);
        Check(state,"binding metadata corruption rejects before any VMCS read or write",
            m.state[19]==0&&m.state[14]==0&&m.state[15]==0);
    }
    for(Word fault=0;fault<10;++fault){
        Initialize(m);
        if(fault==0)m.state[2]=0x3000;
        if(fault==1)Store(m.idt.data(),0x19D0,0x0000800000000000ULL);
        if(fault==2)Store(m.idt.data(),0x19E8,Word{1}<<33);
        if(fault==3)Store(m.idt.data(),0x19E8,8);
        if(fault==4)Store(m.idt.data(),0x1A30,0x7FFFFFFF);
        if(fault==5)m.attempt.capture.phase=1;
        if(fault==6)m.attempt.capture.early_flags=1;
        if(fault==7)++m.attempt.binding.work_generation;
        if(fault==8)++m.attempt.root_sequence;
        if(fault==9)m.state[8]^=1;
        HvTestNativeFirstExit(&m);
        Check(state,"invalid current state pointer phase and attempt cannot classify",m.state[19]==0&&m.state[14]==0&&m.state[15]==0);
    }
    for(Word point=1;point<=3;++point){
        Initialize(m);m.state[16]=point;HvTestNativeFirstExit(&m);
        Check(state,"each canonical VMREAD failure retains a failed transaction",m.state[19]==0&&Load(m.idt.data(),0x19E8)==7);
    }
    for(Word point=1;point<=2;++point){
        Initialize(m);m.state[17]=point;HvTestNativeFirstExit(&m);
        Check(state,"each canonical VMWRITE failure cannot forward",m.state[19]==0&&Load(m.idt.data(),0x19E8)==7);
    }
    for(const Word reason:{Word{0x80000029},Word{0x80000000},Word{0x10000000A}}){
        Initialize(m,reason);HvTestNativeFirstExit(&m);
        Check(state,"undefined late reasons never read qualification or guest state",
            m.state[19]==0&&m.state[14]==1&&m.state[15]==0&&m.reads[0]==0x4402);
    }
    for(Word point=1;point<=2;++point){
        Initialize(m,0x80000021);m.state[16]=point;HvTestNativeFirstExit(&m);
        Check(state,"raw and qualification failures do not enter the late adapter",m.state[19]==0&&Load(m.idt.data(),0x19E8)==7);
    }
}
void HostReady(TestState& state){
    Model m;
    for(const Word mode:{Word{0},Word{1},Word{2}}){
        Initialize(m,0x80000022);firstTestMode=static_cast<unsigned char>(mode);firstTestXsaves=mode==2?1:0;
        m.state[9]=7;m.state[10]=0x1900;m.state[11]=0x405;m.state[12]=3;m.state[13]=0;
        std::array<unsigned char,0x1180> image{};std::memcpy(image.data(),m.attempt.image,image.size());
        std::array<Word,5> tail{};for(std::size_t i=0;i<tail.size();++i)tail[i]=Load(m.frame.data(),0x1158+i*8);
        HvTestNativeFirstExit(&m);
        Check(state,"late host readiness restores actual debug and KGS values before dispatch",m.state[19]==2&&
            m.state[11]==0x400&&m.state[12]==0&&m.state[13]==0x123456780000ULL&&Load(m.idt.data(),0x1A38)==1);
        Check(state,"late selector restore follows the real FX XSAVE and XSAVES branches",
            m.state[9]==(mode==0?7:3)&&m.state[10]==(mode==2?0x900:0x1900));
        bool intact=true;for(std::size_t i=0;i<0x1000;++i)intact=intact&&m.frame[i]==0xA5;
        Check(state,"late classification never saves candidate XSTATE over either image",intact&&std::memcmp(m.attempt.image,image.data(),image.size())==0&&
            m.state[14]==2&&m.state[15]==0&&m.reads[0]==0x4402&&m.reads[1]==0x6400);
        bool slots=true;for(std::size_t i=0;i<tail.size();++i)slots=slots&&tail[i]==Load(m.frame.data(),0x1158+i*8);
        Check(state,"all five persistent host slots survive the dedicated prefix",slots);
    }
    for(const Word point:{Word{2},Word{4},Word{6},Word{8},Word{10}}){
        Initialize(m,0x80000021);firstTestMode=2;firstTestXsaves=1;m.state[29]=(Word{1}<<32)|point;
        HvTestNativeFirstExit(&m);
        Check(state,"incorrect actual host readback never produces readiness",m.state[19]==0&&
            Load(m.idt.data(),0x19E8)==7&&Load(m.idt.data(),0x1A38)==0);
    }
    for(Word point=1;point<=10;++point){
        Initialize(m,0x80000021);firstTestMode=2;firstTestXsaves=1;m.state[29]=point;HvTestNativeFirstExit(&m);
        Check(state,"each host restore or readback failure prevents host-ready dispatch",m.state[19]==0&&
            Load(m.idt.data(),0x19E8)==7&&Load(m.idt.data(),0x1A38)==0);
    }
    Initialize(m);Store(m.idt.data(),0x19E8,(Word{1}<<32)|1);HvTestNativeFirstExit(&m);
    Check(state,"classification phase transitions retain sticky cancellation",m.state[19]==1&&Load(m.idt.data(),0x19E8)==((Word{1}<<32)|3));
    Initialize(m,0x80000021);Store(m.frame.data(),0x1158,0x2400);m.state[11]=0x405;
    HvTestNativeFirstExit(&m);
    Check(state,"DR7 GD is rejected before any debug-register read or write",m.state[19]==0&&
        Load(m.idt.data(),0x19E8)==7&&Load(m.idt.data(),0x1A38)==0&&m.state[11]==0x405&&m.state[30]==0);
}
}
extern "C" { Model* gFirstExitFixture=nullptr; }
void RunNativeFirstExitAsmContract(TestState& state){Positive(state);NmiCases(state);Failures(state);HostReady(state);}
} // namespace knhv_tests
