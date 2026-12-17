"""Execute the real native detector and guarded detector, checking ABI and no MSR."""
from build_native_microcode_guard import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *

raw,metadata=build();audit=json.loads((REPORTS/'native-profile-audit.json').read_text())
original=Path(audit['native_sources']['mcupdate']['path']).read_bytes();cases=[]
for base in [0x22200000,0x88a0a000]:
    for signature in [0x431,0x513,0x526,0x1530,0x1531,0x1532,0x153f,0x543,0x631,0x6f6,0xf31,0x20f00]:
        for vendor in ['GenuineIntel','AuthenticAMD']:
            outcomes=[]
            for image,patched in [(original,False),(raw,True)]:
                pe=pefile.PE(data=image);pe.relocate_image(base);mapped=pe.get_memory_mapped_image()
                u=Uc(UC_ARCH_X86,UC_MODE_32);u.ctl_set_cpu_model(UC_CPU_X86_PENTIUM)
                u.mem_map(base,(len(mapped)+4095)&~4095);u.mem_write(base,mapped)
                u.mem_map(0x10000000,0x10000);u.mem_map(0x11000000,4096)
                stack=0x10008000;u.reg_write(UC_X86_REG_ESP,stack);u.mem_write(stack,struct.pack('<I',0x11000000))
                saved={r:0x12340000+i for i,r in enumerate([UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP])}
                for r,v in saved.items():u.reg_write(r,v)
                flags=0x246;u.reg_write(UC_X86_REG_EFLAGS,flags);queries=[]
                def trace(u,at,size,_):
                    op=bytes(u.mem_read(at,min(size,2)))
                    if op in [b'\x0f\x30',b'\x0f\x32']:raise AssertionError('CPU detector touched MSR')
                    if op==b'\x0f\xa2':
                        leaf=u.reg_read(UC_X86_REG_EAX);queries.append(leaf)
                        chunks=struct.unpack('<III',vendor.encode())
                        values=[1,chunks[0],chunks[2],chunks[1]] if leaf==0 else [signature,0,0,0x1bf]
                        for r,v in zip([UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX],values):u.reg_write(r,v)
                        u.reg_write(UC_X86_REG_EIP,at+2)
                u.hook_add(UC_HOOK_CODE,trace);u.emu_start(base+0x4008,0x11000000,count=400)
                expected=signature if vendor=='GenuineIntel' and (not patched or (signature>>8)&15>=6) else 0
                assert u.reg_read(UC_X86_REG_EAX)==expected
                assert u.reg_read(UC_X86_REG_ESP)==stack+4 and u.reg_read(UC_X86_REG_EFLAGS)==flags
                assert all(u.reg_read(r)==v for r,v in saved.items())
                outcomes.append({'patched':patched,'result':hex(expected),'queries':queries})
            cases.append({'base':hex(base),'signature':hex(signature),'vendor':vendor,'outcomes':outcomes})
report('native-microcode-guard-tests.json',{'status':'pass','candidate_sha256':sha(raw),'cases':cases,
    'actual_detector_executed':True,'native_P6_plus_signature_preserved':True,'native_unsupported_CPU_path_selected_for_P5':True})
print(json.dumps({'status':'pass','cases':len(cases),'executions':len(cases)*2}))
