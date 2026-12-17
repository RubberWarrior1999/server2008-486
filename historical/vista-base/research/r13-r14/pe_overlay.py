"""Small guarded PE overlay builder; no disk or media operations."""
import struct
from common import *
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def align(v,a):return (v+a-1)//a*a


class Overlay:
    def __init__(self,raw,rva=None):
        self.raw=raw;self.pe=pefile.PE(data=raw);self.edits=[];self.relocations=[];self.removed_relocations=set()
        self.rva=rva or align(self.pe.OPTIONAL_HEADER.SizeOfImage,0x1000)
        self.decoder=Cs(CS_ARCH_X86,CS_MODE_32);self.decoder.skipdata=True
        self.instructions={};self.targets=set();self.caves=[];self.preceding={}
        for s in self.pe.sections:
            if s.Characteristics&0x20000000:
                retain_until=0;previous=None;previous_rows=[];padding=[];padding_allowed=False
                for i in self.decoder.disasm(s.get_data()[:s.Misc_VirtualSize],s.VirtualAddress):
                    interesting=i.mnemonic in ['rdtsc','cpuid','cmpxchg8b','lock cmpxchg8b'] or 'cr4' in i.op_str
                    if interesting:
                        retain_until=i.address+32;self.preceding[i.address]=list(previous_rows)
                    if i.address<retain_until:self.instructions[i.address]=i
                    if i.mnemonic in ['int3','nop'] and bytes(i.bytes) in [b'\xcc',b'\x90']:
                        if not padding:padding_allowed=previous is not None and previous.mnemonic.startswith(('ret','jmp'))
                        padding.append(i.address)
                    else:
                        if padding_allowed and len(padding)>=5:self.caves.extend(padding[:len(padding)-4])
                        padding=[];padding_allowed=False
                    if i.mnemonic.startswith(('j','call','loop')) and i.op_str.startswith('0x'):
                        self.targets.add(int(i.op_str,16))
                    previous=i;previous_rows=(previous_rows+[i])[-3:]
        for item in getattr(self.pe,'DIRECTORY_ENTRY_EXPORT',type('X',(),{'symbols':[]})()).symbols:
            self.targets.add(item.address)
        self.targets.add(self.pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        self.old_relocs={e.rva:e for b in getattr(self.pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3}

    def edit(self,rva,old,new,label):
        if len(old)!=len(new) or self.pe.get_data(rva,len(old))!=old:raise ValueError('Patch bytes mismatch: '+label)
        if any(max(rva,e['rva'])<min(rva+len(old),e['rva']+len(bytes.fromhex(e['original']))) for e in self.edits):
            raise ValueError('Overlapping patches')
        self.edits.append({'rva':rva,'original':old.hex(),'replacement':new.hex(),'label':label})

    def displaced(self,site,minimum=5):
        out=[];cursor=site
        while cursor<site+minimum:
            i=self.instructions.get(cursor)
            if i is None or i.mnemonic=='.byte':raise ValueError('No verified instruction boundary')
            if cursor!=site and cursor in self.targets:raise ValueError('Incoming edge inside hook')
            out.append(i);cursor+=i.size
        return out

    def replay(self,c,rows):
        for i in rows:
            new_rva=c.rva+len(c.data);raw=bytes(i.bytes)
            if i.mnemonic.startswith(('loop','jecxz','jcxz')):raise ValueError('Unsupported relative loop')
            if i.mnemonic.startswith(('j','call')) and i.op_str.startswith('0x'):
                target=int(i.op_str,16)
                if raw[0] in [0xe8,0xe9,0xeb]:op='e8' if raw[0]==0xe8 else 'e9'
                elif 0x70<=raw[0]<=0x7f:op=f'0f{raw[0]+0x10:02x}'
                elif raw[:1]==b'\x0f' and 0x80<=raw[1]<=0x8f:op=raw[:2].hex()
                else:raise ValueError('Unsupported relative transfer')
                c.branch(op,target)
            else:
                c.data.extend(raw)
                for old in self.old_relocs:
                    if i.address<=old<i.address+i.size:
                        self.relocations.append(new_rva+old-i.address)

    def detour(self,c,site,body,label):
        rows=self.displaced(site);length=sum(i.size for i in rows);start=c.rva+len(c.data)
        # Reject internal targets in the stolen block, including self branches.
        if any(site<int(i.op_str,16)<site+length for i in rows if i.mnemonic.startswith(('j','call')) and i.op_str.startswith('0x')):
            raise ValueError('Internal transfer in stolen block')
        body(c,rows[0]);self.replay(c,rows[1:]);c.branch('e9',site+length)
        self.edit(site,self.pe.get_data(site,length),b'\xe9'+struct.pack('<i',start-site-5)+b'\x90'*(length-5),label)
        for r in self.old_relocs:
            if site<=r<site+length:self.removed_relocations.add(r)
        return {'site':hex(site),'trampoline':hex(start),'length':length,'label':label}

    def short_detour(self,c,site,body,label):
        ins=self.instructions[site];start=c.rva+len(c.data)
        for cave in self.caves:
            if not -128<=cave-site-2<=127:continue
            if any(cave<=t<cave+5 for t in self.targets):continue
            if any(cave<=r<cave+5 for r in self.old_relocs):continue
            if any(max(cave,e['rva'])<min(cave+5,e['rva']+len(bytes.fromhex(e['original']))) for e in self.edits):continue
            body(c,ins);c.branch('e9',site+ins.size)
            self.edit(cave,self.pe.get_data(cave,5),b'\xe9'+struct.pack('<i',start-cave-5),label+'_near_cave')
            self.edit(site,bytes(ins.bytes),b'\xeb'+struct.pack('<b',cave-site-2)+b'\x90'*(ins.size-2),label)
            return {'site':hex(site),'trampoline':hex(start),'length':ins.size,'label':label,
                'near_cave':hex(cave),'cave_admission':'NOP/INT3 padding after RET/JMP, no known direct/export/entry edge; indirect reachability not proved'}
        raise ValueError('No admitted short-jump cave')

    def backward_detour(self,c,site,body,label):
        ins=self.instructions[site];pre=[]
        for item in reversed(self.preceding[site]):
            pre.insert(0,item)
            if sum(i.size for i in pre)+ins.size>=5:break
        if not pre or site in self.targets:raise ValueError('Backward hook would bypass an entry')
        first=pre[0]
        length=sum(i.size for i in pre)+ins.size
        if pre[-1].address+pre[-1].size!=site or length<5:raise ValueError('Insufficient preceding instruction')
        if any(i.address in self.targets for i in pre[1:]):raise ValueError('Incoming edge inside backward hook')
        if any(i.mnemonic.startswith(('call','ret','loop')) for i in pre):raise ValueError('Preceding transfer cannot be stolen')
        if any(first.address<int(i.op_str,16)<site+ins.size for i in pre if i.mnemonic.startswith('j') and i.op_str.startswith('0x')):
            raise ValueError('Internal backward transfer')
        start=c.rva+len(c.data);self.replay(c,pre);body(c,ins);c.branch('e9',site+ins.size)
        self.edit(first.address,self.pe.get_data(first.address,length),b'\xe9'+struct.pack('<i',start-first.address-5)+b'\x90'*(length-5),label)
        for r in self.old_relocs:
            if first.address<=r<site+ins.size:self.removed_relocations.add(r)
        return {'site':hex(site),'hook_site':hex(first.address),'trampoline':hex(start),'length':length,'label':label,'backward':True}

    def finish(self,payload,name=b'.v486b',writable=False):
        p=self.pe;raw=bytearray(self.raw);slot=p.sections[-1].get_file_offset()+40
        if slot+40>min(s.PointerToRawData for s in p.sections if s.PointerToRawData) or any(raw[slot:slot+40]):
            raise ValueError('No clear section header slot')
        for e in self.edits:
            pos=p.get_offset_from_rva(e['rva']);patch=bytes.fromhex(e['replacement']);raw[pos:pos+len(patch)]=patch
        for r in self.removed_relocations:
            e=self.old_relocs[r];struct.pack_into('<H',raw,e.struct.get_file_offset(),0)
        content=bytearray(payload);reloc_rva=0;reloc_size=0
        if self.relocations or self.removed_relocations:
            # Retain all original relocation entries except those in overwritten hooks.
            entries={e.rva:e.type for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries
                if e.type and e.rva not in self.removed_relocations}
            entries.update({r:3 for r in self.relocations})
            while len(content)%4:content.append(0)
            reloc_rva=self.rva+len(content);blocks=bytearray()
            for page in sorted({r&~0xfff for r in entries}):
                words=[(entries[r]<<12)|(r&0xfff) for r in sorted(entries) if r&~0xfff==page]
                if len(words)%2:words.append(0)
                blocks.extend(struct.pack('<II',page,8+len(words)*2)+struct.pack('<'+'H'*len(words),*words))
            reloc_size=len(blocks);content.extend(blocks)
        offset=align(len(raw),p.OPTIONAL_HEADER.FileAlignment);size=align(len(content),p.OPTIONAL_HEADER.FileAlignment)
        raw.extend(bytes(offset-len(raw)));raw.extend(content);raw.extend(bytes(size-len(content)))
        characteristics=0xe8000060 if writable else 0x68000020 # explicitly nonpageable
        raw[slot:slot+40]=struct.pack('<8sIIIIIIHHI',name.ljust(8,b'\0'),len(content),self.rva,size,offset,0,0,0,0,characteristics)
        struct.pack_into('<H',raw,p.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(p.sections)+1)
        for field,value in [('SizeOfImage',align(self.rva+len(content),p.OPTIONAL_HEADER.SectionAlignment)),
                ('SizeOfCode',p.OPTIONAL_HEADER.SizeOfCode+size)]:
            struct.pack_into('<I',raw,p.OPTIONAL_HEADER.get_field_absolute_offset(field),value)
        security=p.OPTIONAL_HEADER.DATA_DIRECTORY[4].get_file_offset();raw[security:security+8]=bytes(8)
        if reloc_size:struct.pack_into('<II',raw,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].get_file_offset(),reloc_rva,reloc_size)
        check=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',raw,check,0)
        struct.pack_into('<I',raw,check,pefile.PE(data=bytes(raw)).generate_checksum())
        result=bytes(raw);q=pefile.PE(data=result)
        assert q.OPTIONAL_HEADER.CheckSum==q.generate_checksum()
        for e in self.edits:assert q.get_data(e['rva'],len(bytes.fromhex(e['replacement'])))==bytes.fromhex(e['replacement'])
        return result
