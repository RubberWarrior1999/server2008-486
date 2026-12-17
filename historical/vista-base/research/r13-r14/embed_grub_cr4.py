from prepare_media import *

def main():
    source=ROOT/'media/iso-root/boot/ACPIBOOT.IMG';raw=source.read_bytes();core=bytearray((ROOT/'bin/grub-no-cr4.core').read_bytes())
    assert struct.unpack_from('<Q',raw,0x5c)[0]==1
    sectors=(len(core)+511)//512;assert sectors<2047 and len(core)>512
    # diskboot.img loads the rest of contiguous core at segment0820.
    core.extend(bytes(sectors*512-len(core)));struct.pack_into('<QHH',core,0x1f4,2,sectors-1,0x820)
    out=bytearray(raw);out[512:512+len(core)]=core
    assert out[:512]==raw[:512] and out[1048576:]==raw[1048576:]
    target=ROOT/'bin/ACPIBOOT-no-cr4.img';target.write_bytes(out)
    report('grub-cr4-image.json',{'source_sha256':sha(raw),'path':str(target),'sha256':sha(out),'core_sectors':sectors,'FAT_partition_byte_identical':True,'MBR_byte_identical':True,'runtime_validated':False})
    print(json.dumps({'core_bytes':len(core),'optical_sha256':sha(out)}))

if __name__=='__main__':main()
