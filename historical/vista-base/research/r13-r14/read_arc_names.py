"""Read Vista's object namespace to verify BIOS disk identity; never modify RAM."""
from common import *
from kernel_progress import snapshot

ram,proof=snapshot('r13');p=json.loads((ROOT/'r13-progress.json').read_text());assert p['pid']==proof['pid']
dtb=int(p['page_directory'],16);base=int(p['kernel_base'],16)
meta=json.loads((REPORTS/'symbols-v13-object-types.json').read_text());types=meta['types']
def off(t,n):return types[t]['members'][n]['offset']
def pd(a):
    assert 0<=a<=len(ram)-4
    return struct.unpack_from('<I',ram,a)[0]
def physical(a):
    de=pd(dtb+(a>>22)*4);assert de&1
    if de&128:return (de&0xffc00000)+(a&0x3fffff)
    te=pd((de&0xfffff000)+((a>>12)&1023)*4);assert te&1
    return (te&0xfffff000)+(a&4095)
def read(a,n):
    assert 0<=n<=4096
    data=bytearray()
    while n:
        count=min(n,4096-(a&4095));pa=physical(a);assert pa+count<=len(ram)
        data.extend(ram[pa:pa+count]);a+=count;n-=count
    return bytes(data)
def u32(a):return struct.unpack('<I',read(a,4))[0]
def unicode(a):
    length,maximum,ptr=struct.unpack('<HHI',read(a,8));assert length<=maximum<=2048 and length%2==0
    return read(ptr,length).decode('utf-16le') if length else ''
expected=bytes.fromhex(json.loads((ROOT/'components.json').read_text())['components']['ntoskrnl.exe']['global_ud']['hook_detour'])
assert read(base+0x5957e,6)==expected
def children(directory):
    result=[];seen=set()
    for bucket in range(off('_OBJECT_DIRECTORY','Lock')//4):
        item=u32(directory+bucket*4)
        while item:
            assert item not in seen and len(seen)<1024;seen.add(item)
            body=u32(item+off('_OBJECT_DIRECTORY_ENTRY','Object'))
            header=body-off('_OBJECT_HEADER','Body')
            distance=read(header+off('_OBJECT_HEADER','NameInfoOffset'),1)[0]
            name=unicode(header-distance+off('_OBJECT_HEADER_NAME_INFO','Name')) if distance else ''
            result.append({'name':name,'object':hex(body)})
            item=u32(item+off('_OBJECT_DIRECTORY_ENTRY','ChainLink'))
    return result
root=u32(base+meta['symbols']['ObpRootDirectoryObject']['rva'])
def kind(body):
    header=body-off('_OBJECT_HEADER','Body');type_object=u32(header+off('_OBJECT_HEADER','Type'))
    return unicode(type_object+off('_OBJECT_TYPE','Name'))
def resolve(path,depth=0):
    assert depth<8 and path.startswith('\\')
    obj=root
    for part in path.strip('\\').split('\\'):
        assert kind(obj)=='Directory'
        obj=int(next(r for r in children(obj) if r['name'].lower()==part.lower())['object'],16)
        if kind(obj)=='SymbolicLink':obj=resolve(unicode(obj+off('_OBJECT_SYMBOLIC_LINK','LinkTarget')),depth+1)
    return obj
arc=next(r for r in children(root) if r['name'].lower()=='arcname')
rows=children(int(arc['object'],16))
for row in rows:
    try:row['target']=unicode(int(row['object'],16)+off('_OBJECT_SYMBOLIC_LINK','LinkTarget'))
    except (AssertionError,UnicodeError):row['target_unreadable']=True
volumes=[]
for disk in range(2):
    path=f'\\Device\\Harddisk{disk}\\Partition1';row={'path':path}
    try:
        obj=resolve(path);row['object_type']=kind(obj)
        assert row['object_type']=='Device'
        vpb=u32(obj+off('_DEVICE_OBJECT','Vpb'));row['VPB']=hex(vpb)
        if vpb:
            length=struct.unpack('<H',read(vpb+off('_VPB','VolumeLabelLength'),2))[0];assert length<=64
            row['label']=read(vpb+off('_VPB','VolumeLabel'),length).decode('utf-16le')
            row['serial']=hex(u32(vpb+off('_VPB','SerialNumber')))
            fsdev=u32(vpb+off('_VPB','DeviceObject'))
            if fsdev:
                driver=u32(fsdev+off('_DEVICE_OBJECT','DriverObject'))
                row['filesystem_driver']=unicode(driver+off('_DRIVER_OBJECT','DriverName'))
    except (AssertionError,ValueError,StopIteration,UnicodeError) as e:row['not_yet_resolved']=type(e).__name__
    volumes.append(row)
result={'utc':now(),'pid':proof['pid'],'read_only':True,'snapshot_atomic':False,'links':rows,'volumes':volumes}
report('arc-names.json',result);print(json.dumps(result))
