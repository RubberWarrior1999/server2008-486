"""Early, side-effect-free GRUB4DOS CPU-family selector; no OS has loaded yet."""
from common import *

def build_router():
    c = Code(0)
    c.emit('9c53565755 9c5e 89f1 81f100002000 519d 9c59 31f1 569d f7c100002000')
    c.branch('0f84', 'legacy')
    c.emit('31c0 0fa2 83f801'); c.branch('0f82', 'legacy')
    c.emit('31ff 81fb47656e75'); c.branch('0f85', 'vendor_ready')
    c.emit('81fa696e6549'); c.branch('0f85', 'vendor_ready')
    c.emit('81f96e74656c'); c.branch('0f85', 'vendor_ready')
    c.emit('47'); c.label('vendor_ready')
    c.emit('b801000000 0fa2 89c2 c1e808 83e00f 83f80f')
    c.branch('0f85', 'family_ready')
    c.emit('c1ea14 81e2ff000000 01d0')
    c.label('family_ready'); c.emit('83f805'); c.branch('0f82', 'legacy')
    c.emit('83f805'); c.branch('0f85', 'generic_native')
    c.emit('85ff'); c.branch('0f84', 'generic_native')
    c.emit('c1ea04 83e20f')
    for model, route in [(1,4),(2,5),(3,3),(4,6)]:
        c.emit('83fa'+bytes([model]).hex()); c.branch('0f85', 'not_model_'+str(model))
        c.emit('b8'+struct.pack('<I',route).hex()); c.branch('e9','done')
        c.label('not_model_'+str(model))
    c.label('generic_native'); c.emit('b802000000'); c.branch('e9', 'done')
    c.label('legacy'); c.emit('b801000000')
    c.label('done'); c.emit('5d5f5e5b9dc3')
    code = c.finish()
    # GRUB4DOS external-program footer, executed through its cdecl interface.
    return code + struct.pack('<Q', 0xBCBAA7BA03051805), c.labels

ROUTES = {1:'486/no CPUID',2:'other family >=5',3:'Intel P24T OverDrive family5/model3',
          4:'Intel Pentium P5 family5/model1',5:'Intel Pentium P54C family5/model2',6:'Intel Pentium MMX family5/model4'}

def classify(cpuid_supported, maximum_leaf, signature, vendor='GenuineIntel'):
    family=(signature>>8)&15
    if family==15:family+=(signature>>20)&255
    model=(signature>>4)&15
    if ((signature>>8)&15) in (6,15):model|=((signature>>16)&15)<<4
    route=1 if not cpuid_supported or maximum_leaf<1 or family<5 else {1:4,2:5,3:3,4:6}.get(model,2) if vendor=='GenuineIntel' and family==5 else 2
    return {'route':route,'name':ROUTES[route],'family':family,'model':model,'stepping':signature&15,
            'processor_type':(signature>>12)&3,'vendor':vendor,'frequency_inferred_from_stepping':False}

if __name__ == '__main__':
    folder = ROOT / 'r5'; folder.mkdir(exist_ok=True)
    raw, labels = build_router(); path = folder / 'CPUROUTE'
    path.write_bytes(raw)
    print(json.dumps({'path': str(path), 'sha256': sha(raw), 'bytes': len(raw), 'labels': labels}))
