"""Three bounded operand adapters for the pinned Vista ntdll static candidates.

Wrappers execute only at CPL0 on already-admitted RAM. This is not a CPL3
replacement or a Vista exception handler. Site discovery remains static only.
"""
from common import *
import cx8_primitive
import lfh_candidate

FORMS = {
    bytes.fromhex('f0 0f c7 0e'): 'esi',
    bytes.fromhex('f0 0f c7 0f'): 'edi',
    bytes.fromhex('f0 0f c7 4d 00'): 'ebp',
}


def wrapper(register):
    # Preserve original EDI, adapt effective pointer, call, restore EDI and return.
    mov = {'esi': '8b fe', 'edi': '8b ff', 'ebp': '8b fd'}[register]
    head = bytes.fromhex('57 ' + mov + ' e8 02 00 00 00 5f c3')
    return head + cx8_primitive.build()[0]


def sites():
    import pefile
    audit = json.loads((REPORTS / 'auditoria-componentes.json').read_text(encoding='utf-8'))
    entry = audit['unique_components'][lfh_candidate.SOURCE_SHA256]
    source = lfh_candidate.original_paths()[0].read_bytes()
    if sha256(source) != lfh_candidate.SOURCE_SHA256:
        raise ValueError('Unpinned source')
    pe = pefile.PE(data=source)
    result = {}
    for hit in entry['candidates']:
        if hit['category'] != 'cmpxchg8b':
            continue
        raw, rva = bytes.fromhex(hit['bytes']), int(hit['rva'], 16)
        if raw not in FORMS or pe.get_data(rva, len(raw)) != raw:
            raise ValueError('Instruction form or input bytes changed')
        result[rva] = {'bytes': raw.hex(), 'operand_register': FORMS[raw], 'length': len(raw),
                       'reachability': 'unresolved_static_candidate'}
    if len(result) != 42:
        raise ValueError('Static candidate inventory changed; review required')
    return result


def decode_site(source_hash, rva, instruction, registers, known_sites):
    """Python reference for future handler admission, not guest-side enforcement."""
    if source_hash != lfh_candidate.SOURCE_SHA256 or rva not in known_sites:
        raise ValueError('Unknown source or site')
    item = known_sites[rva]
    if instruction.hex() != item['bytes'] or instruction not in FORMS:
        raise ValueError('Unexpected instruction bytes/prefix/length')
    register = FORMS[instruction]
    if register not in registers or not 0 <= registers[register] <= 0xffffffff:
        raise ValueError('Missing or invalid register')
    return {'pointer': registers[register], 'instruction_length': len(instruction),
            'lock_prefix': True, 'operand_register': register}


def main():
    known = sites()
    CANDIDATES.mkdir(exist_ok=True)
    adapters = []
    for register in ['esi', 'edi', 'ebp']:
        code = wrapper(register)
        name = f'cx8-up-resident-{register}.bin'
        (CANDIDATES/name).write_bytes(code)
        adapters.append({'register': register, 'file': name, 'bytes': len(code), 'sha256': sha256(code)})
    report = {'generated_utc': utc_now(), 'source_sha256': lfh_candidate.SOURCE_SHA256,
        'static_sites': {hex(k): v for k, v in known.items()}, 'adapters': adapters,
        'integrated_into_ntdll': False, 'guest_exception_handler_implemented': False,
        'limitations': ['Adapters are CPL0 only; original ntdll sites run in user mode.',
            'A verified Vista kernel bridge and real trap-frame decoding are still required.',
            'Static sites have not been proved reachable in a 486 boot.']}
    write_json('cx8-sitios-ntdll.json', report)
    print(json.dumps({'static_sites': len(known), 'bounded_adapters': len(adapters)}))


if __name__ == '__main__':
    main()
