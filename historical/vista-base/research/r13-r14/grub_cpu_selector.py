"""Add the CPU classifier to the exact old GRUB4DOS without upgrading it.

The retained 0.4.4 does not implement external native programs. Its unused
checktime builtin has a bounded replacement body and is renamed checktype,
which preserves alphabetical command ordering and the cdecl ABI.
"""
from common import *
from cpu_route import build_router
from inspect_grub_selector import discover

ORIGINAL_SHA='124988a6091248111f5d372ad210f21250a42cfd05d9d6366be28347b6368675'

def patch_grub(raw):
    if sha(raw)!=ORIGINAL_SHA:raise ValueError('Unknown GRUB4DOS source')
    descriptor=discover(raw)
    if descriptor['bias']!=0x6200 or descriptor['function']!=72048 or descriptor['descriptor']!=214300:
        raise ValueError('GRUB descriptor layout changed')
    payload=build_router()[0][:-8]
    if len(payload)>72787-72048:raise ValueError('Selector exceeds original function allocation')
    result=bytearray(raw);start=descriptor['function'];result[start:start+len(payload)]=payload
    name=descriptor['name_offset'];result[name:name+10]=b'checktype\0'
    short=descriptor['short'];capacity=descriptor['long']-short
    help=b'checktype: CPU installation ID\0'
    if len(help)>capacity:raise ValueError('GRUB help text too long')
    result[short:short+capacity]=help.ljust(capacity,b'\0')
    long=descriptor['long'];result[long:long+12]=b'CPU class.\0\0'
    if len(result)!=len(raw):raise ValueError('GRUB file size changed')
    allowed=[(start,start+len(payload)),(name,name+10),(short,short+capacity),(long,long+12)]
    for at,(before,after) in enumerate(zip(raw,result)):
        if before!=after and not any(a<=at<b for a,b in allowed):raise ValueError('Unexpected GRUB edit')
    return bytes(result),{'source_sha256':sha(raw),'sha256':sha(result),'bytes':len(result),
        'function_file_offset':hex(start),'function_loaded_address':hex(start+descriptor['bias']),
        'selector_bytes':len(payload),'original_function_upper_bound':72787-start,
        'name_file_offset':hex(name),'command':'checktype','replaced_unused_builtin':'checktime',
        'GRUB_version_preserved':'0.4.4 2009-03-31','checkrange_file_offset':hex(descriptor['related']['checkrange']['function']),
        'builtin_descriptor_unchanged':True}
