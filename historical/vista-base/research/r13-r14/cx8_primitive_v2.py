"""Version 2: includes destination write-back on comparison failure.

Same restrictive CPL0/UP/pinned RAM contract as v1. This improves access-cycle
fidelity but is NOT fault-safe emulation or a Vista kernel memory backend.
"""
import struct
from cx8_primitive import Preconditions, admit


def build():
    code=bytearray();labels={};fixups=[]
    def emit(raw): code.extend(bytes.fromhex(raw))
    def jump(raw,label):
        emit(raw);fixups.append((len(code),label));code.extend(bytes(4))
    emit('9c fa 56 55 8b37 8b6f04 39f0')
    jump('0f85','failed')
    emit('39ea');jump('0f85','failed')
    labels['store_low']=len(code);emit('891f')
    labels['store_high']=len(code);emit('894f04 834c240840')
    jump('e9','done')
    labels['failed']=len(code)
    labels['failed_store_low']=len(code);emit('8937')
    labels['failed_store_high']=len(code);emit('896f04')
    emit('89f0 89ea 83642408bf')
    labels['done']=len(code);emit('5d5e9dc3')
    for offset,label in fixups: struct.pack_into('<i',code,offset,labels[label]-(offset+4))
    return bytes(code),labels


def wrapper(register):
    mov={'esi':'8bfe','edi':'8bff','ebp':'8bfd'}[register]
    return bytes.fromhex('57 '+mov+' e802000000 5fc3')+build()[0]
