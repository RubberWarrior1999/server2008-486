"""Read-only WIMGAPI access to existing WIMs; never mounts or applies an image."""
import ctypes as C,struct
from ctypes import wintypes as W
from common import *

class FIND(C.Structure):
    _fields_=[('attrs',W.DWORD),('created',W.FILETIME),('accessed',W.FILETIME),('written',W.FILETIME),
        ('size_high',W.DWORD),('size_low',W.DWORD),('reserved0',W.DWORD),('reserved1',W.DWORD),
        ('name',W.WCHAR*260),('alternate',W.WCHAR*14),('sha1',C.c_ubyte*20),
        ('security',C.c_void_p),('streams',C.c_void_p),('reparse',C.c_void_p),
        ('reparse_bytes',W.DWORD),('resource_size',C.c_ulonglong),
        ('reserved_host_extension',C.c_ubyte*8192)]

class OVERLAPPED(C.Structure):
    _fields_=[('internal',C.c_size_t),('internal_high',C.c_size_t),('offset',W.DWORD),
        ('offset_high',W.DWORD),('event',W.HANDLE)]

class Wim:
    def __init__(self,path):
        self.api=C.WinDLL('C:\\Windows\\System32\\wimgapi.dll',use_last_error=True);self.path=str(path);self.handles=[]
        signatures={
            'WIMCreateFile':([W.LPCWSTR,W.DWORD,W.DWORD,W.DWORD,W.DWORD,C.POINTER(W.DWORD)],W.HANDLE),
            'WIMCloseHandle':([W.HANDLE],W.BOOL),'WIMGetImageCount':([W.HANDLE],W.DWORD),
            'WIMSetTemporaryPath':([W.HANDLE,W.LPCWSTR],W.BOOL),
            'WIMLoadImage':([W.HANDLE,W.DWORD],W.HANDLE),
            'WIMGetImageInformation':([W.HANDLE,C.POINTER(C.c_void_p),C.POINTER(W.DWORD)],W.BOOL),
            'WIMFindFirstImageFile':([W.HANDLE,W.LPCWSTR,C.POINTER(FIND)],W.HANDLE),
            'WIMFindNextImageFile':([W.HANDLE,C.POINTER(FIND)],W.BOOL),
            'WIMCreateImageFile':([W.HANDLE,W.LPCWSTR,W.DWORD,W.DWORD,W.DWORD],W.HANDLE),
            'WIMReadImageFile':([W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p],W.BOOL)}
        for name,(args,result) in signatures.items():
            fn=getattr(self.api,name);fn.argtypes=args;fn.restype=result
        self.h=self.api.WIMCreateFile(self.path,0x80000000,3,0,0,None)
        if not self.h:raise C.WinError(C.get_last_error())
        scratch=ROOT/'r2/scratch';scratch.mkdir(exist_ok=True)
        if not self.api.WIMSetTemporaryPath(self.h,str(scratch)):self.close();raise C.WinError(C.get_last_error())
    def image(self,index):
        h=self.api.WIMLoadImage(self.h,index)
        if not h:raise C.WinError(C.get_last_error())
        self.handles.append(h);return h
    def xml(self,handle=None):
        p=C.c_void_p();size=W.DWORD()
        if not self.api.WIMGetImageInformation(handle or self.h,C.byref(p),C.byref(size)):raise C.WinError(C.get_last_error())
        try:return C.string_at(p,size.value).decode('utf-16').rstrip('\0')
        finally:
            k=C.WinDLL('kernel32',use_last_error=True);k.LocalFree.argtypes=[C.c_void_p];k.LocalFree.restype=C.c_void_p;k.LocalFree(p)
    def children(self,image,directory=''):
        row=FIND();pattern='\\'+directory.strip('\\')+'\\*' if directory else '\\*'
        h=self.api.WIMFindFirstImageFile(image,pattern,C.byref(row))
        if not h or h==C.c_void_p(-1).value:
            error=C.get_last_error()
            if error in [2,3,18,259]:return
            raise C.WinError(error)
        try:
            while True:
                name=row.name
                if name not in ['.','..']:
                    if '\\' in name or '/' in name:raise ValueError('Expected a child filename: '+name)
                    yield {'name':name,'attrs':row.attrs,'bytes':row.size_low|(row.size_high<<32),'sha1':bytes(row.sha1).hex()}
                if not self.api.WIMFindNextImageFile(h,C.byref(row)):
                    error=C.get_last_error()
                    if error not in [0,18,259]:raise C.WinError(error)
                    break
        finally:self.api.WIMCloseHandle(h)
    def walk(self,image):
        pending=[''];count=0
        while pending:
            directory=pending.pop()
            for row in self.children(image,directory):
                path=(directory+'\\'+row['name']).lstrip('\\');count+=1
                if count>200000:raise ValueError('Unexpectedly large WIM tree')
                yield {**row,'path':path}
                if row['attrs']&16 and not row['attrs']&0x400:pending.append(path)
    def stat(self,image,path):
        path=path.replace("/", "\\")
        row=FIND();h=self.api.WIMFindFirstImageFile(image,'\\'+path.lstrip('\\'),C.byref(row))
        if not h or h==C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
        try:return {'bytes':row.size_low|(row.size_high<<32),'sha1':bytes(row.sha1).hex(),'attrs':row.attrs}
        finally:self.api.WIMCloseHandle(h)
    def read(self,image,path,limit=16*1024*1024):
        path=path.replace("/", "\\")
        info=self.stat(image,path)
        if info['attrs']&16:raise ValueError('Expected a file')
        if info['bytes']>limit:raise ValueError('Component limit exceeded')
        h=self.api.WIMCreateImageFile(image,'\\'+path.lstrip('\\'),0x80000000,3,0)
        if not h or h==C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
        try:
            chunks=[];total=0;buffer=C.create_string_buffer(1024*1024);read=W.DWORD()
            while total<info['bytes']:
                ov=OVERLAPPED();ov.offset=total&0xffffffff;ov.offset_high=total>>32
                request=min(len(buffer),info['bytes']-total)
                if not self.api.WIMReadImageFile(h,buffer,request,C.byref(read),C.byref(ov)):
                    raise C.WinError(C.get_last_error())
                if not read.value:raise ValueError('Unexpected short WIM resource')
                total+=read.value
                if total>limit:raise ValueError('Component limit exceeded')
                chunks.append(buffer.raw[:read.value])
            data=b''.join(chunks)
            if len(data)!=info['bytes'] or hashlib.sha1(data).hexdigest()!=info['sha1']:
                raise ValueError('WIM size/resource SHA-1 mismatch')
            return data
        finally:self.api.WIMCloseHandle(h)
    def close(self):
        for h in reversed(self.handles):self.api.WIMCloseHandle(h)
        self.handles=[]
        if getattr(self,'h',None):self.api.WIMCloseHandle(self.h);self.h=None
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

def main():
    mount=json.loads((PLAN/'evidencias/etapa7-iso-mount.json').read_text(encoding='utf-8-sig'))
    root=Path(mount['volume_path']);out={}
    for name in ['boot','install']:
        with Wim(root/'sources'/f'{name}.wim') as w:
            xml=w.xml();(PLAN/f'evidencias/etapa7-{name}-xml.xml').write_text(xml,encoding='utf-8')
            count=w.api.WIMGetImageCount(w.h);image=w.image(1);rows=list(w.children(image))
            print(json.dumps({'wim':name,'image_count':count,'root_entries':rows[:12]}),flush=True)
            data=w.read(image,'Windows\\System32\\ntdll.dll');print(json.dumps({'ntdll_bytes':len(data),'sha256':sha256(data)}),flush=True)
            out[name]={'image_count':count,'root_entries':rows,'ntdll_sha256_index1':sha256(data)}
    write_json('etapa7-wim-acceso.json',{'generated_utc':utc_now(),'status':'read_only_access_pass','wims':out,
        'wim_copied':False,'image_mounted_or_applied':False})

