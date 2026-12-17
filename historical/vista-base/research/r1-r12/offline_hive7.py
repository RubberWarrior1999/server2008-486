"""Offreg memory-only hive editor, restricted to this experiment's small files."""
import ctypes as C
from ctypes import wintypes as W
from common import *

class Hive:
    def __init__(self,path):
        path=Path(path).resolve()
        if not path.is_relative_to(PLAN.resolve()) or path.stat().st_size>4*1024*1024:
            raise ValueError('Expected a small local research hive')
        self.api=C.WinDLL('C:\\Windows\\System32\\offreg.dll')
        h=W.HANDLE;d=W.DWORD;p=C.POINTER
        signatures={
            'OROpenHive':([W.LPCWSTR,p(h)],d),'ORCloseHive':([h],d),'ORCloseKey':([h],d),
            'OROpenKey':([h,W.LPCWSTR,p(h)],d),
            'OREnumKey':([h,d,W.LPWSTR,p(d),W.LPWSTR,p(d),C.c_void_p],d),
            'ORGetValue':([h,W.LPCWSTR,W.LPCWSTR,p(d),C.c_void_p,p(d)],d),
            'ORCreateKey':([h,W.LPCWSTR,W.LPWSTR,d,C.c_void_p,p(h),p(d)],d),
            'ORSetValue':([h,W.LPCWSTR,d,C.c_void_p,d],d),
            'ORSaveHive':([h,W.LPCWSTR,d,d],d)}
        for name,(args,result) in signatures.items():
            f=getattr(self.api,name);f.argtypes=args;f.restype=result
        self.h=h();self.check(self.api.OROpenHive(str(path),C.byref(self.h)))
    @staticmethod
    def check(status):
        if status:raise C.WinError(status)
    def children(self,path):
        h=W.HANDLE();self.check(self.api.OROpenKey(self.h,path,C.byref(h)))
        try:
            result=[]
            for i in range(10000):
                name=C.create_unicode_buffer(1024);length=W.DWORD(len(name))
                status=self.api.OREnumKey(h,i,name,C.byref(length),None,None,None)
                if status==259:return result
                self.check(status);result.append(name.value)
            raise ValueError('Unexpectedly large hive key')
        finally:self.check(self.api.ORCloseKey(h))
    def get(self,path,name):
        kind=W.DWORD();length=W.DWORD()
        self.check(self.api.ORGetValue(self.h,path,name,C.byref(kind),None,C.byref(length)))
        if length.value>1024*1024:raise ValueError('Unexpectedly large value')
        data=C.create_string_buffer(length.value)
        self.check(self.api.ORGetValue(self.h,path,name,C.byref(kind),data,C.byref(length)))
        return kind.value,data.raw[:length.value]
    def put(self,path,name,kind,data):
        h=W.HANDLE();self.check(self.api.ORCreateKey(self.h,path,None,0,None,C.byref(h),None))
        try:self.check(self.api.ORSetValue(h,name,kind,C.create_string_buffer(data),len(data)))
        finally:self.check(self.api.ORCloseKey(h))
    def save(self,path):
        path=Path(path).resolve()
        if path.parent!=(PLAN/'candidatos-etapa7/bcd').resolve():raise ValueError('Guest candidate directory required')
        self.check(self.api.ORSaveHive(self.h,str(path),6,0))
    def snapshot(self):
        objects={}
        for guid in self.children('Objects'):
            desc=self.get('Objects\\'+guid+'\\Description','Type')
            try:names=self.children('Objects\\'+guid+'\\Elements')
            except OSError as error:
                if error.winerror!=2:raise
                names=[]
            objects[guid]={'type':desc,'elements':{e:self.get('Objects\\'+guid+'\\Elements\\'+e,'Element') for e in names}}
        return objects
    def __enter__(self):return self
    def __exit__(self,*args):self.check(self.api.ORCloseHive(self.h))

if __name__=='__main__':
    with Hive(PLAN/'fuentes-medios-etapa7/b3357aa4b3fb0f1d-BCD') as hive:
        for guid,row in hive.snapshot().items():
            print(json.dumps({'guid':guid,'type':row['type'][1].hex(),'elements':{k:[t,d.hex()] for k,(t,d) in row['elements'].items()}}))
