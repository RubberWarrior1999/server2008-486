"""Fix only pycdlib's clock and UDF identifier RNG; never alter host time."""
import calendar,random,sys,time

class FixedTime:
    def __init__(self,epoch):self.epoch=epoch
    def time(self):return float(self.epoch)
    def localtime(self,seconds=None):return time.gmtime(self.epoch if seconds is None else seconds)
    def gmtime(self,seconds=None):return time.gmtime(self.epoch if seconds is None else seconds)
    def mktime(self,value):return calendar.timegm(value)
    def strftime(self,fmt,value=None):return time.strftime(fmt,self.gmtime() if value is None else value)
    def asctime(self,value=None):return time.asctime(self.gmtime() if value is None else value)
    def __getattr__(self,name):
        if name in ['timezone','altzone','daylight']:return 0
        return getattr(time,name)

def configure(epoch,seed=0):
    assert isinstance(epoch,int) and 315532800<=epoch<=4102444800
    import pycdlib
    fixed=FixedTime(epoch);rng=random.Random(seed);patched=[]
    for name,module in list(sys.modules.items()):
        if not name.startswith('pycdlib') or module is None:continue
        if getattr(module,'time',None) is time:module.time=fixed;patched.append(name)
        if getattr(module,'random',None) is random:module.random=rng
    assert 'pycdlib.pycdlib' in patched and 'pycdlib.udf' in patched and 'pycdlib.dates' in patched
    return {'epoch':epoch,'timezone':'UTC','udf_random_seed':seed,'patched_pycdlib_modules':patched}
