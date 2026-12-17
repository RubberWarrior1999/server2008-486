"""Bind the established read-only emulator diagnostics to this Vista process."""
from common import *

def main():
    s=(W7/'read_native_cpuid_gate.py').read_text()
    s=s.replace('from media_common import *','from prepare_media import *\nR2=ROOT\nREVISION="r6"\nrecord=report')
    s=s.replace("ROOT/'r4/86box-cpuid-gate-location.json'","W7/'r4/86box-cpuid-gate-location.json'")
    s=s.replace("R2/'vm/86box.cfg'","ROOT/'checkpoint/86box.cfg'")
    (ROOT/'read_cpuid_gate.py').write_text(s)

if __name__=='__main__':main()
