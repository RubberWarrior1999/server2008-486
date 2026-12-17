from common import *

s=(ROOT/'apply_checkpoint_wsl.py').read_text()
s=s.replace("disk=ROOT/'checkpoint/disk.img';output=ROOT/'reports/checkpoint-applied.json'","disk=ROOT/'retry/disk.img';output=ROOT/'reports/retry-applied.json'")
s=s.replace("ROOT/'reports/checkpoint-cloned.json'","ROOT/'reports/retry-cloned.json'")
s=s.replace("assert digest(disk)=='629b81def596b6dc4b4b12927cd76ab2cb9f20a1eabeea1affd8f9e657d4bb50'","assert digest(disk)==clone['destination_sha256']")
s=s.replace("ROOT/'checkpoint-plan.json'","ROOT/'retry-plan.json'")
needle='                for row,source,target in checked:\n'
extra="""                for row,source,target in checked:
                    if row['guest_path'].lower().endswith('/config/system'):
                        for name in ('SYSTEM.LOG1','SYSTEM.LOG2'):
                            old=target.with_name(name);backup=target.with_name(name+'.before-r13-retry')
                            assert not backup.exists()
                            if old.exists():
                                checksum=digest(old);old.rename(backup);assert digest(backup)==checksum
"""
s=s.replace(needle,extra)
(ROOT/'apply_retry_wsl.py').write_text(s,encoding='utf-8',newline='\n')
