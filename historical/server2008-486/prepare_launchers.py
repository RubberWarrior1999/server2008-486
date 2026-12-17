"""Compile i486 WinPE launchers that select Enterprise's matching install WIM."""
from build_support import *

def main():
    base = (VISTA/'native/486boot.c').read_text()
    base = base.replace('Vista native WinPE bootstrap','Server 2008 Enterprise WinPE bootstrap')
    base = base.replace('Vista native','Server 2008').replace('VISTANAT.TAG','S08DVD.TAG')
    base = base.replace('VISTA 486 BOOTSTRAP r13','SERVER 2008 ENTERPRISE BOOTSTRAP r1')
    base = base.replace('v13boot.log','s08boot.log').replace('V13BOOT.LOG','S08BOOT.LOG')
    base = base.replace('static void native_image_argument','static void profile_image_argument').replace('native_image_argument(command)','profile_image_argument(command)')
    script = (VISTA/'build-bootstrap.sh').read_text()
    artifacts = []
    for profile in ('486','native'):
        folder = ROOT/'r1/launchers'/profile
        (folder/'bin').mkdir(parents=True,exist_ok=True)
        text = base if profile=='native' else base.replace('\\\\NATIVEX\\\\install.wim','\\\\sources\\\\install.wim')
        # The C source contains escaped backslashes; the profile path must be explicit.
        assert ('NATIVEX' in text) == (profile=='native')
        source = write_once(folder/'486boot.c',text.encode('utf-8'))
        task_path = '/mnt/c/Users/user/Downloads/'+folder.relative_to(WORK).as_posix()
        shell = script.replace('task_root=/mnt/c/Users/user/Downloads/vista-486-r13','task_root='+task_path)
        write_once(folder/'build-bootstrap.sh',shell.encode('utf-8'))
        command = ['wsl','-u','root','--','bash',task_path+'/build-bootstrap.sh']
        result = subprocess.run(command,capture_output=True,text=True)
        (REPORTS/f'launcher-{profile}-build.txt').write_text(result.stdout+result.stderr,encoding='utf-8')
        if result.returncode: raise RuntimeError(result.stderr[-2500:])
        raw = (folder/'bin/486boot.exe').read_bytes()
        pe = pefile.PE(data=raw)
        assert pe.FILE_HEADER.Machine == 0x14c and pe.OPTIONAL_HEADER.MajorSubsystemVersion == 6
        output = write_once(BIN/f's08-{profile}.exe',raw)
        ini = write_once(BIN/f'winpeshl-{profile}.ini',f'[LaunchApp]\r\nAppPath=%SYSTEMROOT%\\System32\\s08-{profile}.exe\r\n'.encode('ascii'))
        artifacts.append({'profile':profile,'executable':payload_row(output),'winpeshl':payload_row(ini),
                          'source':payload_row(source),'compiler_march':'i486','MMX_SSE_disabled':True,
                          'installfrom':'/NATIVEX/install.wim' if profile=='native' else '/sources/install.wim',
                          'media_marker':'/S08DVD.TAG','optional_swap_marker_compatible_with_preserved_Vista_helper':True})
    save('r1-launchers.json',{'status':'pass','profiles':artifacts,
         'guest_disks_never_partitioned_or_formatted':True,'account_or_password_not_created':True})
    print(json.dumps({'status':'pass','launchers':len(artifacts)}),flush=True)

if __name__ == '__main__': main()
