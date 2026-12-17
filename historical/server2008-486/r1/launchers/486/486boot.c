/* Windows PE bootstrap for the private OverDrive experiment.
 * Finds only our explicitly marked auxiliary volume, creates a pagefile
 * with Microsoft's WinPE utility, then runs the original Windows Setup.
 * Never partitions/formats a disk and never operates on the install target.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static const char marker[]="VISTA-486-SWAP-R13-7C795F9B-6FCE-40E2";
static WCHAR logpath[]=L"X:\\s08boot.log";
static WCHAR helperlog[]=L"C:\\S08BOOT.LOG";

static DWORD length(const char *text){DWORD n=0;while(text[n])n++;return n;}
static void logline(const char *text){
    HANDLE file;DWORD done;
    const WCHAR *paths[2]={logpath,helperlog};
    for(int i=0;i<2;i++){
        if(i==1 && helperlog[0]==L'?')continue;
        file=CreateFileW(paths[i],FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);
        if(file!=INVALID_HANDLE_VALUE){WriteFile(file,text,length(text),&done,0);WriteFile(file,"\r\n",2,&done,0);FlushFileBuffers(file);CloseHandle(file);}
    }
}
static void logcode(const char *label,DWORD code){
    char text[128];DWORD n=0;while(label[n] && n<110){text[n]=label[n];n++;}
    text[n++]='0';text[n++]='x';
    for(int shift=28;shift>=0;shift-=4)text[n++]="0123456789ABCDEF"[(code>>shift)&15];
    text[n]=0;logline(text);
}
static WCHAR *append(WCHAR *out,const WCHAR *in){while(*in)*out++=*in++;*out=0;return out;}
static DWORD run(const WCHAR *exe,WCHAR *command){
    STARTUPINFOW start;PROCESS_INFORMATION process;
    BYTE *p=(BYTE*)&start;for(DWORD i=0;i<sizeof(start);i++)p[i]=0;
    p=(BYTE*)&process;for(DWORD i=0;i<sizeof(process);i++)p[i]=0;
    start.cb=sizeof(start);
    if(!CreateProcessW(exe,command,0,0,FALSE,CREATE_NO_WINDOW,0,0,&start,&process))return GetLastError();
    CloseHandle(process.hThread);WaitForSingleObject(process.hProcess,INFINITE);
    DWORD code=1;GetExitCodeProcess(process.hProcess,&code);CloseHandle(process.hProcess);return code;
}
static void fail(const WCHAR *message,DWORD code){
    logcode("BOOTSTRAP FAILURE ",code);
    MessageBoxW(0,message,L"Server 2008 Enterprise WinPE bootstrap",MB_OK|MB_ICONERROR);
    ExitProcess(code?code:1);
}

static void profile_image_argument(WCHAR *command){
    WCHAR media=0;DWORD drives=GetLogicalDrives();
    for(WCHAR drive=L'C';drive<=L'Z';drive++){
        if(!(drives&(1u<<(drive-L'A'))) || drive==L'X')continue;
        WCHAR tag[]=L"C:\\S08DVD.TAG";tag[0]=drive;
        if(GetFileAttributesW(tag)==INVALID_FILE_ATTRIBUTES)continue;
        if(media && media!=drive)fail(L"Multiple Server 2008 media found.",ERROR_DUP_NAME);
        media=drive;
    }
    if(!media)fail(L"Server 2008 installation media is missing.",ERROR_FILE_NOT_FOUND);
    WCHAR image[]=L"C:\\sources\\install.wim";image[0]=media;
    if(GetFileAttributesW(image)==INVALID_FILE_ATTRIBUTES)fail(L"Server 2008 image is missing.",ERROR_FILE_NOT_FOUND);
    WCHAR *end=command;while(*end)end++;
    end=append(end,L" /installfrom:\"");end=append(end,image);append(end,L"\"");
}

void WINAPI entry(void){
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOOPENFILEERRORBOX);
    helperlog[0]=L'?';logline("SERVER 2008 ENTERPRISE BOOTSTRAP r1: standard DVD launcher, searching for marked auxiliary volume");
    WCHAR found=0;
    for(int attempt=0;attempt<60 && !found;attempt++){
        DWORD drives=GetLogicalDrives();
        for(WCHAR drive=L'C';drive<=L'Z';drive++){
            if(!(drives&(1u<<(drive-L'A'))) || drive==L'X')continue;
            WCHAR path[]=L"C:\\O7SWAP.TAG";path[0]=drive;
            HANDLE file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
            if(file==INVALID_HANDLE_VALUE)continue;
            char data[64];DWORD bytes=0;BOOL ok=ReadFile(file,data,sizeof(data),&bytes,0);CloseHandle(file);
            if(!ok || bytes!=sizeof(marker)-1)continue;
            DWORD i=0;while(i<bytes && data[i]==marker[i])i++;
            if(i!=bytes)continue;
            if(found && found!=drive)fail(L"More than one marked auxiliary volume was found. Setup was not started.",ERROR_DUP_NAME);
            found=drive;
        }
        if(!found)Sleep(1000);
    }
    if(!found)goto launch_setup;
    helperlog[0]=found;logline("Marked auxiliary volume found; install target will remain untouched");
    WCHAR volume[]=L"C:\\";volume[0]=found;
    ULARGE_INTEGER freebytes,totalbytes;
    if(!GetDiskFreeSpaceExW(volume,&freebytes,&totalbytes,0))fail(L"Cannot query the auxiliary volume.",GetLastError());
    /* A reused 96 MiB file can be present; count it toward free space. */
    WCHAR swap[]=L"C:\\ODSWAP.SYS";swap[0]=found;
    WIN32_FILE_ATTRIBUTE_DATA existing;
    if(GetFileAttributesExW(swap,GetFileExInfoStandard,&existing))freebytes.QuadPart+=((ULONGLONG)existing.nFileSizeHigh<<32)|existing.nFileSizeLow;
    if(totalbytes.QuadPart>300ull*1024*1024 || freebytes.QuadPart<200ull*1024*1024)
        fail(L"The marked auxiliary volume has an unexpected size or insufficient space. Setup was not started.",ERROR_DISK_FULL);
    WCHAR exe[MAX_PATH],command[512];
    UINT n=GetWindowsDirectoryW(exe,MAX_PATH);
    if(!n || n>MAX_PATH-32)fail(L"Cannot locate the WinPE directory.",ERROR_BAD_PATHNAME);
    append(exe+n,L"\\System32\\wpeutil.exe");
    WCHAR *end=append(command,L"\"");end=append(end,exe);end=append(end,L"\" CreatePageFile /path=");
    end=append(end,swap);append(end,L" /size=96");
    logline("Creating 96 MiB pagefile on marked auxiliary volume");
    DWORD code=run(exe,command);logcode("CreatePageFile exit ",code);
    if(code)fail(L"WinPE could not create the auxiliary pagefile. Check S08BOOT.LOG. Setup was not started.",code);
    launch_setup:
    logline("Starting original DVD welcome launcher; optional paging stage finished");
    n=GetEnvironmentVariableW(L"SYSTEMDRIVE",exe,MAX_PATH);
    if(!n || n>MAX_PATH-32)fail(L"Cannot locate Windows Setup.",ERROR_BAD_PATHNAME);
    append(exe+n,L"\\setup.exe");
    end=append(command,L"\"");end=append(end,exe);append(end,L"\" /nosyscheck");
    profile_image_argument(command);
    code=run(exe,command);logcode("Windows Setup exit ",code);ExitProcess(code);
}
