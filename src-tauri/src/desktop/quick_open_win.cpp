#define UNICODE
#define _UNICODE
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <exdisp.h>
#include <shlguid.h>
#include <dwmapi.h>
#include <wrl/client.h>
#include <filesystem>
#include <string>
#include <vector>
#include <cstdio>
#include <stdexcept>
using Microsoft::WRL::ComPtr;
namespace fs=std::filesystem;
static IExplorerBrowser* g_active_browser = nullptr;
static void check(HRESULT hr){if(FAILED(hr))throw std::runtime_error("Shell operation failed: "+std::to_string(hr));}
static LRESULT CALLBACK wnd(HWND w,UINT m,WPARAM a,LPARAM b){
    if(m==WM_SIZE&&g_active_browser){RECT r{};GetClientRect(w,&r);g_active_browser->SetRect(nullptr,r);}
    if(m==WM_DESTROY){PostQuitMessage(0);return 0;}
    return DefWindowProcW(w,m,a,b);
}
static HWND host(PCIDLIST_ABSOLUTE pidl,const fs::path& p,ComPtr<IExplorerBrowser>& browser){
    auto inst=GetModuleHandleW(nullptr);WNDCLASSW wc{};wc.lpfnWndProc=wnd;wc.hInstance=inst;
    wc.lpszClassName=L"SentinelFolderView";wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    if(!RegisterClassW(&wc)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)throw std::runtime_error("RegisterClass");
    HWND w=CreateWindowW(wc.lpszClassName,p.c_str(),WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,
                         CW_USEDEFAULT,CW_USEDEFAULT,860,580,nullptr,nullptr,inst,nullptr);
    if(!w)throw std::runtime_error("CreateWindow");
    check(CoCreateInstance(CLSID_ExplorerBrowser,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&browser)));
    g_active_browser=browser.Get();
    RECT r{};GetClientRect(w,&r);FOLDERSETTINGS settings{FVM_DETAILS,FWF_AUTOARRANGE|FWF_NOCLIENTEDGE};
    check(browser->SetOptions(EBO_NOPERSISTVIEWSTATE));check(browser->Initialize(w,&r,&settings));
    check(browser->BrowseToIDList(pidl,SBSP_ABSOLUTE));ShowWindow(w,SW_SHOW);UpdateWindow(w);return w;
}
#include <pdh.h>
#include <pdhmsg.h>
#include <appmodel.h>
#include <winioctl.h>

extern "C" unsigned int sentinel_foreground_exe(wchar_t* dst, unsigned int cap) {
    DWORD pid = 0;
    if (!GetWindowThreadProcessId(GetForegroundWindow(), &pid) || !pid) return 0;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return 0;
    DWORD size = cap;
    const BOOL ok = QueryFullProcessImageNameW(process, 0, dst, &size);
    CloseHandle(process);
    return ok ? size : 0;
}

extern "C" int sentinel_rotating(unsigned char letter) {
    if (letter < 'A' || letter > 'Z') return 0;
    wchar_t path[] = L"\\\\.\\A:";
    path[4] = letter;
    HANDLE h = CreateFileW(path, 0, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    VOLUME_DISK_EXTENTS ext{};
    DWORD returned{};
    const bool single = DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
        &ext,sizeof(ext),&returned,nullptr) && returned>=sizeof(ext) && ext.NumberOfDiskExtents==1;
    CloseHandle(h);
    if (!single) return 0;
    auto disk = std::wstring(L"\\\\.\\PhysicalDrive") + std::to_wstring(ext.Extents[0].DiskNumber);
    h = CreateFileW(disk.c_str(),0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                    nullptr,OPEN_EXISTING,0,nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceSeekPenaltyProperty;
    DEVICE_SEEK_PENALTY_DESCRIPTOR info{};
    DWORD received{};
    bool ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                        &info, sizeof(info), &received, nullptr) && received>=sizeof(info) && info.IncursSeekPenalty;
    CloseHandle(h);
    return ok;
}

extern "C" int sentinel_package_dir(const wchar_t* family, wchar_t* dst, UINT32 cap) {
    UINT32 names=0, chars=0;
    if (GetPackagesByPackageFamily(family,&names,nullptr,&chars,nullptr)!=ERROR_INSUFFICIENT_BUFFER
        || !names || names>128 || chars>65536) return 0;
    std::vector<wchar_t> buf(chars);
    std::vector<PWSTR> list(names);
    if (GetPackagesByPackageFamily(family,&names,list.data(),&chars,buf.data())!=ERROR_SUCCESS) return 0;
    for (UINT32 i=0;i<names;++i) {
        auto n=cap;
        if (GetPackagePathByFullName(list[i],&n,dst)==ERROR_SUCCESS) return int(n-1);
    }
    return 0;
}

extern "C" int sentinel_folder(const wchar_t* directory) {
    if (FAILED(OleInitialize(nullptr))) return 1;
    int rc = 1;
    {
        ComPtr<IExplorerBrowser> browser;
        try {
            PIDLIST_ABSOLUTE dir=nullptr;
            check(SHParseDisplayName(directory,nullptr,&dir,0,nullptr));
            try { host(dir, directory, browser); } catch (...) { CoTaskMemFree(dir); throw; }
            CoTaskMemFree(dir);
            MSG msg{}; BOOL result;
            while ((result = GetMessageW(&msg,nullptr,0,0)) > 0) {
                if (browser && msg.message >= WM_KEYFIRST && msg.message <= WM_KEYLAST) {
                    ComPtr<IShellView> v;
                    if (SUCCEEDED(browser->GetCurrentView(IID_PPV_ARGS(&v))) && v->TranslateAccelerator(&msg)==S_OK) continue;
                }
                TranslateMessage(&msg); DispatchMessageW(&msg);
            }
            if (browser) browser->Destroy();
            rc = result == 0 ? 0 : 1;
        } catch (const std::exception&) {
            if (browser) browser->Destroy();
            MessageBoxW(nullptr, L"Klasör açılamadı / Cannot open folder.", L"SSD Sentinel", MB_ICONERROR);
        }
        g_active_browser = nullptr;
        browser.Reset();
    }
    OleUninitialize();
    return rc;
}

extern "C" int sentinel_volume_ready(unsigned char letter) {
    MEMORYSTATUSEX memory{};
    memory.dwLength = sizeof(memory);
    if (!GlobalMemoryStatusEx(&memory) || memory.ullAvailPhys < 256ULL*1024*1024) return 0;
    if (letter < 'A' || letter > 'Z') return 0;
    wchar_t drive[] = L"A:\\";
    drive[0] = letter;
    if (GetDriveTypeW(drive) != DRIVE_FIXED) return 0;
    PDH_HQUERY q{};
    if (PdhOpenQueryW(nullptr, 0, &q) != ERROR_SUCCESS) return 0;
    std::wstring counter = L"\\LogicalDisk(";
    counter += drive[0];
    counter += L":)\\% Idle Time";
    PDH_HCOUNTER c{};
    PDH_FMT_COUNTERVALUE value{};
    bool ok = PdhAddEnglishCounterW(q,counter.c_str(),0,&c)==ERROR_SUCCESS
           && PdhCollectQueryData(q)==ERROR_SUCCESS;
    if (ok) {
        Sleep(350);
        ok = PdhCollectQueryData(q)==ERROR_SUCCESS
          && PdhGetFormattedCounterValue(c,PDH_FMT_DOUBLE,nullptr,&value)==ERROR_SUCCESS
          && (value.CStatus==PDH_CSTATUS_VALID_DATA || value.CStatus==PDH_CSTATUS_NEW_DATA)
          && value.doubleValue>=80.;
    }
    PdhCloseQuery(q);
    return ok ? 1 : 0;
}
