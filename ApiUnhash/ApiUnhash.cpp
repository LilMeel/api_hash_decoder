#include <windows.h>
#include <winnt.h>

#include <format>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <unordered_map>
#include <vector>
#include <string>

struct ApiEntry
{
    uint32_t hash;
    std::wstring dll;
    std::string api;
};

std::unordered_map<uint32_t, ApiEntry> g_ApiTable;

static inline uint32_t ror32(uint32_t x, int r)
{
    return (x >> r) | (x << (32 - r));
}

bool MODE = 0;

/////////////////////////////////////////////////////////////
// DLL hash (как в shellcode)
/////////////////////////////////////////////////////////////

uint32_t HashDll(const char* dll, uint32_t wLen)
{
    uint32_t hash = 0;

    uint32_t aLen = wLen * 2 + 2;

    for(uint32_t i = 0; i < aLen; i++)
    {
        uint8_t c = (uint8_t)(*dll++);

        hash = ror32(hash, 13);

        if (c >= 'a')
            c -= 0x20;

        hash += c;
    }

    return hash;
}

uint32_t HashApiAdv(const char* api)
{
    uint32_t hash = 0;
    uint32_t aLen = strlen(api) + 1;

    for (uint32_t i = 0; i < aLen; i++)
    {
        hash = ror32(hash, 13);
        hash += (uint8_t)*api++;
    }

    return hash;
}

/////////////////////////////////////////////////////////////
// API hash (как в shellcode)
/////////////////////////////////////////////////////////////

uint32_t HashApi(const char* api)
{
    uint32_t hash = 0;
    uint32_t aLen = strlen(api) + 1;

    for (uint32_t i = 0; i < aLen; i++)
    {
        hash = ror32(hash, 13);
        hash += (uint8_t)*api++;
    }

    return hash;
}

/////////////////////////////////////////////////////////////

void AddModule(const wchar_t* dllName, std::ofstream& file, bool mode)
{
    HMODULE mod = LoadLibraryW(dllName);
    uint32_t finalHash;

    if (!mod)
        return;

    BYTE* image = (BYTE*)mod;

    auto dos = (IMAGE_DOS_HEADER*)image;
    auto nt = (IMAGE_NT_HEADERS64*)(image + dos->e_lfanew);

    auto& dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    if (!dir.VirtualAddress)
        return;

    auto exp =
        (IMAGE_EXPORT_DIRECTORY*)(image + dir.VirtualAddress);

    DWORD* names =
        (DWORD*)(image + exp->AddressOfNames);

    uint32_t dllNameLen = lstrlenW(dllName);
    uint32_t dllHash = HashDll((char*)dllName, dllNameLen);

    char dllHash_str[12];
    snprintf(dllHash_str, sizeof(dllHash_str), "%x", dllHash);
    std::wcout << dllName;
    std::cout << " " << dllHash_str << std::endl;

    for (DWORD i = 0; i < exp->NumberOfNames; i++)
    {
        const char* api =
            (char*)(image + names[i]);

        uint32_t apiHash = HashApi(api);

        if(mode){
            finalHash = dllHash + apiHash;
        }
        else {
            finalHash = apiHash;
        }

        ApiEntry e;

        e.hash = finalHash;
        e.dll = dllName;
        e.api = api;

        g_ApiTable[finalHash] = e;

        file
            << std::uppercase
            << std::hex
            << std::setw(8)
            << std::setfill('0')
            << finalHash
            << "  ";

        file << std::string(e.dll.begin(), e.dll.end());

        file << "!";

        file << e.api;

        file << std::endl;
    }
}

/////////////////////////////////////////////////////////////

void BuildDatabase(bool mode)
{
    std::ofstream file("api_hashes.txt");

    std::vector<const wchar_t*> modules =
    {
        L"ntdll.dll",
        L"kernel32.dll",
        L"kernelbase.dll",
        L"user32.dll",
        L"advapi32.dll",
        L"ws2_32.dll",
        L"wininet.dll",
        L"crypt32.dll",
        L"ole32.dll",
        L"shell32.dll",
        L"bcrypt.dll",
        L"rpcrt4.dll",
        L"sechost.dll",
        L"shlwapi.dll"
    };

    for (auto m : modules)
        AddModule(m, file, mode);

    file.close();
}

/////////////////////////////////////////////////////////////

const ApiEntry* FindByHash(uint32_t hash)
{
    auto it = g_ApiTable.find(hash);

    if (it == g_ApiTable.end())
        return nullptr;

    return &it->second;
}

/////////////////////////////////////////////////////////////

int main()
{
    BuildDatabase(MODE);

    std::cout << "Database built.\n";

    uint32_t hash = 0x30627745;

    auto api = FindByHash(hash);

    if (api)
    {
        std::wcout
            << L"FOUND: "
            << api->dll
            << L"!"
            << api->api.c_str()
            << std::endl;
    }
    else
    {
        std::cout << "Not found.\n";
    }

    return 0;
}