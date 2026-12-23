#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>

#include "proxy_exports.inc"

extern "C" FARPROC g_orig[PROXY_EXPORT_COUNT] = {};

namespace {

constexpr const char* kModVersion = "v1.0.0";

HMODULE g_selfModule = nullptr;
HMODULE g_realWinmm = nullptr;
INIT_ONCE g_initOnce = INIT_ONCE_STATIC_INIT;

BOOL CALLBACK InitRealWinmmCallback(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t sysPath[MAX_PATH] = {};
    UINT len = GetSystemDirectoryW(sysPath, MAX_PATH);
    if (len == 0 || len + 16 >= MAX_PATH) {
        return TRUE;
    }

    wcscat_s(sysPath, L"\\winmm.dll");
    HMODULE mod = LoadLibraryW(sysPath);
    if (!mod || mod == g_selfModule) {
        return TRUE;
    }

    g_realWinmm = mod;
    for (size_t i = 0; i < PROXY_EXPORT_COUNT; ++i) {
        g_orig[i] = GetProcAddress(mod, kProxyExportNames[i]);
    }

    return TRUE;
}

bool IsTargetProcess(wchar_t* outDir, size_t outDirChars) {
    wchar_t exePath[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return false;
    }

    const wchar_t* slash = wcsrchr(exePath, L'\\');
    const wchar_t* fileName = slash ? (slash + 1) : exePath;
    if (_wcsicmp(fileName, L"EoCApp.exe") != 0) {
        return false;
    }

    if (slash) {
        size_t dirLen = static_cast<size_t>(slash - exePath);
        if (dirLen + 1 < outDirChars) {
            wcsncpy_s(outDir, outDirChars, exePath, dirLen);
            outDir[dirLen] = L'\0';
        }
    }
    return true;
}

void WriteLog(HANDLE logFile, const char* text) {
    if (logFile == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written = 0;
    WriteFile(logFile, text, static_cast<DWORD>(std::strlen(text)), &written, nullptr);
}

struct PatchSpec {
    const char* name;
    const uint8_t* pattern;
    const char* mask;
    size_t length;
    size_t patchOffset;
    const uint8_t* replacement;
    size_t replacementLength;
};

size_t ScanExecutableSections(
    HMODULE module,
    const uint8_t* pattern,
    const char* mask,
    size_t len,
    uint8_t*& firstMatch
) {
    firstMatch = nullptr;
    auto* base = reinterpret_cast<uint8_t*>(module);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return 0;
    }

    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return 0;
    }

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    size_t matchCount = 0;

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
            (sec->Characteristics & IMAGE_SCN_MEM_READ) == 0 ||
            (sec->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
            continue;
        }

        size_t secSize = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (sec->VirtualAddress >= nt->OptionalHeader.SizeOfImage) {
            continue;
        }
        size_t maxAvail = nt->OptionalHeader.SizeOfImage - sec->VirtualAddress;
        if (secSize > maxAvail) {
            secSize = maxAvail;
        }
        if (secSize < len) {
            continue;
        }

        uint8_t* start = base + sec->VirtualAddress;
        size_t limit = secSize - len;

        for (size_t offset = 0; offset <= limit; ++offset) {
            bool ok = true;
            for (size_t j = 0; j < len; ++j) {
                if (mask[j] != '?' && start[offset + j] != pattern[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                if (matchCount == 0) {
                    firstMatch = start + offset;
                }
                ++matchCount;
            }
        }
    }

    return matchCount;
}

void ApplyPatches(const wchar_t* exeDir) {
    wchar_t logPath[MAX_PATH] = {};
    if (exeDir[0] != L'\0') {
        swprintf_s(logPath, L"%s\\dos_listen_fix.log", exeDir);
    } else {
        wcscpy_s(logPath, L"dos_listen_fix.log");
    }

    HANDLE logFile = CreateFileW(
        logPath,
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );

    char header[128] = {};
    std::snprintf(
        header, sizeof(header),
        "DOS:EE Co-op Dialogue Listen Fix %s (winmm.dll proxy)\r\n",
        kModVersion
    );
    WriteLog(logFile, header);

    // Server (Steam v2.0.119.430: FUN_140c16400, RVA +0xc16a37):
    // Change "CMP R14, 1; JNZ" (0x75) to "JB" (0x72) so dialog history and current node
    // are sent whenever there is >= 1 listener instead of strictly == 1.
    static constexpr uint8_t kServerMultiListenerPattern[] = {
        0x40, 0x0f, 0x94, 0xc7, 0x40, 0x88, 0x7c, 0x24, 0x20,
        0xe8, 0x00, 0x00, 0x00, 0x00,
        0x49, 0x83, 0xfe, 0x01, 0x75, 0x3c,
        0x41, 0x83, 0x7d, 0x38, 0x00, 0x75, 0x35,
        0x40, 0x84, 0xff, 0x74, 0x30
    };
    static constexpr char kServerMultiListenerMask[] = "xxxxxxxxxx????xxxxxxxxxxxxxxxxxx";
    static constexpr uint8_t kServerMultiListenerReplace[] = { 0x72 };
    static_assert(
        sizeof(kServerMultiListenerPattern) == sizeof(kServerMultiListenerMask) - 1,
        "Server multi-listener mask mismatch"
    );

    // Client (Steam v2.0.119.430: FUN_140a15180, RVA +0xa15434):
    // NOP out the 6-byte JZ after HasFlag(0x1000) (Avatar flag) so companions
    // have access to the "Listen" context-menu action.
    static constexpr uint8_t kClientMenuListenPattern[] = {
        0x49, 0x8b, 0x06, 0xba, 0x00, 0x10, 0x00, 0x00,
        0x49, 0x8b, 0xce, 0xff, 0x90, 0x88, 0x00, 0x00, 0x00,
        0x84, 0xc0, 0x0f, 0x84, 0x84, 0x01, 0x00, 0x00,
        0xba, 0x12, 0x00, 0x00, 0x00, 0x49, 0x8b, 0xcd,
        0xe8, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x85, 0xc0, 0x0f, 0x85, 0x6e, 0x01, 0x00, 0x00
    };
    static constexpr char kClientMenuListenMask[] = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx????xxxxxxxxx";
    static constexpr uint8_t kClientMenuListenReplace[] = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    static_assert(
        sizeof(kClientMenuListenPattern) == sizeof(kClientMenuListenMask) - 1,
        "Client context-menu mask mismatch"
    );

    // Client (Steam v2.0.119.430: FUN_140a689b0, RVA +0xa68a97):
    // NOP out the 6-byte JZ after HasFlag(0x1000) (Avatar flag) so companions
    // get the clickable ear/Listen cursor when hovering over a character in dialogue.
    static constexpr uint8_t kClientHoverListenPattern[] = {
        0x48, 0x8b, 0x4e, 0x08, 0xba, 0x00, 0x10, 0x00, 0x00,
        0x48, 0x8b, 0x01, 0xff, 0x90, 0x88, 0x00, 0x00, 0x00,
        0x84, 0xc0, 0x0f, 0x84, 0xa3, 0x00, 0x00, 0x00,
        0x48, 0x8b, 0x46, 0x08, 0xba, 0x12, 0x00, 0x00, 0x00,
        0x48, 0x8b, 0x88, 0x50, 0x01, 0x00, 0x00,
        0xe8, 0x00, 0x00, 0x00, 0x00
    };
    static constexpr char kClientHoverListenMask[] = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx????";
    static constexpr uint8_t kClientHoverListenReplace[] = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    static_assert(
        sizeof(kClientHoverListenPattern) == sizeof(kClientHoverListenMask) - 1,
        "Client hover mask mismatch"
    );

    const PatchSpec patches[] = {
        {
            "[Server] Multi-listener dialog sync (history & current node)",
            kServerMultiListenerPattern,
            kServerMultiListenerMask,
            sizeof(kServerMultiListenerPattern),
            18,
            kServerMultiListenerReplace,
            sizeof(kServerMultiListenerReplace)
        },
        {
            "[Client] Companion context-menu Listen action",
            kClientMenuListenPattern,
            kClientMenuListenMask,
            sizeof(kClientMenuListenPattern),
            19,
            kClientMenuListenReplace,
            sizeof(kClientMenuListenReplace)
        },
        {
            "[Client] Companion hover/LMB Listen cursor",
            kClientHoverListenPattern,
            kClientHoverListenMask,
            sizeof(kClientHoverListenPattern),
            20,
            kClientHoverListenReplace,
            sizeof(kClientHoverListenReplace)
        },
    };

    HMODULE exeMod = GetModuleHandleW(nullptr);
    auto* exeBase = reinterpret_cast<uint8_t*>(exeMod);
    char line[256] = {};

    for (const auto& p : patches) {
        uint8_t* match = nullptr;
        size_t count = ScanExecutableSections(exeMod, p.pattern, p.mask, p.length, match);

        if (count == 1 && match != nullptr) {
            uint8_t* target = match + p.patchOffset;
            DWORD oldProtect = 0;
            if (VirtualProtect(target, p.replacementLength, PAGE_EXECUTE_READWRITE, &oldProtect)) {
                std::memcpy(target, p.replacement, p.replacementLength);
                FlushInstructionCache(GetCurrentProcess(), target, p.replacementLength);
                VirtualProtect(target, p.replacementLength, oldProtect, &oldProtect);

                std::snprintf(
                    line, sizeof(line),
                    "[OK] %s (RVA +0x%llx)\r\n",
                    p.name,
                    static_cast<unsigned long long>(target - exeBase)
                );
            } else {
                std::snprintf(line, sizeof(line), "[FAIL] %s (VirtualProtect failed)\r\n", p.name);
            }
            WriteLog(logFile, line);
            continue;
        }

        if (count == 0 && p.length <= 64) {
            uint8_t patchedPat[64] = {};
            std::memcpy(patchedPat, p.pattern, p.length);
            std::memcpy(patchedPat + p.patchOffset, p.replacement, p.replacementLength);

            uint8_t* alreadyMatch = nullptr;
            if (ScanExecutableSections(exeMod, patchedPat, p.mask, p.length, alreadyMatch) == 1) {
                std::snprintf(line, sizeof(line), "[SKIP] %s (already patched on disk)\r\n", p.name);
                WriteLog(logFile, line);
                continue;
            }
        }

        std::snprintf(
            line, sizeof(line),
            "[FAIL] %s (found %zu matches, expected 1)\r\n",
            p.name, count
        );
        WriteLog(logFile, line);
    }

    if (logFile != INVALID_HANDLE_VALUE) {
        CloseHandle(logFile);
    }
}

} // namespace

extern "C" void EnsureRealWinmmLoaded() {
    InitOnceExecuteOnce(&g_initOnce, InitRealWinmmCallback, nullptr, nullptr);
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_selfModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);

        wchar_t exeDir[MAX_PATH] = {};
        if (IsTargetProcess(exeDir, MAX_PATH)) {
            ApplyPatches(exeDir);
        }
    } else if (fdwReason == DLL_PROCESS_DETACH && lpvReserved == nullptr) {
        if (g_realWinmm && g_realWinmm != g_selfModule) {
            FreeLibrary(g_realWinmm);
            g_realWinmm = nullptr;
        }
    }
    return TRUE;
}
