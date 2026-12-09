// ROB RUN external — ESP + aimbot + aimlock + silent aim
// Unity 6000.3.x / IL2CPP / x64. Tylko RPM/WPM, zero wstrzykiwania.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dwmapi.h>
#include <d3d11.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <algorithm>
#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "psapi.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

// ============================ OFFSETY — UZUPEŁNIJ ============================
// Wszystko poniżej zmienia się co patch. Źródło: dump.cs z
// github.com/InsideExploit/rob-run-sdk (folder = numer builda).
namespace off {
    constexpr uintptr_t kLocalPlayer = 0x0; // FILL: ptr -> ptr -> lokalny gracz
    constexpr uintptr_t kEntityList  = 0x0; // FILL: ptr -> tablica ptr
    constexpr uintptr_t kEntityCount = 0x0; // FILL: int
    constexpr uintptr_t kViewMatrix  = 0x0; // FILL: float[16], row-major
    constexpr uintptr_t kGameState   = 0x0; // FILL: int != 0 w meczu
    constexpr uintptr_t kLocalPos    = 0x0; // FILL: Vec3 pozycji lokalnego
    constexpr uintptr_t kAimYaw      = 0x0; // FILL: float (stopnie)
    constexpr uintptr_t kAimPitch    = 0x0; // FILL: float (stopnie)
    // per encja
    constexpr uintptr_t kPos   = 0x0; // FILL: Vec3
    constexpr uintptr_t kHead  = 0x0; // FILL: Vec3
    constexpr uintptr_t kHp    = 0x0; // FILL: int
    constexpr uintptr_t kMaxHp = 0x0; // FILL: int
    constexpr uintptr_t kTeam  = 0x0; // FILL: int
    constexpr uintptr_t kAlive = 0x0; // FILL: uint8
    constexpr uintptr_t kName  = 0x0; // FILL: char[32]
}
constexpr float kEyeHeight = 1.60f; // popraw po teście

// ============================ KONFIG ============================
struct Config {
    bool esp = true, boxes = true, names = true, health = true, dist = true, snapline = false;
    bool aim = false, aimLock = false, silent = false, trigger = false, visOnly = false;
    float fov = 120.f, smooth = 6.f, maxDist = 400.f, hitChance = 90.f;
    int   keyAim = VK_XBUTTON2, keyTrigger = VK_XBUTTON1;
} cfg;

struct Vec2 { float x, y; };
struct Vec3 { float x, y, z; };
struct M4   { float m[4][4]; };

// ============================ PROCES ============================
struct Proc {
    HANDLE h = nullptr; uintptr_t base = 0; size_t size = 0;

    bool attach() {
        const wchar_t* names[] = { L"RobRun.exe", L"ROB RUN.exe" };
        DWORD pid = 0;
        for (auto n : names) {
            HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (s == INVALID_HANDLE_VALUE) continue;
            PROCESSENTRY32W pe{ sizeof(pe) };
            for (BOOL ok = Process32FirstW(s, &pe); ok; ok = Process32NextW(s, &pe))
                if (!_wcsicmp(pe.szExeFile, n)) { pid = pe.th32ProcessID; break; }
            CloseHandle(s);
            if (pid) break;
        }
        if (!pid) return false;
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ |
                        PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
        if (!h) return false;
        HMODULE mods[512]; DWORD need = 0;
        if (!EnumProcessModules(h, mods, sizeof(mods), &need)) return false;
        for (DWORD i = 0; i < need / sizeof(HMODULE); ++i) {
            wchar_t path[MAX_PATH];
            if (GetModuleBaseNameW(h, mods[i], path, MAX_PATH) &&
                !_wcsicmp(path, L"GameAssembly.dll")) { base = (uintptr_t)mods[i]; break; }
        }
        if (!base) return false;
        MODULEINFO mi{};
        if (GetModuleInformation(h, (HMODULE)base, &mi, sizeof(mi))) size = mi.SizeOfImage;
        return size > 0;
    }

    template <class T> T rd(uintptr_t a) const {
        T v{}; ReadProcessMemory(h, (void*)a, &v, sizeof(T), nullptr); return v;
    }
    template <class T> void wr(uintptr_t a, const T& v) const {
        WriteProcessMemory(h, (void*)a, &v, sizeof(T), nullptr);
    }
    void rdBuf(uintptr_t a, void* b, size_t n) const {
        ReadProcessMemory(h, (void*)a, b, n, nullptr);
    }

    // sygnatura w stylu IDA: "48 8B 05 ? ? ? ?" -> adres instrukcji
    uintptr_t scan(const char* sig) const {
        std::vector<int> pat, msk;
        for (const char* p = sig; *p;) {
            if (*p == ' ') { ++p; continue; }
            if (*p == '?') { pat.push_back(0); msk.push_back(0); ++p; }
            else { pat.push_back((int)strtol(std::string(p, 2).c_str(), nullptr, 16)); msk.push_back(1); p += 2; }
        }
        if (pat.empty()) return 0;
        std::vector<uint8_t> buf(size);
        if (!ReadProcessMemory(h, (void*)base, buf.data(), size, nullptr)) return 0;
        for (size_t i = 0; i + pat.size() < buf.size(); ++i) {
            bool ok = true;
            for (size_t j = 0; j < pat.size(); ++j)
                if (msk[j] && buf[i + j] != (uint8_t)pat[j]) { ok = false; break; }
            if (ok) return base + i;
        }
        return 0;
    }
    // rozwiązanie RIP-relative: instr + 3 -> rel32 -> adres docelowy
    uintptr_t rip(uintptr_t instr, int dispOff) const {
        int32_t rel = rd<int32_t>(instr + dispOff);
        return instr + dispOff + 4 + rel;
    }
} proc;

static bool validPtr(uintptr_t p) {
    return p > 0x10000 && p < 0x7FFFFFFFFFFF && (p % 8) == 0;
}

// ============================ MATEMATYKA ============================
constexpr float PI = 3.14159265358979f;
static float rad(float d) { return d * PI / 180.f; }
static float deg(float r) { return r * 180.f / PI; }

static bool w2s(const Vec3& p, const M4& vp, float sw, float sh, Vec2& o) {
    float w = p.x * vp.m[0][3] + p.y * vp.m[1][3] + p.z * vp.m[2][3] + vp.m[3][3];
    if (w < 0.01f) return false;
    float x = (p.x * vp.m[0][0] + p.y * vp.m[1][0] + p.z * vp.m[2][0] + vp.m[3][0]) / w;
    float y = (p.x * vp.m[0][1] + p.y * vp.m[1][1] + p.z * vp.m[2][1] + vp.m[3][1]) / w;
    o = { (sw * 0.5f) * (1.f + x), (sh * 0.5f) * (1.f - y) };
    return true;
}
static bool anglesTo(const Vec3& eye, const Vec3& t, float& yaw, float& pitch) {
    Vec3 d{ t.x - eye.x, t.y - eye.y, t.z - eye.z };
    float len = sqrtf(d.x * d.x + d.y * d.y + d.z * d.z);
    if (len < 1e-3f) return false;
    yaw = deg(atan2f(d.x, d.z));
    pitch = -deg(asinf(d.y / len));
    return true;
}
static float angDiff(float a, float b) {
    return fmodf(a - b + 540.f, 360.f) - 180.f;
}

// ============================ ŚWIAT ============================
struct Entity {
    uintptr_t p = 0; Vec3 pos{}, head{}; int hp = 0, maxhp = 1, team = 0;
    bool alive = false, visible = false; char name[33]{};
};

static std::mutex g_mtx;
static std::vector<Entity> g_ents;
static M4   g_vp{};
static Vec3 g_eye{};
static bool g_inGame = false;
static std::atomic<bool> g_run{ true };
static std::atomic<bool> g_menu{ false };

static void snapshot() {
    std::vector<Entity> out; M4 vp{}; Vec3 eye{}; bool inGame = false;

    if (proc.h && proc.rd<int>(proc.base + off::kGameState)) {
        inGame = true;
        uintptr_t lp = proc.rd<uintptr_t>(proc.rd<uintptr_t>(proc.base + off::kLocalPlayer));
        if (validPtr(lp)) {
            Vec3 lpPos = proc.rd<Vec3>(lp + off::kLocalPos);
            eye = { lpPos.x, lpPos.y + kEyeHeight, lpPos.z };
            vp = proc.rd<M4>(proc.base + off::kViewMatrix);

            int cnt = std::clamp(proc.rd<int>(proc.base + off::kEntityCount), 0, 512);
            uintptr_t list = proc.rd<uintptr_t>(proc.base + off::kEntityList);
            for (int i = 0; i < cnt; ++i) {
                uintptr_t e = proc.rd<uintptr_t>(list + i * 8);
                if (!validPtr(e) || e == lp) continue;
                Entity en; en.p = e;
                en.alive = proc.rd<uint8_t>(e + off::kAlive) != 0;
                en.hp = proc.rd<int>(e + off::kHp);
                if (!en.alive || en.hp <= 0) continue;
                en.pos = proc.rd<Vec3>(e + off::kPos);
                en.head = proc.rd<Vec3>(e + off::kHead);
                en.maxhp = std::max(1, proc.rd<int>(e + off::kMaxHp));
                en.team = proc.rd<int>(e + off::kTeam);
                proc.rdBuf(e + off::kName, en.name, 32);
                out.push_back(en);
            }
        }
    }
    std::lock_guard lk(g_mtx);
    g_ents.swap(out); g_vp = vp; g_eye = eye; g_inGame = inGame;
}

// ============================ AIM ============================
static void mouseMove(float dx, float dy) {
    INPUT in{}; in.type = INPUT_MOUSE;
    in.mi.dx = (LONG)dx; in.mi.dy = (LONG)dy; in.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &in, sizeof(in));
}
static void mouseBtn(bool down) {
    INPUT in{}; in.type = INPUT_MOUSE;
    in.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
    SendInput(1, &in, sizeof(in));
}

struct Target { Entity e; float dist = 0, screenDist = 1e9f; };

static bool pickTarget(float sw, float sh, Target& best) {
    std::lock_guard lk(g_mtx);
    if (!g_inGame) return false;
    bool found = false;
    float halfFov = cfg.fov * 0.5f;
    for (const auto& e : g_ents) {
        if (cfg.visOnly && !e.visible) continue;
        float d = sqrtf((e.head.x - g_eye.x) * (e.head.x - g_eye.x) +
                        (e.head.y - g_eye.y) * (e.head.y - g_eye.y) +
                        (e.head.z - g_eye.z) * (e.head.z - g_eye.z));
        if (d > cfg.maxDist) continue;
        Vec2 s;
        if (!w2s(e.head, g_vp, sw, sh, s)) continue;
        float sd = sqrtf((s.x - sw * 0.5f) * (s.x - sw * 0.5f) + (s.y - sh * 0.5f) * (s.y - sh * 0.5f));
        float ang = deg(atanf(sd / (sw * 0.5f) * tanf(rad(halfFov))));
        if (ang > halfFov) continue;
        if (sd < best.screenDist) { best = { e, d, sd }; found = true; }
    }
    return found;
}

static void aimTick(float sw, float sh) {
    static bool firing = false;
    static float savedYaw = 0, savedPitch = 0;
    static bool haveSaved = false;
    static DWORD lastFire = 0;

    bool keyAim  = (GetAsyncKeyState(cfg.keyAim) & 0x8000) != 0;
    bool keyFire = (GetAsyncKeyState(cfg.keyTrigger) & 0x8000) != 0;
    if (!cfg.aim && !cfg.silent && !cfg.trigger) { keyAim = keyFire = false; }

    Target t;
    bool have = (cfg.aim || cfg.silent || cfg.trigger) && pickTarget(sw, sh, t);

    float yaw = 0, pitch = 0;
    if (have) anglesTo(g_eye, t.e.head, yaw, pitch);

    // --- aimbot / aimlock: ruszanie myszką ---
    if (have && cfg.aim && keyAim) {
        float fov = 70.f; // FILL: realne FOV kamery, jeśli inne
        Vec2 s; w2s(t.e.head, g_vp, sw, sh, s);
        float px = tanf(rad(deg(atanf((s.x - sw * 0.5f) / (sw * 0.5f) * tanf(rad(fov * 0.5f))))));
        float py = tanf(rad(deg(atanf((s.y - sh * 0.5f) / (sh * 0.5f) * tanf(rad(fov * 0.5f))))));
        float step = cfg.aimLock ? 1.f : std::clamp(1.f / std::max(1.f, cfg.smooth), 0.05f, 1.f);
        mouseMove(px * step, py * step);
    }

    // --- silent aim: zapis kątów, strzał, przywrócenie ---
    uintptr_t lp = proc.rd<uintptr_t>(proc.rd<uintptr_t>(proc.base + off::kLocalPlayer));
    bool shootKey = cfg.silent ? (keyAim || keyFire) : keyFire;

    if (cfg.silent && have && shootKey && validPtr(lp) && GetTickCount() - lastFire > 60) {
        if ((float)(rand() % 100) < cfg.hitChance) {
            if (!haveSaved) {
                savedYaw = proc.rd<float>(lp + off::kAimYaw);
                savedPitch = proc.rd<float>(lp + off::kAimPitch);
                haveSaved = true;
            }
            proc.wr(lp + off::kAimYaw, yaw);
            proc.wr(lp + off::kAimPitch, pitch);
            lastFire = GetTickCount();
            if (!firing) { mouseBtn(true); firing = true; }
            Sleep(14);
            proc.wr(lp + off::kAimYaw, savedYaw);
            proc.wr(lp + off::kAimPitch, savedPitch);
            haveSaved = false;
        }
    }
    if (firing && (!have || !shootKey)) { mouseBtn(false); firing = false; }

    // --- triggerbot ---
    if (cfg.trigger && have && !cfg.silent) {
        Vec2 s; w2s(t.e.head, g_vp, sw, sh, s);
        float d = sqrtf((s.x - sw * 0.5f) * (s.x - sw * 0.5f) + (s.y - sh * 0.5f) * (s.y - sh * 0.5f));
        if (d < 40.f && GetTickCount() - lastFire > 90) {
            mouseBtn(true); Sleep(12); mouseBtn(false); lastFire = GetTickCount();
        }
    }
}

// ============================ OVERLAY / DX11 ============================
static HWND  g_hwnd = nullptr;
static ID3D11Device* g_dev = nullptr;
static ID3D11DeviceContext* g_ctx = nullptr;
static IDXGISwapChain* g_sc = nullptr;
static ID3D11RenderTargetView* g_rtv = nullptr;
static RECT g_rect{};

static LRESULT CALLBACK wndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (ImGui_ImplWin32_WndProcHandler(h, m, w, l)) return true;
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static bool createOverlay() {
    WNDCLASSEXW wc{ sizeof(wc) };
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = wndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"rr_ov";
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        wc.lpszClassName, L"rr_ov", WS_POPUP,
        0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN),
        nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_hwnd) return false;

    MARGINS m{ -1, -1, -1, -1 };
    DwmExtendFrameIntoClientArea(g_hwnd, &m);

    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate = { 144, 1 };
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = g_hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    D3D_FEATURE_LEVEL lvl;
    if (FAILED(D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
        nullptr, 0, D3D11_SDK_VERSION, &sd, &g_sc, &g_dev, &lvl, &g_ctx))) return false;

    ID3D11Texture2D* bb = nullptr;
    g_sc->GetBuffer(0, __uuidof(ID3D11Texture2D), (void**)&bb);
    g_dev->CreateRenderTargetView(bb, nullptr, &g_rtv);
    if (bb) bb->Release();

    ShowWindow(g_hwnd, SW_SHOW);
    ImGui::CreateContext();
    ImGui::GetIO().IniFilename = nullptr;
    ImGui_ImplWin32_Init(g_hwnd);
    ImGui_ImplDX11_Init(g_dev, g_ctx);
    return true;
}

static void followGameWindow() {
    HWND fg = GetForegroundWindow();
    wchar_t cls[64]{};
    if (fg) GetClassNameW(fg, cls, 64);
    bool isGame = fg && !_wcsicmp(cls, L"UnityWndClass");
    if (isGame) {
        RECT r{}; GetClientRect(fg, &r);
        POINT tl{ r.left, r.top };
        ClientToScreen(fg, &tl);
        g_rect = { tl.x, tl.y, tl.x + (r.right - r.left), tl.y + (r.bottom - r.top) };
    }
    LONG_PTR ex = GetWindowLongPtrW(g_hwnd, GWL_EXSTYLE);
    ex = g_menu ? (ex & ~WS_EX_TRANSPARENT) : (ex | WS_EX_TRANSPARENT);
    SetWindowLongPtrW(g_hwnd, GWL_EXSTYLE, ex);
    SetWindowPos(g_hwnd, HWND_TOPMOST, g_rect.left, g_rect.top,
        g_rect.right - g_rect.left, g_rect.bottom - g_rect.top, SWP_NOACTIVATE);
}

static void drawEsp() {
    if (!cfg.esp) return;
    ImDrawList* dl = ImGui::GetBackgroundDrawList();
    float sw = (float)(g_rect.right - g_rect.left), sh = (float)(g_rect.bottom - g_rect.top);
    if (sw < 50 || sh < 50) return;

    if (cfg.fov > 0) {
        float r = tanf(rad(cfg.fov * 0.5f)) / tanf(rad(70.f * 0.5f)) * (sw * 0.5f);
        dl->AddCircle({ sw * 0.5f, sh * 0.5f }, r, IM_COL32(255, 255, 255, 45), 64, 1.f);
    }

    std::lock_guard lk(g_mtx);
    if (!g_inGame) return;
    for (const auto& e : g_ents) {
        Vec3 top = e.head; top.y += 0.18f;
        Vec3 bot = e.pos; bot.y -= 0.10f;
        Vec2 a, b;
        if (!w2s(top, g_vp, sw, sh, a) || !w2s(bot, g_vp, sw, sh, b)) continue;
        float hgt = fabsf(b.y - a.y), wid = hgt * 0.42f;
        float hpFrac = std::clamp((float)e.hp / (float)e.maxhp, 0.f, 1.f);
        ImU32 col = IM_COL32((int)(255 * (1 - hpFrac)), (int)(255 * hpFrac), 60, 230);

        if (cfg.boxes) dl->AddRect({ a.x - wid / 2, a.y }, { a.x + wid / 2, b.y }, col, 0, 0, 1.6f);
        if (cfg.health) dl->AddRectFilled({ a.x - wid / 2 - 5, b.y - hgt * hpFrac },
                                         { a.x - wid / 2 - 2, b.y }, col);
        if (cfg.names)  dl->AddText({ a.x - wid / 2, a.y - 15 }, IM_COL32_WHITE, e.name);
        if (cfg.dist) {
            char buf[32]; sprintf_s(buf, "%dm", (int)sqrtf(
                (e.pos.x - g_eye.x) * (e.pos.x - g_eye.x) +
                (e.pos.y - g_eye.y) * (e.pos.y - g_eye.y) +
                (e.pos.z - g_eye.z) * (e.pos.z - g_eye.z)));
            dl->AddText({ a.x - wid / 2, b.y + 2 }, IM_COL32(200, 200, 200, 220), buf);
        }
        if (cfg.snapline) dl->AddLine({ sw / 2, sh }, { a.x, b.y }, col, 1.f);
    }
}

static void drawMenu() {
    if (!g_menu) return;
    ImGui::SetNextWindowSize({ 330, 430 }, ImGuiCond_FirstUseEver);
    ImGui::Begin("ROBRUN external", nullptr, ImGuiWindowFlags_NoCollapse);
    ImGui::Text("INSERT - menu   END - wyjscie");
    ImGui::Separator();
    ImGui::Checkbox("ESP", &cfg.esp);
    ImGui::Checkbox("Boxy", &cfg.boxes);
    ImGui::Checkbox("Nazwy", &cfg.names);
    ImGui::Checkbox("HP", &cfg.health);
    ImGui::Checkbox("Dystans", &cfg.dist);
    ImGui::Checkbox("Snapline", &cfg.snapline);
    ImGui::Separator();
    ImGui::Checkbox("Aimbot", &cfg.aim);
    ImGui::SameLine(); ImGui::Checkbox("Aimlock", &cfg.aimLock);
    ImGui::Checkbox("Silent aim", &cfg.silent);
    ImGui::Checkbox("Triggerbot", &cfg.trigger);
    ImGui::Checkbox("Tylko widoczni", &cfg.visOnly);
    ImGui::SliderFloat("FOV", &cfg.fov, 1.f, 40.f);
    ImGui::SliderFloat("Smooth", &cfg.smooth, 1.f, 20.f);
    ImGui::SliderFloat("Hit chance", &cfg.hitChance, 0.f, 100.f);
    ImGui::SliderFloat("Max dystans", &cfg.maxDist, 20.f, 800.f);
    ImGui::Separator();
    ImGui::Text("Aimbot: MMB   Trigger: MB4");
    ImGui::End();
}

static void render() {
    if (!g_sc) return;
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();
    drawEsp();
    drawMenu();
    ImGui::Render();
    const float clear[4]{ 0, 0, 0, 0 };
    g_ctx->OMSetRenderTargets(1, &g_rtv, nullptr);
    g_ctx->ClearRenderTargetView(g_rtv, clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    g_sc->Present(0, 0);
}

// ============================ MAIN ============================
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    SetProcessDPIAware();
    if (!createOverlay()) { MessageBoxW(nullptr, L"Nie udalo sie utworzyc overlaya", L"blad", MB_ICONERROR); return 1; }
    g_rect = { 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };

    std::thread([] {
        while (g_run) {
            if (!proc.h || !proc.base) { proc.attach(); Sleep(1000); continue; }
            snapshot();
            Sleep(6);
        }
    }).detach();

    MSG msg{};
    while (g_run) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
        if (GetAsyncKeyState(VK_INSERT) & 1) g_menu = !g_menu;
        if (GetAsyncKeyState(VK_END) & 1) g_run = false;

        followGameWindow();
        float sw = (float)(g_rect.right - g_rect.left), sh = (float)(g_rect.bottom - g_rect.top);
        if (proc.h && g_inGame) aimTick(sw, sh);
        render();
        Sleep(1);
    }
    g_run = false;
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    return 0;
}
