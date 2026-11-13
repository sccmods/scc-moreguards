// ConvictionMoreGuards - Ultimate ASI Loader plugin for Splinter Cell: Conviction (PC, Conviction_game.exe 1.04).
//
// Lets Deniable Ops (and co-op story) spawners use more enemies than the level designers set:
// the Hunter spawners on the maps say 10 initial enemies and 20 in total (m_iInitialWaveNb /
// m_iTotalNPCNumber, map properties), and HunterMatchManager.ini caps them at 12 alive at once
// (m_iMaxActiveNpcs). None of these is a hard engine limit: the counts are plain fields of the
// spawner, spawned pawns go into growing TArrays, and a spawn point can be reused one second after
// its last spawn.
//
// Spawner fields (AECoopSpawner and subclasses; see notes\more-guards.md):
//   +0x38C flags (0x200: spawn groups have a cap, m_iMaxNPCNumber of each group)
//   +0x390 total pool (m_iTotalNPCNumber; -1 = unlimited; counts down as enemies spawn)
//   +0x394 initial wave (m_iInitialWaveNb)
//   +0x398 wave size, +0x39C kills for a new wave
//   +0x420 detection reinforcement size (solo Hunter replaces it with float +0x4DC at start)
//   +0x448 max active (m_iMaxActiveNpcs); spawn count = min(wave, pool, max active - alive (+0x434))
//
// The plugin wraps vtable slot +0x168 (init, 0x6AFEB8, runs once per spawner at level start, before
// the spawner starts) of the Coop, FaceOff, Hunter, MultiBB Hunter and Russian spy spawners and
// rewrites these fields from ConvictionMoreGuards.ini, per game mode. The spawner's own start
// (vtable +0x4A0) then applies the solo ratios of HunterMatchManager.ini as usual.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>
#include <share.h>
#include "scc.h"

using scc::g_log;
using scc::OpenLog;
using scc::Log;
using scc::Trim;
using scc::CheckBytes;
using scc::IsGameProcess;

namespace {

constexpr DWORD FN_SpawnerInit = 0x006AFEB8;
constexpr DWORD FN_GetLevelInfo = 0x00592735;  // ALevelInfo* __cdecl()
constexpr DWORD LI_GameInfo = 0x7FC;
constexpr DWORD GI_Mode = 0x3FC;               // byte: 1 Hunter, 2 Story, 3 LastStand, 4 FaceOff, 5 Infiltration

constexpr DWORD VT_CoopSpawner = 0x0104D834;
constexpr DWORD VT_FaceoffSpawner = 0x0104DD2C;
constexpr DWORD VT_HunterSpawner = 0x0104E224;
constexpr DWORD VT_MultiBBHunterSpawner = 0x0104E71C;
constexpr DWORD VT_RussianSpySpawner = 0x0104EC14;
constexpr DWORD SLOT_Init = 0x168;

constexpr DWORD SP_BlackBox = 0x40;
constexpr DWORD SP_Flags = 0x38C;
constexpr DWORD SP_Total = 0x390;
constexpr DWORD SP_Initial = 0x394;
constexpr DWORD SP_Wave = 0x398;
constexpr DWORD SP_Kills = 0x39C;
constexpr DWORD SP_DetectReinf = 0x420;
constexpr DWORD SP_MaxActive = 0x448;
constexpr DWORD SP_SoloDetectReinf = 0x4DC;  // float, Hunter classes only
constexpr DWORD FLAG_GroupCaps = 0x200;
constexpr DWORD SP_InitGroups = 0x3B0;   // TArray<AECoopSpawnGroup*> initial groups
constexpr DWORD SP_ReinfGroups = 0x3C0;  // TArray<AECoopSpawnGroup*> reinforcement groups
constexpr DWORD GRP_Min = 0x3A8;
constexpr DWORD GRP_Max = 0x3AC;

struct Sig {
    DWORD va;
    const char* hex;
    const char* what;
};
const Sig kSigs[] = {
    {FN_SpawnerInit, "55 8B EC 51 53 56 57 8B F9", "ECoopSpawner init"},  // first bytes; may carry a jmp
    {FN_GetLevelInfo, "E8 29 05 20 00 85 C0 74 0C 8B 10 8B C8 FF 92 04 01 00 00", "GetLevelInfo"},
    // f_6AD807: initial/wave count = min(+0x394 or +0x398, +0x390, +0x448 - +0x434)
    {0x006AD807, "55 8B EC 51 51 8B 81 48 04 00 00 2B 81 34 04 00 00", "spawn count (max active - alive)"},
    {0x006AD832, "8B 81 94 03 00 00", "initial wave field"},
    {0x006AD840, "8B 89 90 03 00 00", "total pool field"},
    // Hunter start: solo ratios on +0x394/+0x398/+0x39C/+0x390, solo detection size from +0x4DC
    {0x006B0691, "F3 0F 2A 86 94 03 00 00", "Hunter start initial ratio"},
    {0x006B0757, "F3 0F 2C 86 DC 04 00 00 89 86 20 04 00 00", "Hunter solo detection reinforcement"},
    // spawn group quota checks: live +0x3E4 against max +0x3AC / min +0x3A8
    {0x006A20AF, "33 C0 39 81 8C 03 00 00 74 0E 8B 91 E4 03 00 00 3B 91 AC 03 00 00 7C 03", "group below max"},
    {0x006A20CB, "33 C0 39 81 8C 03 00 00 74 0E 8B 91 E4 03 00 00 3B 91 A8 03 00 00 7C 03", "group below min"},
};

const char* ModeName(int m) {
    switch (m) {
    case 1: return "Hunter";
    case 2: return "Story";
    case 3: return "LastStand";
    case 4: return "FaceOff";
    case 5: return "Infiltration";
    }
    return "Other";
}

// ---------------------------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------------------------
enum ValKind { V_KEEP, V_SET, V_MUL, V_ADD, V_AUTO, V_UNLIMITED };
struct Val {
    ValKind kind = V_KEEP;
    double x = 0;
};

struct ModeCfg {
    bool enabled = false;
    Val initial, total, maxActive, wave, kills, detect, detectSolo;
    int ignoreGroupCaps = 0;
    int scaleGroups = 1;
};

ModeCfg g_mode[6];  // index = game mode
bool g_enabled = true;
bool g_logOn = false;
char g_dir[MAX_PATH];
char g_ini[MAX_PATH];

// keep | <n> | x<f> | *<f> | +<n> | -<n> (add) | auto | unlimited
Val ParseVal(const char* sec, const char* key) {
    char b[64];
    GetPrivateProfileStringA(sec, key, "", b, sizeof(b), g_ini);
    char* c = strchr(b, ';');
    if (c) *c = 0;
    Trim(b);
    Val v;
    if (!b[0] || !_stricmp(b, "keep")) return v;
    if (!_stricmp(b, "auto")) {
        v.kind = V_AUTO;
        return v;
    }
    if (!_stricmp(b, "unlimited")) {
        v.kind = V_UNLIMITED;
        return v;
    }
    char* end;
    if (b[0] == 'x' || b[0] == 'X' || b[0] == '*') {
        v.x = strtod(b + 1, &end);
        if (end != b + 1 && !*end && v.x >= 0) v.kind = V_MUL;
    } else if (b[0] == '+' || b[0] == '-') {
        v.x = strtod(b, &end);
        if (!*end) v.kind = V_ADD;
    } else {
        v.x = strtod(b, &end);
        if (!*end) v.kind = V_SET;
    }
    if (v.kind == V_KEEP) Log("[%s] %s=%s not understood; kept", sec, key, b);
    return v;
}

void LoadConfig() {
    snprintf(g_ini, sizeof(g_ini), "%s\\ConvictionMoreGuards.ini", g_dir);
    g_enabled = GetPrivateProfileIntA("General", "Enabled", 1, g_ini) != 0;
    g_logOn = GetPrivateProfileIntA("General", "Log", 0, g_ini) != 0;
}

void LoadModes() {
    for (int m = 1; m <= 5; ++m) {
        if (m == 3) continue;  // Last Stand spawns by waves (laststandmatchmanager.ini)
        const char* s = ModeName(m);
        ModeCfg& c = g_mode[m];
        c.enabled = GetPrivateProfileIntA(s, "Enabled", 0, g_ini) != 0;
        c.initial = ParseVal(s, "Initial");
        c.total = ParseVal(s, "Total");
        c.maxActive = ParseVal(s, "MaxActive");
        c.wave = ParseVal(s, "WaveSize");
        c.kills = ParseVal(s, "KillsForNewWave");
        c.detect = ParseVal(s, "DetectionReinforcement");
        c.detectSolo = ParseVal(s, "DetectionReinforcementSolo");
        c.ignoreGroupCaps = GetPrivateProfileIntA(s, "IgnoreGroupCaps", 0, g_ini);
        c.scaleGroups = GetPrivateProfileIntA(s, "ScaleGroups", 1, g_ini);
    }
}

int Apply(const Val& v, int orig, int minV) {
    double r;
    switch (v.kind) {
    case V_SET: r = v.x; break;
    case V_MUL: r = orig * v.x; break;
    case V_ADD: r = orig + v.x; break;
    default: return orig;
    }
    int n = (int)floor(r + 0.5);
    return n < minV ? minV : n;
}

inline int& I32(BYTE* p, DWORD off) { return *reinterpret_cast<int*>(p + off); }
inline float& F32(BYTE* p, DWORD off) { return *reinterpret_cast<float*>(p + off); }

int CurrentMode() {
    BYTE* li = reinterpret_cast<BYTE* (__cdecl*)()>(FN_GetLevelInfo)();
    if (!li) return 0;
    BYTE* gi = *reinterpret_cast<BYTE**>(li + LI_GameInfo);
    return gi ? gi[GI_Mode] : 0;
}

const char* ClassName(DWORD vt) {
    switch (vt) {
    case VT_CoopSpawner: return "Coop";
    case VT_FaceoffSpawner: return "FaceOff";
    case VT_HunterSpawner: return "Hunter";
    case VT_MultiBBHunterSpawner: return "MultiBBHunter";
    case VT_RussianSpySpawner: return "RussianSpy";
    }
    return "?";
}

// Init runs again on the same spawner objects when a checkpoint is reloaded, and the fields then
// still hold the values written here (the checkpoint was taken after them). Without this table each
// reload would scale the already scaled values again (10 -> 20 -> 40 -> 80 enemies).
struct Seen {
    BYTE* sp;
    BYTE* level;  // GetLevelInfo() at the time; a new level means a new spawner
    int total0, init0, wave0, kills0, max0, det0;
    float solo0;
    DWORD flags0;
    int initW, totalW;  // what was written
};
constexpr int kMaxSeen = 256;
Seen g_seen[kMaxSeen];
int g_nSeen = 0;

Seen* FindSeen(BYTE* sp, BYTE* level) {
    for (int i = 0; i < g_nSeen; ++i)
        if (g_seen[i].sp == sp && g_seen[i].level == level) return &g_seen[i];
    return nullptr;
}

// True when the spawner still holds the counts this plugin wrote into it (a checkpoint reload of the
// same spawner). Only these two: the spawner's start rewrites wave size, kills and detection size.
bool StillWritten(BYTE* sp, const Seen* s) {
    return I32(sp, SP_Initial) == s->initW && (s->totalW < 0 || I32(sp, SP_Total) <= s->totalW);
}

// Spawn groups (AECoopSpawnGroup): +0x388/+0x38C spawn points, +0x3A8 min, +0x3AC max (m_iMaxNPCNumber),
// +0x3DC bit0 enabled, +0x3E4 live count. 0x6A20CB = "below min", 0x6A20AF = "below max".
struct GroupSeen {
    BYTE* g;
    BYTE* level;
    int min0, max0, minW, maxW;
};
constexpr int kMaxGroups = 512;
GroupSeen g_groups[kMaxGroups];
int g_nGroups = 0;
BYTE* g_lastLevel = nullptr;

// Both tables are keyed by heap addresses. A new LevelInfo means a new map, so every entry is stale:
// drop them all, or a spawner or group reusing an old address could pick up another map's values
// (and the two co-op PCs, with different heap histories, would then set up different counts).
void ForgetOldLevel(BYTE* level) {
    if (level == g_lastLevel) return;
    if (g_nSeen || g_nGroups) Log("New level (%p): forgetting %d spawners and %d groups of the last one", level, g_nSeen, g_nGroups);
    g_lastLevel = level;
    g_nSeen = 0;
    g_nGroups = 0;
}

int ScaleGroups(BYTE* arr, BYTE* level, double fMin, double fMax) {
    BYTE** data = *reinterpret_cast<BYTE***>(arr);
    int num = I32(arr, 4);
    if (!data || num <= 0 || num > 256) return 0;
    int done = 0;
    for (int i = 0; i < num; ++i) {
        BYTE* g = data[i];
        if (!g) continue;
        GroupSeen* gs = nullptr;
        for (int k = 0; k < g_nGroups; ++k)
            if (g_groups[k].g == g && g_groups[k].level == level) gs = &g_groups[k];
        int curMin = I32(g, GRP_Min), curMax = I32(g, GRP_Max);
        if (gs && curMin == gs->minW && curMax == gs->maxW) {
            if (gs->minW != gs->min0 || gs->maxW != gs->max0) {
                // already scaled in this level (a group listed twice, or a checkpoint reload)
                curMin = gs->min0;
                curMax = gs->max0;
            }
        }
        if (!gs) {
            if (g_nGroups == kMaxGroups) g_nGroups = 0;
            gs = &g_groups[g_nGroups++];
        }
        int mn = (int)floor(curMin * fMin + 0.5);
        int mx = (int)ceil(curMax * fMax - 1e-9);
        if (mx < mn) mx = mn;
        *gs = GroupSeen{g, level, curMin, curMax, mn, mx};
        if (mn == I32(g, GRP_Min) && mx == I32(g, GRP_Max)) continue;  // same object scaled already
        I32(g, GRP_Min) = mn;
        I32(g, GRP_Max) = mx;
        Log("  group %p: min %d->%d, max %d->%d", g, curMin, mn, curMax, mx);
        ++done;
    }
    return done;
}

// Puts back the quotas of groups this plugin scaled in this level.
void RestoreGroups(BYTE* arr, BYTE* level) {
    BYTE** data = *reinterpret_cast<BYTE***>(arr);
    int num = I32(arr, 4);
    if (!data || num <= 0 || num > 256) return;
    for (int i = 0; i < num; ++i) {
        BYTE* g = data[i];
        if (!g) continue;
        for (int k = 0; k < g_nGroups; ++k) {
            GroupSeen& gs = g_groups[k];
            if (gs.g != g || gs.level != level) continue;
            if (I32(g, GRP_Min) == gs.minW && I32(g, GRP_Max) == gs.maxW &&
                (gs.minW != gs.min0 || gs.maxW != gs.max0)) {
                I32(g, GRP_Min) = gs.min0;
                I32(g, GRP_Max) = gs.max0;
                Log("  group %p: min %d->%d, max %d->%d (restored)", g, gs.minW, gs.min0, gs.maxW, gs.max0);
            }
            gs.minW = gs.min0;
            gs.maxW = gs.max0;
        }
    }
}

// A spawner this plugin changed earlier in the level is set up again (checkpoint reload) while the
// plugin or its mode is now off: put the map's values back instead of keeping the scaled ones.
void Restore(BYTE* sp, BYTE* level) {
    Seen* seen = FindSeen(sp, level);
    if (!seen || !StillWritten(sp, seen)) return;
    DWORD vt = *reinterpret_cast<DWORD*>(sp);
    I32(sp, SP_Total) = seen->total0;
    I32(sp, SP_Initial) = seen->init0;
    I32(sp, SP_Wave) = seen->wave0;
    I32(sp, SP_Kills) = seen->kills0;
    I32(sp, SP_MaxActive) = seen->max0;
    I32(sp, SP_DetectReinf) = seen->det0;
    *reinterpret_cast<DWORD*>(sp + SP_Flags) = seen->flags0;
    if (vt == VT_HunterSpawner || vt == VT_MultiBBHunterSpawner) F32(sp, SP_SoloDetectReinf) = seen->solo0;
    seen->initW = seen->init0;
    seen->totalW = seen->total0;
    RestoreGroups(sp + SP_InitGroups, level);
    RestoreGroups(sp + SP_ReinfGroups, level);
    Log("%s spawner %p re-initialised while off: the map's values restored (initial %d, total %d)", ClassName(vt),
        sp, seen->init0, seen->total0);
}

void OnInit(BYTE* sp) {
    // The hook is installed either way, so a reload can switch [General] / mode Enabled.
    BYTE* level = reinterpret_cast<BYTE* (__cdecl*)()>(FN_GetLevelInfo)();
    ForgetOldLevel(level);
    if (!g_enabled) return Restore(sp, level);
    DWORD vt = *reinterpret_cast<DWORD*>(sp);
    int mode = CurrentMode();
    if (mode < 1 || mode > 5 || mode == 3) return Restore(sp, level);
    // Spawners of other modes are initialised too; only touch the ones the mode uses.
    bool hunterClass = vt == VT_HunterSpawner || vt == VT_MultiBBHunterSpawner;
    bool fits = ((mode == 1 || mode == 5) && hunterClass) || (mode == 4 && vt == VT_FaceoffSpawner) ||
                (mode == 2 && (vt == VT_CoopSpawner || vt == VT_RussianSpySpawner));
    if (!fits) return Restore(sp, level);
    ModeCfg& c = g_mode[mode];
    if (!c.enabled) return Restore(sp, level);

    int total0 = I32(sp, SP_Total), init0 = I32(sp, SP_Initial), wave0 = I32(sp, SP_Wave);
    int kills0 = I32(sp, SP_Kills), max0 = I32(sp, SP_MaxActive), det0 = I32(sp, SP_DetectReinf);
    DWORD flags0 = *reinterpret_cast<DWORD*>(sp + SP_Flags);
    float soloStart = hunterClass ? F32(sp, SP_SoloDetectReinf) : 0.0f;

    Seen* seen = FindSeen(sp, level);
    if (seen && StillWritten(sp, seen)) {
        // Re-init of a spawner already set up in this level: start again from the map's values.
        Log("Spawner %p re-initialised (checkpoint reload?): using the map's values again", sp);
        total0 = seen->total0;
        init0 = seen->init0;
        wave0 = seen->wave0;
        kills0 = seen->kills0;
        max0 = seen->max0;
        det0 = seen->det0;
        flags0 = seen->flags0;
        soloStart = seen->solo0;
        if (hunterClass) F32(sp, SP_SoloDetectReinf) = soloStart;
    } else {
        if (!seen) {
            if (g_nSeen == kMaxSeen) g_nSeen = 0;  // very long session: start over
            seen = &g_seen[g_nSeen++];
        }
        *seen = Seen{sp, level, total0, init0, wave0, kills0, max0, det0, soloStart, flags0, 0, 0};
    }

    int init = Apply(c.initial, init0, 0);
    int total = total0;
    if (c.total.kind == V_UNLIMITED) total = -1;
    else if (total0 >= 0 || c.total.kind == V_SET) total = Apply(c.total, total0, 0);
    int wave = Apply(c.wave, wave0, 1);
    int kills = Apply(c.kills, kills0, 1);
    int det = Apply(c.detect, det0, 0);
    int maxA = max0;
    if (c.maxActive.kind == V_AUTO) {
        // enough room for the whole initial wave, and never below vanilla
        if (init > maxA) maxA = init;
    } else {
        maxA = Apply(c.maxActive, max0, 1);
    }

    I32(sp, SP_Initial) = init;
    I32(sp, SP_Total) = total;
    I32(sp, SP_Wave) = wave;
    I32(sp, SP_Kills) = kills;
    I32(sp, SP_DetectReinf) = det;
    I32(sp, SP_MaxActive) = maxA;
    seen->initW = init;
    seen->totalW = total;
    float solo0 = 0, solo = 0;
    if (hunterClass) {
        solo0 = solo = F32(sp, SP_SoloDetectReinf);
        if (c.detectSolo.kind != V_KEEP && c.detectSolo.kind != V_AUTO && c.detectSolo.kind != V_UNLIMITED) {
            solo = (float)Apply(c.detectSolo, (int)solo0, 0);
            F32(sp, SP_SoloDetectReinf) = solo;
        }
    }
    *reinterpret_cast<DWORD*>(sp + SP_Flags) = c.ignoreGroupCaps ? (flags0 & ~FLAG_GroupCaps) : flags0;

    // Spawn groups: with caps on (flag 0x200) the initial wave first fills every group up to its
    // minimum, which is what puts guards in each designed spot (an area's plaza, for example).
    // Scale those quotas with the enemy count instead of switching the caps off.
    double fInit = init0 > 0 ? (double)init / init0 : 1.0;
    double fMax = fInit;
    if (max0 > 0 && (double)maxA / max0 > fMax) fMax = (double)maxA / max0;
    if (total0 > 0 && total > 0 && (double)total / total0 > fMax) fMax = (double)total / total0;
    int groups = 0;
    if (c.scaleGroups && !c.ignoreGroupCaps && (flags0 & FLAG_GroupCaps) && fMax > 1.0) {
        groups += ScaleGroups(sp + SP_InitGroups, level, fInit, fMax);
        groups += ScaleGroups(sp + SP_ReinfGroups, level, fInit, fMax);
    }

    Log("%s spawner %p (BB%d, %s): initial %d->%d, total %d->%d, max active %d->%d, wave %d->%d, kills %d->%d, "
        "detection %d->%d, solo detection %.0f->%.0f, group caps %s, %d groups scaled (min x%.2f, max x%.2f)",
        ClassName(vt), sp, I32(sp, SP_BlackBox), ModeName(mode), init0, init, total0, total, max0, maxA, wave0, wave,
        kills0, kills, det0, det, solo0, solo,
        (flags0 & FLAG_GroupCaps) ? (c.ignoreGroupCaps ? "on->off" : "on") : "off", groups, fInit, fMax);
}

using InitFn = void(__fastcall*)(BYTE* sp, void* edx);
InitFn g_origInit;

void __fastcall Hook_Init(BYTE* sp, void* edx) {
    g_origInit(sp, edx);
    __try {
        OnInit(sp);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("Spawner %p: override faulted (code %08lX)", sp, GetExceptionCode());
    }
}

bool PatchSlot(DWORD vt, DWORD slot, DWORD fn) {
    DWORD* p = reinterpret_cast<DWORD*>(vt + slot);
    DWORD old;
    if (!VirtualProtect(p, 4, PAGE_READWRITE, &old)) return false;
    *p = fn;
    VirtualProtect(p, 4, old, &old);
    return true;
}

void Install() {
    if (GetModuleHandleA(nullptr) != reinterpret_cast<HMODULE>(0x400000)) {
        Log("Unexpected image base; disabled");
        return;
    }
    bool ok = true;
    for (const Sig& s : kSigs) {
        // the init entry may already carry another plugin's jmp (ConvictionDeniableOpsNPCs)
        if (s.va == FN_SpawnerInit && *reinterpret_cast<BYTE*>(s.va) == 0xE9) continue;
        if (!CheckBytes(s.va, s.hex)) {
            Log("Signature mismatch at %08lX (%s); disabled", s.va, s.what);
            ok = false;
        }
    }
    if (!ok) return;  // don't read the vtables of an exe that isn't the expected one
    const DWORD vts[] = {VT_CoopSpawner, VT_FaceoffSpawner, VT_HunterSpawner, VT_MultiBBHunterSpawner,
                         VT_RussianSpySpawner};
    for (DWORD vt : vts) {
        if (*reinterpret_cast<DWORD*>(vt + SLOT_Init) != FN_SpawnerInit) {
            Log("%s spawner vtable %08lX slot +0x168 is %08lX, expected %08lX; disabled", ClassName(vt), vt,
                *reinterpret_cast<DWORD*>(vt + SLOT_Init), FN_SpawnerInit);
            ok = false;
        }
    }
    if (!ok) return;
    g_origInit = reinterpret_cast<InitFn>(FN_SpawnerInit);
    for (DWORD vt : vts) {
        if (!PatchSlot(vt, SLOT_Init, reinterpret_cast<DWORD>(&Hook_Init))) Log("Could not patch %08lX", vt);
    }
    Log("Spawner init wrapped (Coop, FaceOff, Hunter, MultiBBHunter, RussianSpy)");
}

void LogModes() {
    for (int m = 1; m <= 5; ++m)
        if (m != 3) Log("[%s] enabled=%d", ModeName(m), g_mode[m].enabled);
}

}  // namespace

// Re-reads this mod's INI and applies every setting that can change while the game runs.
// Called by Conviction.Sync on the game thread, outside a running co-op match. Returns 1.
// The values are used when a spawner is set up (map start or checkpoint reload), so they apply from
// then on; a spawner set up while the plugin or its mode is off gets the map's values back.
extern "C" __declspec(dllexport) int __cdecl ConvictionReload() {
    if (!g_dir[0]) return 1;
    LoadConfig();
    LoadModes();
    Log("Settings reloaded (Conviction.Sync): enabled=%d", g_enabled);
    LogModes();
    return 1;
}

BOOL APIENTRY DllMain(HMODULE mod, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(mod);
    if (!IsGameProcess()) return TRUE;
    GetModuleFileNameA(mod, g_dir, MAX_PATH);
    char* s = strrchr(g_dir, '\\');
    if (s) *s = 0;
    LoadConfig();
    if (g_logOn) {
        g_log = OpenLog(g_dir, "ConvictionMoreGuards");
    }
    Log("ConvictionMoreGuards loaded (enabled=%d)", g_enabled);
    LoadModes();
    LogModes();
    Install();
    return TRUE;
}
