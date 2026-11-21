// ConvictionMoreGuards - Ultimate ASI Loader plugin for Splinter Cell: Conviction (PC, Conviction_game.exe
// retail 1.04 or the Ubisoft Connect 2015 build; any other build leaves the game alone).
//
// Addresses in the comments are retail 1.04; each one in the code is scc::VA(retail, Ubisoft Connect).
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
// A checkpoint reload runs init again on the same spawners (see OnInit): the map's values come from the
// first init of the map, and the fields the checkpoint brought back are only changed by a new setting.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>
#include <share.h>
#include <intrin.h>
#include "scc.h"

#pragma intrinsic(_ReturnAddress)

using scc::g_log;
using scc::OpenLog;
using scc::Log;
using scc::Trim;
using scc::CheckBytes;
using scc::IsGameProcess;

namespace {

// Exe addresses: scc::VA(retail 1.04, Ubisoft Connect 2015)
const DWORD FN_SpawnerInit = scc::VA(0x006AFEB8, 0x006B015C);
const DWORD FN_GetLevelInfo = scc::VA(0x00592735, 0x00592CA9);  // ALevelInfo* __cdecl()
const DWORD FN_GetEngine = scc::VA(0x00792C63, 0x00792ECC);     // UGameEngine* __cdecl()
constexpr DWORD SLOT_IsSolo = 0x11C;           // engine vtable: int IsSolo()
constexpr DWORD LI_GameInfo = 0x7FC;
constexpr DWORD GI_Mode = 0x3FC;               // byte: 1 Hunter, 2 Story, 3 LastStand, 4 FaceOff, 5 Infiltration

const DWORD VT_CoopSpawner = scc::VA(0x0104D834, 0x0104D89C);
const DWORD VT_FaceoffSpawner = scc::VA(0x0104DD2C, 0x0104DD94);
const DWORD VT_HunterSpawner = scc::VA(0x0104E224, 0x0104E28C);
const DWORD VT_MultiBBHunterSpawner = scc::VA(0x0104E71C, 0x0104E784);
const DWORD VT_RussianSpySpawner = scc::VA(0x0104EC14, 0x0104EC7C);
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

// hex = the bytes expected on retail 1.04; ubi = the Ubisoft Connect bytes where they differ (embedded
// addresses), else null (same bytes).
struct Sig {
    DWORD va;
    const char* hex;
    const char* what;
    const char* ubi = nullptr;
};
const Sig kSigs[] = {
    {FN_SpawnerInit, "55 8B EC 51 53 56 57 8B F9", "ECoopSpawner init"},  // first bytes; may carry a jmp
    {FN_GetLevelInfo, "E8 29 05 20 00 85 C0 74 0C 8B 10 8B C8 FF 92 04 01 00 00", "GetLevelInfo",
     "E8 1E 02 20 00 85 C0 74 0C 8B 10 8B C8 FF 92 04 01 00 00"},
    // f_6AD807: initial/wave count = min(+0x394 or +0x398, +0x390, +0x448 - +0x434)
    {scc::VA(0x006AD807, 0x006ADAAB), "55 8B EC 51 51 8B 81 48 04 00 00 2B 81 34 04 00 00", "spawn count (max active - alive)"},
    {scc::VA(0x006AD832, 0x006ADAD6), "8B 81 94 03 00 00", "initial wave field"},
    {scc::VA(0x006AD840, 0x006ADAE4), "8B 89 90 03 00 00", "total pool field"},
    // Hunter start: solo ratios on +0x394/+0x398/+0x39C/+0x390, solo detection size from +0x4DC
    {scc::VA(0x006B0691, 0x006B0935), "F3 0F 2A 86 94 03 00 00", "Hunter start initial ratio"},
    {scc::VA(0x006B0757, 0x006B09FB), "F3 0F 2C 86 DC 04 00 00 89 86 20 04 00 00", "Hunter solo detection reinforcement"},
    {scc::VA(0x006B067A, 0x006B091E), "E8 E4 25 0E 00 8B 10 8B C8 FF 92 1C 01 00 00", "Hunter start: GetEngine()->IsSolo()",
     "E8 A9 25 0E 00 8B 10 8B C8 FF 92 1C 01 00 00"},
    {FN_GetEngine, "83 3D 78 21 3A 01 00 75 09", "GetEngine", "83 3D 38 32 3A 01 00 75 09"},
    // MultiBB start saves the pool at +0x4E4, its reset puts it back
    {scc::VA(0x006B09B0, 0x006B0C54), "8B 81 90 03 00 00 89 81 E4 04 00 00", "MultiBB start saves +0x390"},
    {scc::VA(0x006B09DE, 0x006B0C82), "8B 87 E4 04 00 00", "MultiBB reset restores +0x390"},
    // spawner tick: start (+0x4A0) runs while the state byte +0x388 is 0
    {scc::VA(0x006AF935, 0x006AFBD9), "0F B6 86 88 03 00 00", "spawner state +0x388"},
    {scc::VA(0x006AF985, 0x006AFC29), "8B 06 FF 90 A0 04 00 00", "state 0 calls start"},
    // the two actor init loops (vtable +0x168): LoadMap, checkpoint load
    {scc::VA(0x007A1388, 0x007A18B0), "8B 01 FF 90 68 01 00 00", "LoadMap actor init"},
    {scc::VA(0x0079FF7D, 0x007A04A5), "8B 06 8B CE FF 90 68 01 00 00", "checkpoint load actor init"},
    // spawn group quota checks: live +0x3E4 against max +0x3AC / min +0x3A8
    {scc::VA(0x006A20AF, 0x006A2345), "33 C0 39 81 8C 03 00 00 74 0E 8B 91 E4 03 00 00 3B 91 AC 03 00 00 7C 03", "group below max"},
    {scc::VA(0x006A20CB, 0x006A2361), "33 C0 39 81 8C 03 00 00 74 0E 8B 91 E4 03 00 00 3B 91 A8 03 00 00 7C 03", "group below min"},
};
const char* SigHex(const Sig& s) { return s.ubi && scc::GameBuild() == scc::BUILD_UBI2015 ? s.ubi : s.hex; }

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
    if (!vt) return "?";
    if (vt == VT_CoopSpawner) return "Coop";
    if (vt == VT_FaceoffSpawner) return "FaceOff";
    if (vt == VT_HunterSpawner) return "Hunter";
    if (vt == VT_MultiBBHunterSpawner) return "MultiBBHunter";
    if (vt == VT_RussianSpySpawner) return "RussianSpy";
    return "?";
}

// Init runs from LoadMap's actor loop (a new map: the fields hold the map's values) and again from the
// checkpoint load's actor loop on the same spawner objects, whose fields then come back as they were when
// the checkpoint was saved: what this plugin wrote, then changed by the spawner's start (Hunter solo
// ratios) and by play (the pool counts down). A re-init must never take those as the map's values, or
// every reload scales again (10 -> 20 -> 40 -> 80 enemies) and refills the pool.
const DWORD RET_LoadMapInit = scc::VA(0x007A1390, 0x007A18B8);     // after LoadMap's call [vtable+0x168]
const DWORD RET_CheckpointInit = scc::VA(0x0079FF87, 0x007A04AF);  // after the checkpoint load's call [vtable+0x168]
constexpr DWORD SP_State = 0x388;                 // byte: 0 = not started (the tick then calls start +0x4A0)
constexpr DWORD SP_SavedTotal = 0x4E4;            // MultiBB: +0x390 saved at start, put back by its reset

struct Vals {
    int total, init, wave, kills, maxA, det;
    float solo;
};

Vals ReadVals(BYTE* sp, bool hunterClass) {
    return Vals{I32(sp, SP_Total),     I32(sp, SP_Initial),    I32(sp, SP_Wave),
                I32(sp, SP_Kills),     I32(sp, SP_MaxActive),  I32(sp, SP_DetectReinf),
                hunterClass ? F32(sp, SP_SoloDetectReinf) : 0.0f};
}

struct Seen {
    BYTE* sp;
    BYTE* level;  // GetLevelInfo() at the first init
    DWORD gen;    // scc::LevelGen() at the first init
    Vals orig;    // the map's values
    DWORD flags0;
    Vals w;       // what the last init left in the fields (before start)
};
constexpr int kMaxSeen = 256;
Seen g_seen[kMaxSeen];
int g_nSeen = 0;

Seen* FindSeen(BYTE* sp, BYTE* level) {
    for (int i = 0; i < g_nSeen; ++i)
        if (g_seen[i].sp == sp && g_seen[i].level == level) return &g_seen[i];
    return nullptr;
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
DWORD g_tableGen = 0;
BYTE* g_tableLevel = nullptr;
bool g_tableUsed = false;

// Both tables are keyed by heap addresses: a spawner or group of a new map can sit where an old one was
// (and the two co-op PCs have different heaps). The first LoadMap init of a map load drops them all.
// scc::LevelGen() is bumped after LoadMap's init loop, so all inits of one map load see the same value.
void ForgetOldLevel(BYTE* level, DWORD gen) {
    if (g_tableUsed && gen == g_tableGen && level == g_tableLevel) return;
    if (g_nSeen || g_nGroups) Log("New level (%p): forgetting %d spawners and %d groups of the last one", level, g_nSeen, g_nGroups);
    g_tableUsed = true;
    g_tableGen = gen;
    g_tableLevel = level;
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
            // set up before in this level (a group listed twice, or a checkpoint reload): from the originals
            curMin = gs->min0;
            curMax = gs->max0;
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

// A re-init field: cur is what the checkpoint brought back, w what the last init wrote, n the new target.
// Same target: left as it is (vanilla keeps the checkpoint's value). Otherwise the change is applied to
// what start and play made of w (solo ratios, the pool counted down).
int Rescale(int cur, int w, int n, int minV) {
    if (n == w) return cur;
    if (cur == w || n < 0 || w <= 0 || cur < 0) return n;
    int r = (int)floor(cur * (double)n / w + 0.5);
    return r < minV ? minV : r;
}

bool SameVals(const Vals& a, const Vals& b) {
    return a.total == b.total && a.init == b.init && a.wave == b.wave && a.kills == b.kills && a.maxA == b.maxA &&
           a.det == b.det && a.solo == b.solo;
}

bool IsSolo() {
    BYTE* eng = reinterpret_cast<BYTE* (__cdecl*)()>(FN_GetEngine)();
    if (!eng) return false;
    using Fn = int(__fastcall*)(BYTE*, void*);
    return reinterpret_cast<Fn>((*reinterpret_cast<DWORD**>(eng))[SLOT_IsSolo / 4])(eng, nullptr) != 0;
}

void OnInit(BYTE* sp, DWORD ret) {
    // The hook is installed either way, so a reload can switch [General] / mode Enabled.
    BYTE* level = reinterpret_cast<BYTE* (__cdecl*)()>(FN_GetLevelInfo)();
    DWORD gen = scc::LevelGen();
    bool mapLoad = ret == RET_LoadMapInit;
    if (mapLoad) ForgetOldLevel(level, gen);
    DWORD vt = *reinterpret_cast<DWORD*>(sp);
    bool hunterClass = vt == VT_HunterSpawner || vt == VT_MultiBBHunterSpawner;

    Seen* seen = FindSeen(sp, level);
    // Not a checkpoint reload (an unknown caller): only trust an entry of this map load.
    if (seen && (mapLoad || (ret != RET_CheckpointInit && gen - seen->gen > 1))) {
        *seen = g_seen[--g_nSeen];
        seen = nullptr;
    }
    bool reinit = seen != nullptr;
    DWORD flags = *reinterpret_cast<DWORD*>(sp + SP_Flags);
    if (!reinit) {
        if (g_nSeen == kMaxSeen) g_nSeen = 0;  // very long session: start over
        seen = &g_seen[g_nSeen++];
        Vals v = ReadVals(sp, hunterClass);
        *seen = Seen{sp, level, gen, v, flags, v};
    }
    const Vals& o = seen->orig;

    int mode = CurrentMode();
    // Spawners of other modes are initialised too; only touch the ones the mode uses.
    bool fits = ((mode == 1 || mode == 5) && hunterClass) || (mode == 4 && vt == VT_FaceoffSpawner) ||
                (mode == 2 && (vt == VT_CoopSpawner || vt == VT_RussianSpySpawner));
    const ModeCfg* c = (g_enabled && fits && g_mode[mode].enabled) ? &g_mode[mode] : nullptr;

    Vals n = o;
    bool capsOff = false;
    if (c) {
        n.init = Apply(c->initial, o.init, 0);
        if (c->total.kind == V_UNLIMITED) n.total = -1;
        else if (o.total >= 0 || c->total.kind == V_SET) n.total = Apply(c->total, o.total, 0);
        n.wave = Apply(c->wave, o.wave, 1);
        n.kills = Apply(c->kills, o.kills, 1);
        n.det = Apply(c->detect, o.det, 0);
        if (c->maxActive.kind == V_AUTO) {
            // enough room for the whole initial wave, and never below vanilla
            if (n.init > n.maxA) n.maxA = n.init;
        } else {
            n.maxA = Apply(c->maxActive, o.maxA, 1);
        }
        if (hunterClass && c->detectSolo.kind != V_KEEP && c->detectSolo.kind != V_AUTO && c->detectSolo.kind != V_UNLIMITED)
            n.solo = (float)Apply(c->detectSolo, (int)o.solo, 0);
        capsOff = c->ignoreGroupCaps != 0;
    }
    if (!reinit && !c) return;  // the map's values stay; recorded for a later re-init

    bool wasOn = !SameVals(seen->w, o) || (flags & FLAG_GroupCaps) != (seen->flags0 & FLAG_GroupCaps);
    if (!c && !wasOn) return;  // nothing of this plugin's left in the spawner
    Vals cur = ReadVals(sp, hunterClass);
    if (!reinit) {
        I32(sp, SP_Initial) = n.init;
        I32(sp, SP_Total) = n.total;
        I32(sp, SP_Wave) = n.wave;
        I32(sp, SP_Kills) = n.kills;
        I32(sp, SP_DetectReinf) = n.det;
        I32(sp, SP_MaxActive) = n.maxA;
    } else {
        const Vals& w = seen->w;
        bool started = sp[SP_State] != 0;
        I32(sp, SP_Initial) = Rescale(cur.init, w.init, n.init, 0);
        I32(sp, SP_Total) = Rescale(cur.total, w.total, n.total, 0);
        I32(sp, SP_Wave) = Rescale(cur.wave, w.wave, n.wave, 1);
        I32(sp, SP_Kills) = Rescale(cur.kills, w.kills, n.kills, 1);
        I32(sp, SP_MaxActive) = Rescale(cur.maxA, w.maxA, n.maxA, 1);
        // Hunter start in solo replaced the detection size with the solo one.
        if (hunterClass && started && IsSolo())
            I32(sp, SP_DetectReinf) = Rescale(cur.det, (int)w.solo, (int)n.solo, 0);
        else
            I32(sp, SP_DetectReinf) = Rescale(cur.det, w.det, n.det, 0);
        // MultiBB reset puts back the pool saved at start: the full pool of the old setting.
        if (vt == VT_MultiBBHunterSpawner && started && w.total != n.total && I32(sp, SP_SavedTotal) == w.total)
            I32(sp, SP_SavedTotal) = n.total;
    }
    if (hunterClass) F32(sp, SP_SoloDetectReinf) = n.solo;
    // Only the group-cap bit: the other flags are live state (enabled, reinforcements sent, finished).
    DWORD cap = capsOff ? 0 : (seen->flags0 & FLAG_GroupCaps);
    *reinterpret_cast<DWORD*>(sp + SP_Flags) = (flags & ~FLAG_GroupCaps) | cap;
    seen->w = n;

    // Spawn groups: with caps on (flag 0x200) the initial wave first fills every group up to its
    // minimum, which is what puts guards in each designed spot (an area's plaza, for example).
    // Scale those quotas with the enemy count instead of switching the caps off.
    double fInit = o.init > 0 ? (double)n.init / o.init : 1.0;
    double fMax = fInit;
    if (o.maxA > 0 && (double)n.maxA / o.maxA > fMax) fMax = (double)n.maxA / o.maxA;
    if (o.total > 0 && n.total > 0 && (double)n.total / o.total > fMax) fMax = (double)n.total / o.total;
    int groups = 0;
    if (c && c->scaleGroups && !capsOff && (seen->flags0 & FLAG_GroupCaps) && fMax > 1.0) {
        groups += ScaleGroups(sp + SP_InitGroups, level, fInit, fMax);
        groups += ScaleGroups(sp + SP_ReinfGroups, level, fInit, fMax);
    } else {
        RestoreGroups(sp + SP_InitGroups, level);
        RestoreGroups(sp + SP_ReinfGroups, level);
    }

    if (!c) {
        Log("%s spawner %p re-initialised while off: the map's values back (initial %d, total %d -> %d)", ClassName(vt),
            sp, o.init, cur.total, I32(sp, SP_Total));
        return;
    }
    Log("%s spawner %p (BB%d, %s%s): initial %d->%d, total %d->%d (now %d), max active %d->%d, wave %d->%d, "
        "kills %d->%d, detection %d->%d, solo detection %.0f->%.0f, group caps %s, %d groups scaled (min x%.2f, max x%.2f)",
        ClassName(vt), sp, I32(sp, SP_BlackBox), ModeName(mode), reinit ? ", checkpoint re-init" : "", o.init, n.init,
        o.total, n.total, I32(sp, SP_Total), o.maxA, n.maxA, o.wave, n.wave, o.kills, n.kills, o.det, n.det, o.solo,
        n.solo, (seen->flags0 & FLAG_GroupCaps) ? (capsOff ? "on->off" : "on") : "off", groups, fInit, fMax);
}

using InitFn = void(__fastcall*)(BYTE* sp, void* edx);
InitFn g_origInit;

void __fastcall Hook_Init(BYTE* sp, void* edx) {
    DWORD ret = reinterpret_cast<DWORD>(_ReturnAddress());
    g_origInit(sp, edx);
    __try {
        OnInit(sp, ret);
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

// scc::InstallLevelGen() only knows the retail LoadMap call (0x7A186A -> 0x795364). The Ubisoft Connect
// LoadMap makes the same call at 0x7A1D92 (-> 0x7955A6, thiscall(engine, float), ret 4). Same shared
// counter, flag and stub, so whichever mod comes first hooks the site once.
bool InstallLevelGenAnyBuild() {
    if (scc::GameBuild() != scc::BUILD_UBI2015) return scc::InstallLevelGen();
    scc::LevelShared* s = scc::LevelBlock();
    if (!s) return false;
    if (s->hooked) return true;
    scc::PatchLock lock;
    if (s->hooked) return true;
    if (!CheckBytes(0x007955A6, "83 3D ?? ?? ?? ?? 00 75 25 F3 0F 10 44 24 04")) return false;
    int r = scc::ChainCall5(0x007A1D92, 0x007955A6, reinterpret_cast<void*>(&scc::LevelLoadStub), &scc::g_levelNext);
    if (r > 0) s->hooked = 1;
    return r > 0;
}

void Install() {
    const int build = scc::GameBuild();
    Log("Game build: %s", scc::BuildName(build));
    if (build == scc::BUILD_UNKNOWN) {
        Log("Conviction_game.exe is not retail 1.04 or Ubisoft Connect 2015; disabled");
        return;
    }
    if (GetModuleHandleA(nullptr) != reinterpret_cast<HMODULE>(0x400000)) {
        Log("Unexpected image base; disabled");
        return;
    }
    bool ok = true;
    for (const Sig& s : kSigs) {
        // the init entry may already carry another mod's jmp
        if (s.va == FN_SpawnerInit && *reinterpret_cast<BYTE*>(s.va) == 0xE9) continue;
        if (!CheckBytes(s.va, SigHex(s))) {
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
    if (!InstallLevelGenAnyBuild()) Log("Map load counter not available: a spawner's table entry is trusted by call site only");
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
