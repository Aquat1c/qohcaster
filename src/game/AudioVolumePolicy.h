#pragma once

#include <cstdint>

namespace qgame {

struct StoredAudioVolumes {
    bool hasBgm = false;
    bool hasSe = false;
    bool hasLastCasterBgm = false;
    bool hasLastCasterSe = false;
    uint8_t bgm = 100u;
    uint8_t se = 100u;
    uint8_t lastCasterBgm = 100u;
    uint8_t lastCasterSe = 100u;
};

struct ResolvedAudioVolumes {
    uint8_t bgm = 100u;
    uint8_t se = 100u;
    bool updateStore = false;
    uint8_t nextLastCasterBgm = 100u;
    uint8_t nextLastCasterSe = 100u;
};

constexpr uint8_t clampAudioVolume(int value) {
    if (value < 0) return 0u;
    if (value > 100) return 100u;
    return static_cast<uint8_t>(value);
}

constexpr bool isBgmBaseBufferSlot(int slot) {
    return slot == 0 || slot == 1;
}

constexpr uint8_t baseBufferVolume(int slot, uint8_t bgmVolume,
                                   uint8_t seVolume) {
    return isBgmBaseBufferSlot(slot) ? bgmVolume : seVolume;
}

constexpr ResolvedAudioVolumes resolveLaunchAudioVolumes(
    bool haveIpc,
    uint8_t ipcBgm,
    uint8_t ipcSe,
    const StoredAudioVolumes& stored) {
    const uint8_t cBgm = clampAudioVolume(ipcBgm);
    const uint8_t cSe = clampAudioVolume(ipcSe);
    const uint8_t sBgm = clampAudioVolume(stored.bgm);
    const uint8_t sSe = clampAudioVolume(stored.se);
    const uint8_t lcBgm = clampAudioVolume(stored.lastCasterBgm);
    const uint8_t lcSe = clampAudioVolume(stored.lastCasterSe);

    ResolvedAudioVolumes out{};
    if (!haveIpc) {
        out.bgm = stored.hasBgm ? sBgm : 100u;
        out.se = stored.hasSe ? sSe : 100u;
        out.updateStore = false;
        out.nextLastCasterBgm = lcBgm;
        out.nextLastCasterSe = lcSe;
        return out;
    }

    if (stored.hasBgm && stored.hasLastCasterBgm && cBgm == lcBgm) {
        out.bgm = sBgm;
    } else {
        out.bgm = cBgm;
        if (stored.hasBgm) out.updateStore = true;
    }

    if (stored.hasSe && stored.hasLastCasterSe && cSe == lcSe) {
        out.se = sSe;
    } else {
        out.se = cSe;
        if (stored.hasSe) out.updateStore = true;
    }

    out.nextLastCasterBgm = cBgm;
    out.nextLastCasterSe = cSe;
    return out;
}

}
