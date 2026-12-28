#include "EosRelay.h"

#include "MonotonicTime.h"
#include "../Log.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

#ifdef QOH99_WITH_EOS
#include <mmsystem.h>
#include <eos_connect.h>
#include <eos_init.h>
#include <eos_lobby.h>
#include <eos_logging.h>
#include <eos_p2p.h>
#include <eos_sdk.h>
#endif

namespace qnet::eos {

namespace {

std::string envValue(const char* name) {
    char buf[256] = {};
    const DWORD n = GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf)));
    if (n == 0 || n >= sizeof(buf)) return {};
    return std::string(buf, n);
}

bool envFlagSet(const char* name) {
    const std::string v = envValue(name);
    return !v.empty() && v != "0";
}

std::string toLowerAscii(std::string s) {
    for (char& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return s;
}

}

std::string lobbyIdOverride() {
    const std::string v = envValue("QOH99_EOS_LOBBY_OVERRIDE");
    if (!v.empty() && isValidLobbyId(v)) return v;
    return {};
}

std::string effectiveLobbyId(const Endpoint& advertised) {
    const std::string ov = lobbyIdOverride();
    if (!ov.empty()) return ov;
    return lobbyIdForAdvertisedEndpoint(advertised);
}

std::string spectatorLobbyIdOverride() {
    const std::string v = envValue("QOH99_EOS_SPEC_LOBBY_OVERRIDE");
    if (!v.empty() && isValidLobbyId(v)) return v;
    return {};
}

std::string effectiveSpectatorLobbyId(const Endpoint& advertised) {
    const std::string ov = spectatorLobbyIdOverride();
    if (!ov.empty()) return ov;
    return spectatorLobbyIdForAdvertisedEndpoint(advertised);
}

#ifndef QOH99_WITH_EOS

struct EosSessionState {};
struct EosHostDoor::Impl {};
struct EosSpectatorDoor::Impl {};

bool isAvailable() { return false; }

EosControlLink::EosControlLink(std::shared_ptr<EosSessionState> state)
    : _state(std::move(state)) {}
EosControlLink::~EosControlLink() = default;
bool EosControlLink::sendMsg(uint8_t, const void*, size_t) { return false; }
ControlLink::Rs EosControlLink::recvMsgEx(Received&, int) { return Rs::Closed; }
bool EosControlLink::isOpen() const { return false; }
int EosControlLink::lastError() const { return 0; }
void EosControlLink::close() {}
void EosControlLink::closeGraceful(int) {}
bool EosControlLink::flush(int) { return false; }

EosSession::EosSession(std::shared_ptr<EosSessionState> state)
    : _state(std::move(state)), _control(_state) {}
EosSession::~EosSession() = default;
bool EosSession::beginNewControlExchange() { return false; }
UdpSock& EosSession::gameSocket() {
    static UdpSock dummy;
    return dummy;
}
Endpoint EosSession::bridgeEndpoint() const { return {}; }
const char* EosSession::connectionTypeName() const { return "unavailable"; }
std::string EosSession::lobbyId() const { return {}; }
void EosSession::close() {}

EosSpectatorVisitor::EosSpectatorVisitor(std::shared_ptr<EosSessionState> state)
    : _state(std::move(state)), _control(_state) {}
std::string EosSpectatorVisitor::peerLabel() const { return "eos:unavailable"; }

EosHostDoor::EosHostDoor() = default;
EosHostDoor::~EosHostDoor() = default;
bool EosHostDoor::open(const std::string&, std::string& error) {
    error = "EOS P2P relay is not enabled in this build";
    return false;
}
bool EosHostDoor::isOpen() const { return false; }
bool EosHostDoor::isReady() const { return false; }
bool EosHostDoor::hasFailed() const { return false; }
std::string EosHostDoor::failureReason() const { return {}; }
bool EosHostDoor::hasPending() const { return false; }
std::unique_ptr<EosSession> EosHostDoor::acceptOne() { return nullptr; }
void EosHostDoor::close() {}

EosSpectatorDoor::EosSpectatorDoor() = default;
EosSpectatorDoor::~EosSpectatorDoor() = default;
bool EosSpectatorDoor::open(const std::string&, std::string& error) {
    error = "EOS P2P relay is not enabled in this build";
    return false;
}
void EosSpectatorDoor::setSidecarTargetPort(uint16_t) {}
bool EosSpectatorDoor::isOpen() const { return false; }
bool EosSpectatorDoor::isReady() const { return false; }
bool EosSpectatorDoor::hasFailed() const { return false; }
std::string EosSpectatorDoor::failureReason() const { return {}; }
std::unique_ptr<EosSpectatorVisitor> EosSpectatorDoor::acceptControlTurn() { return nullptr; }
void EosSpectatorDoor::close() {}

std::unique_ptr<EosSession> joinLobby(
    const std::string&, int, const std::function<bool()>&, std::string& error) {
    error = "EOS P2P relay is not enabled in this build";
    return nullptr;
}

std::unique_ptr<EosSession> joinSpectatorLobby(
    const std::string&, int, const std::function<bool()>&, std::string& error) {
    error = "EOS P2P relay is not enabled in this build";
    return nullptr;
}

#else

namespace {

constexpr const char* kPlayerSocketName = "qoh99";
constexpr const char* kSpectatorSocketName = "qoh99-spec";
constexpr uint8_t kChannelControl = 0;
constexpr uint8_t kChannelUdpData = 1;
constexpr uint8_t kChannelWake = 2;
constexpr uint8_t kWakeConnect = 0x01;
constexpr uint8_t kWakeNewControlTurn = 0x02;
constexpr size_t kMaxSpectatorPeers = 16;
constexpr int kMaxLobbyCreateRetries = 2;

std::string productUserIdToString(EOS_ProductUserId id) {
    if (!id) return "null";
    char buf[EOS_PRODUCTUSERID_MAX_LENGTH + 1] = {};
    int32_t len = static_cast<int32_t>(sizeof(buf));
    if (EOS_ProductUserId_ToString(id, buf, &len) == EOS_EResult::EOS_Success)
        return std::string(buf);
    return "invalid";
}

const char* networkTypeName(int t) {
    switch (t) {
    case static_cast<int>(EOS_ENetworkConnectionType::EOS_NCT_DirectConnection):  return "direct";
    case static_cast<int>(EOS_ENetworkConnectionType::EOS_NCT_RelayedConnection): return "relayed";
    default: return "unknown";
    }
}

const char* natTypeName(EOS_ENATType t) {
    switch (t) {
    case EOS_ENATType::EOS_NAT_Open:     return "Open";
    case EOS_ENATType::EOS_NAT_Moderate: return "Moderate";
    case EOS_ENATType::EOS_NAT_Strict:   return "Strict";
    default:                             return "Unknown";
    }
}

const char* relayControlName(EOS_ERelayControl rc) {
    switch (rc) {
    case EOS_ERelayControl::EOS_RC_NoRelays:    return "NoRelays";
    case EOS_ERelayControl::EOS_RC_AllowRelays: return "AllowRelays";
    case EOS_ERelayControl::EOS_RC_ForceRelays: return "ForceRelays";
    default:                                    return "Unknown";
    }
}

const char* logLevelName(EOS_ELogLevel lvl) {
    switch (lvl) {
    case EOS_ELogLevel::EOS_LOG_Off:         return "Off";
    case EOS_ELogLevel::EOS_LOG_Fatal:       return "Fatal";
    case EOS_ELogLevel::EOS_LOG_Error:       return "Error";
    case EOS_ELogLevel::EOS_LOG_Warning:     return "Warn";
    case EOS_ELogLevel::EOS_LOG_Info:        return "Info";
    case EOS_ELogLevel::EOS_LOG_Verbose:     return "Verbose";
    case EOS_ELogLevel::EOS_LOG_VeryVerbose: return "VeryVerbose";
    default:                                 return "?";
    }
}

const char* closedReasonName(EOS_EConnectionClosedReason reason) {
    switch (reason) {
    case EOS_EConnectionClosedReason::EOS_CCR_Unknown:           return "Unknown";
    case EOS_EConnectionClosedReason::EOS_CCR_ClosedByLocalUser: return "ClosedByLocalUser";
    case EOS_EConnectionClosedReason::EOS_CCR_ClosedByPeer:      return "ClosedByPeer";
    case EOS_EConnectionClosedReason::EOS_CCR_TimedOut:          return "TimedOut";
    case EOS_EConnectionClosedReason::EOS_CCR_TooManyConnections:return "TooManyConnections";
    case EOS_EConnectionClosedReason::EOS_CCR_InvalidMessage:    return "InvalidMessage";
    case EOS_EConnectionClosedReason::EOS_CCR_InvalidData:       return "InvalidData";
    case EOS_EConnectionClosedReason::EOS_CCR_ConnectionFailed:  return "ConnectionFailed";
    case EOS_EConnectionClosedReason::EOS_CCR_ConnectionClosed:  return "ConnectionClosed";
    case EOS_EConnectionClosedReason::EOS_CCR_NegotiationFailed: return "NegotiationFailed";
    case EOS_EConnectionClosedReason::EOS_CCR_UnexpectedError:   return "UnexpectedError";
    case EOS_EConnectionClosedReason::EOS_CCR_ConnectionIgnored: return "ConnectionIgnored";
    default:                                                     return "Other";
    }
}

const char* lobbyMemberStatusName(EOS_ELobbyMemberStatus st) {
    switch (st) {
    case EOS_ELobbyMemberStatus::EOS_LMS_JOINED:       return "JOINED";
    case EOS_ELobbyMemberStatus::EOS_LMS_LEFT:         return "LEFT";
    case EOS_ELobbyMemberStatus::EOS_LMS_DISCONNECTED: return "DISCONNECTED";
    case EOS_ELobbyMemberStatus::EOS_LMS_KICKED:       return "KICKED";
    case EOS_ELobbyMemberStatus::EOS_LMS_PROMOTED:     return "PROMOTED";
    case EOS_ELobbyMemberStatus::EOS_LMS_CLOSED:       return "CLOSED";
    default:                                           return "OTHER";
    }
}

EOS_ELogLevel parseConfiguredLogLevel() {
    const std::string v = toLowerAscii(envValue("QOH99_EOS_LOG_LEVEL"));
    if (v == "warning" || v == "warn") return EOS_ELogLevel::EOS_LOG_Warning;
    if (v == "info") return EOS_ELogLevel::EOS_LOG_Info;
    if (v == "veryverbose" || v == "trace") return EOS_ELogLevel::EOS_LOG_VeryVerbose;
    return EOS_ELogLevel::EOS_LOG_Verbose;
}

std::string cacheDirUtf8() {
    wchar_t temp[MAX_PATH] = {};
    const DWORD n = GetTempPathW(MAX_PATH, temp);
    std::wstring dir = (n > 0 && n < MAX_PATH) ? std::wstring(temp, n) : L".\\";
    dir += L"qoh99caster_eos";
    CreateDirectoryW(dir.c_str(), nullptr);
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, dir.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, dir.c_str(), -1, out.data(), needed, nullptr, nullptr);
    return out;
}

EOS_P2P_SocketId makeSocketId(const char* name) {
    EOS_P2P_SocketId sid{};
    sid.ApiVersion = EOS_P2P_SOCKETID_API_LATEST;
    std::strncpy(sid.SocketName, name, EOS_P2P_SOCKETID_SOCKETNAME_SIZE - 1);
    return sid;
}

bool sameSocket(const EOS_P2P_SocketId* sid, const char* name) {
    return sid != nullptr && std::strcmp(sid->SocketName, name) == 0;
}

bool isSpectatorSocket(const EOS_P2P_SocketId* sid) {
    return sameSocket(sid, kSpectatorSocketName);
}

bool isPlayerSocket(const EOS_P2P_SocketId* sid) {
    return sameSocket(sid, kPlayerSocketName);
}

void EOS_CALL onEosLogMessage(const EOS_LogMessage* msg) {
    if (!msg || !msg->Message) return;
    QLOG("[eos.sdk] [%s][%s] %s",
         msg->Category ? msg->Category : "?",
         logLevelName(msg->Level),
         msg->Message);
}

bool probeEosDll() {
    wchar_t exePath[MAX_PATH] = {};
    const DWORD n = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring dir(exePath, n);
        const size_t slash = dir.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            const std::wstring localDll =
                dir.substr(0, slash + 1) + L"EOSSDK-Win32-Shipping.dll";
            if (GetFileAttributesW(localDll.c_str()) != INVALID_FILE_ATTRIBUTES) {
                // resolve side-by-side vcruntime140/msvcp140 next to EOSSDK before system dirs
                HMODULE mod = LoadLibraryExW(
                    localDll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
                if (mod != nullptr) {
                    QLOG("[eos] loaded EOSSDK-Win32-Shipping.dll from executable directory");
                    return true;
                }
                QLOG("[eos] runtime unavailable: LoadLibrary failed for exe-dir DLL err=%lu",
                     static_cast<unsigned long>(GetLastError()));
                return false;
            }
        }
    }
    HMODULE mod = LoadLibraryW(L"EOSSDK-Win32-Shipping.dll");
    if (mod != nullptr) {
        QLOG("[eos] loaded EOSSDK-Win32-Shipping.dll from search path");
        return true;
    }
    QLOG("[eos] runtime unavailable: EOSSDK-Win32-Shipping.dll not found err=%lu",
         static_cast<unsigned long>(GetLastError()));
    return false;
}

}

struct EosSessionState {
    std::mutex mu;
    std::condition_variable cv;

    EOS_ProductUserId remoteUserId = nullptr;
    std::string remotePuidText;
    std::string lobbyId;
    std::string socketName;
    bool isHost = false;
    bool isSpectator = false;
    bool keepAliveOnControlClose = false;
    uint64_t createdAtUs = 0;

    std::atomic<bool> open{ true };
    std::atomic<bool> controlOpen{ true };
    std::atomic<bool> closeRequested{ false };
    std::atomic<bool> peerClosed{ false };
    std::atomic<bool> established{ false };
    std::atomic<bool> lobbyLeftOrClosed{ false };
    std::atomic<int> connectionType{ static_cast<int>(EOS_ENetworkConnectionType::EOS_NCT_NoConnection) };
    std::atomic<int> lastErr{ 0 };

    std::deque<std::vector<uint8_t>> txChunks;
    std::deque<uint8_t> txWakeBytes;
    std::deque<TcpConn::Received> rxMsgs;
    ControlStreamDecoder decoder;

    UdpSock gameSock;
    UdpSock bridgeSock;
    Endpoint gameEndpoint{};
    Endpoint bridgeEndpoint{};

    std::atomic<uint64_t> ctrlTxChunks{ 0 };
    std::atomic<uint64_t> ctrlRxMsgs{ 0 };
    std::atomic<uint64_t> udpTxPkts{ 0 };
    std::atomic<uint64_t> udpTxBytes{ 0 };
    std::atomic<uint64_t> udpRxPkts{ 0 };
    std::atomic<uint64_t> udpRxBytes{ 0 };
    std::atomic<uint64_t> udpDrops{ 0 };
    std::atomic<bool> dropLogged{ false };
    bool summaryLogged = false;

    void markClosed() {
        open.store(false, std::memory_order_release);
        controlOpen.store(false, std::memory_order_release);
        peerClosed.store(true, std::memory_order_release);
        cv.notify_all();
    }

    void requestClose() {
        open.store(false, std::memory_order_release);
        controlOpen.store(false, std::memory_order_release);
        closeRequested.store(true, std::memory_order_release);
        cv.notify_all();
    }

    void logSummary() {
        if (summaryLogged) return;
        summaryLogged = true;
        const unsigned long long ageMs = createdAtUs != 0
            ? static_cast<unsigned long long>((qnet::nowUs() - createdAtUs) / 1000ull)
            : 0ull;
        QLOG("[eos] session closed role=%s kind=%s socket=%s lobby=%s remote=%s "
             "type=%s ageMs=%llu ctrlTxChunks=%llu ctrlRxMsgs=%llu "
             "udpTxPkts=%llu udpTxBytes=%llu udpRxPkts=%llu udpRxBytes=%llu udpDrops=%llu",
             isHost ? "host" : "joiner",
             isSpectator ? "spectator" : "player",
             socketName.c_str(),
             lobbyId.c_str(),
             remotePuidText.c_str(),
             networkTypeName(connectionType.load(std::memory_order_relaxed)),
             ageMs,
             static_cast<unsigned long long>(ctrlTxChunks.load()),
             static_cast<unsigned long long>(ctrlRxMsgs.load()),
             static_cast<unsigned long long>(udpTxPkts.load()),
             static_cast<unsigned long long>(udpTxBytes.load()),
             static_cast<unsigned long long>(udpRxPkts.load()),
             static_cast<unsigned long long>(udpRxBytes.load()),
             static_cast<unsigned long long>(udpDrops.load()));
    }
};

struct EosDoorState {
    std::mutex mu;
    std::string lobbyId;
    std::atomic<bool> open{ false };
    std::atomic<bool> ready{ false };
    std::atomic<bool> failed{ false };
    std::atomic<bool> closeRequested{ false };
    std::string failureReason;
};

struct EosHostDoor::Impl : EosDoorState {
    std::deque<std::shared_ptr<EosSessionState>> accepted;
};

struct EosSpectatorDoor::Impl : EosDoorState {
    std::atomic<uint16_t> sidecarTargetPort{ 0 };
    std::deque<std::shared_ptr<EosSessionState>> pendingControlTurns;
};

namespace {

struct JoinRequest {
    std::string lobbyId;
    bool isSpectator = false;
    int timeoutMs = 25000;
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    bool cancelled = false;
    std::shared_ptr<EosSessionState> session;
    std::string error;
};

struct PendingPeer {
    EOS_ProductUserId remoteUserId = nullptr;
    std::string remotePuidText;
    bool isSpectator = false;
    uint64_t acceptedAtUs = 0;
    bool established = false;
    int connectionType = static_cast<int>(EOS_ENetworkConnectionType::EOS_NCT_NoConnection);
};

class EosWorker {
public:
    static EosWorker& instance() {
        static EosWorker worker;
        return worker;
    }

    void start() {
        std::lock_guard<std::mutex> lock(_mu);
        if (_started) return;
        _started = true;
        _stopping.store(false);
        _thread = std::thread([this]() { run(); });
        std::atexit(&EosWorker::atExitShutdown);
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lock(_mu);
            if (!_started) return;
            _stopping.store(true);
            _wakeCv.notify_all();
        }
        if (_thread.joinable()) _thread.join();
        std::lock_guard<std::mutex> lock(_mu);
        _started = false;
    }

    void setHostDoor(std::shared_ptr<EosHostDoor::Impl> door) {
        start();
        {
            std::lock_guard<std::mutex> lock(_mu);
            _pendingHostDoor = std::move(door);
            _hostDoorChanged = true;
        }
        _wakeCv.notify_all();
    }

    void clearHostDoor(const std::shared_ptr<EosHostDoor::Impl>& door) {
        if (!_started) return;
        {
            std::lock_guard<std::mutex> lock(_mu);
            if (_pendingHostDoor == door) {
                _pendingHostDoor.reset();
                _hostDoorChanged = true;
            }
            if (door) door->closeRequested.store(true);
        }
        _wakeCv.notify_all();
    }

    void setSpecDoor(std::shared_ptr<EosSpectatorDoor::Impl> door) {
        start();
        {
            std::lock_guard<std::mutex> lock(_mu);
            _pendingSpecDoor = std::move(door);
            _specDoorChanged = true;
        }
        _wakeCv.notify_all();
    }

    void clearSpecDoor(const std::shared_ptr<EosSpectatorDoor::Impl>& door) {
        if (!_started) return;
        {
            std::lock_guard<std::mutex> lock(_mu);
            if (_pendingSpecDoor == door) {
                _pendingSpecDoor.reset();
                _specDoorChanged = true;
            }
            if (door) door->closeRequested.store(true);
        }
        _wakeCv.notify_all();
    }

    void enqueueJoin(std::shared_ptr<JoinRequest> req) {
        start();
        {
            std::lock_guard<std::mutex> lock(_mu);
            _pendingJoins.push_back(std::move(req));
        }
        _wakeCv.notify_all();
    }

    void wake() {
        _wakeCv.notify_all();
    }

private:
    enum class InitState { Uninit, LoggingIn, Ready, Failed };

    struct LobbySlot {
        const char* kind = "player";
        std::shared_ptr<EosDoorState> door;
        std::string lobbyId;
        bool created = false;
        bool createPending = false;
        int retryCount = 0;
        uint64_t retryAfterUs = 0;
        uint64_t createStartedUs = 0;
    };

    struct ReclaimCtx {
        EosWorker* worker = nullptr;
        LobbySlot* slot = nullptr;
        std::string lobbyId;
        int retryCount = 0;
    };

    static void atExitShutdown() {
        instance().shutdown();
    }

    static bool openLoopbackPair(std::shared_ptr<EosSessionState>& st,
                                 std::string& error) {
        if (!st->gameSock.openLoopback(0)) {
            error = "failed to open EOS loopback game socket";
            return false;
        }
        if (!st->bridgeSock.openLoopback(0)) {
            st->gameSock.close();
            error = "failed to open EOS loopback bridge socket";
            return false;
        }
        if (!Endpoint::parse("127.0.0.1", st->gameSock.boundPort(), st->gameEndpoint)
            || !Endpoint::parse("127.0.0.1", st->bridgeSock.boundPort(), st->bridgeEndpoint)) {
            st->gameSock.close();
            st->bridgeSock.close();
            error = "failed to parse EOS loopback endpoints";
            return false;
        }
        return true;
    }

    void logP2PDiagnostics(const char* context) {
        if (!_p2p || !_localUserId) return;
        EOS_ERelayControl rcVal = EOS_ERelayControl::EOS_RC_AllowRelays;
        EOS_P2P_GetRelayControlOptions rcOpts{};
        rcOpts.ApiVersion = EOS_P2P_GETRELAYCONTROL_API_LATEST;
        const EOS_EResult rcErr = EOS_P2P_GetRelayControl(_p2p, &rcOpts, &rcVal);

        EOS_ENATType nat = EOS_ENATType::EOS_NAT_Unknown;
        EOS_P2P_GetNATTypeOptions natOpts{};
        natOpts.ApiVersion = EOS_P2P_GETNATTYPE_API_LATEST;
        const EOS_EResult natErr = EOS_P2P_GetNATType(_p2p, &natOpts, &nat);

        EOS_P2P_PacketQueueInfo qi{};
        EOS_P2P_GetPacketQueueInfoOptions qiOpts{};
        qiOpts.ApiVersion = EOS_P2P_GETPACKETQUEUEINFO_API_LATEST;
        const EOS_EResult qiErr = EOS_P2P_GetPacketQueueInfo(_p2p, &qiOpts, &qi);

        QLOG("[eos] diag context=%s relay=%s(%s) nat=%s(%s) queueRes=%s "
             "inBytes=%llu/%llu outBytes=%llu/%llu sessions=%zu specSessions=%zu "
             "playerLobby=%s(ready=%d) specLobby=%s(ready=%d)",
             context,
             relayControlName(rcVal), EOS_EResult_ToString(rcErr),
             natTypeName(nat), EOS_EResult_ToString(natErr),
             EOS_EResult_ToString(qiErr),
             static_cast<unsigned long long>(qi.IncomingPacketQueueCurrentSizeBytes),
             static_cast<unsigned long long>(qi.IncomingPacketQueueMaxSizeBytes),
             static_cast<unsigned long long>(qi.OutgoingPacketQueueCurrentSizeBytes),
             static_cast<unsigned long long>(qi.OutgoingPacketQueueMaxSizeBytes),
             _sessions.size(), _specSessions.size(),
             _playerSlot.lobbyId.empty() ? "none" : _playerSlot.lobbyId.c_str(),
             _playerSlot.created ? 1 : 0,
             _specSlot.lobbyId.empty() ? "none" : _specSlot.lobbyId.c_str(),
             _specSlot.created ? 1 : 0);
    }

    bool ensurePlatformInitialized() {
        if (_initState == InitState::Ready) return true;
        if (_initState == InitState::Failed) return false;
        if (_initState == InitState::LoggingIn) return false;

        _initState = InitState::LoggingIn;
        _initStartedUs = qnet::nowUs();
        const EOS_ELogLevel sdkLevel = parseConfiguredLogLevel();
        QLOG("[eos] initializing EOS SDK sdkLogLevel=%s (override via QOH99_EOS_LOG_LEVEL)",
             logLevelName(sdkLevel));

        EOS_InitializeOptions initOpts{};
        initOpts.ApiVersion = EOS_INITIALIZE_API_LATEST;
        initOpts.ProductName = "qohcaster";
        initOpts.ProductVersion = "1.2.1";
        const EOS_EResult initRes = EOS_Initialize(&initOpts);
        if (initRes != EOS_EResult::EOS_Success && initRes != EOS_EResult::EOS_AlreadyConfigured) {
            failInit("EOS_Initialize failed: " + std::string(EOS_EResult_ToString(initRes)));
            return false;
        }
        _eosInitialized = true;

        EOS_Logging_SetCallback(&onEosLogMessage);
        EOS_Logging_SetLogLevel(EOS_ELogCategory::EOS_LC_ALL_CATEGORIES, EOS_ELogLevel::EOS_LOG_Warning);
        EOS_Logging_SetLogLevel(EOS_ELogCategory::EOS_LC_P2P, sdkLevel);
        EOS_Logging_SetLogLevel(EOS_ELogCategory::EOS_LC_Lobby, sdkLevel);
        EOS_Logging_SetLogLevel(EOS_ELogCategory::EOS_LC_Connect, sdkLevel);
        if (sdkLevel == EOS_ELogLevel::EOS_LOG_VeryVerbose) {
            EOS_Logging_SetLogLevel(EOS_ELogCategory::EOS_LC_HTTP, EOS_ELogLevel::EOS_LOG_Verbose);
        } else if (sdkLevel == EOS_ELogLevel::EOS_LOG_Verbose) {
            EOS_Logging_SetLogLevel(EOS_ELogCategory::EOS_LC_HTTP, EOS_ELogLevel::EOS_LOG_Info);
        }

        _cacheDir = cacheDirUtf8();
        EOS_Platform_Options platOpts{};
        platOpts.ApiVersion = EOS_PLATFORM_OPTIONS_API_LATEST;
        platOpts.ProductId = QOH99_EOS_PRODUCT_ID;
        platOpts.SandboxId = QOH99_EOS_SANDBOX_ID;
        platOpts.DeploymentId = QOH99_EOS_DEPLOYMENT_ID;
        platOpts.ClientCredentials.ClientId = QOH99_EOS_CLIENT_ID;
        platOpts.ClientCredentials.ClientSecret = QOH99_EOS_CLIENT_SECRET;
        platOpts.bIsServer = EOS_FALSE;
        platOpts.Flags = EOS_PF_DISABLE_OVERLAY | EOS_PF_DISABLE_SOCIAL_OVERLAY;
        platOpts.CacheDirectory = _cacheDir.empty() ? nullptr : _cacheDir.c_str();
        platOpts.TickBudgetInMilliseconds = 0;

        _platform = EOS_Platform_Create(&platOpts);
        if (!_platform) {
            failInit("EOS_Platform_Create returned null");
            return false;
        }
        _connect = EOS_Platform_GetConnectInterface(_platform);
        _lobby = EOS_Platform_GetLobbyInterface(_platform);
        _p2p = EOS_Platform_GetP2PInterface(_platform);
        if (!_connect || !_lobby || !_p2p) {
            failInit("EOS platform interface handle missing");
            return false;
        }

        if (envFlagSet("QOH99_EOS_EPHEMERAL_ID")) {
            QLOG("[eos] QOH99_EOS_EPHEMERAL_ID=1: deleting cached device ID before login");
            EOS_Connect_DeleteDeviceIdOptions delOpts{};
            delOpts.ApiVersion = EOS_CONNECT_DELETEDEVICEID_API_LATEST;
            EOS_Connect_DeleteDeviceId(_connect, &delOpts, this, &onDeleteDeviceId);
        } else {
            beginCreateDeviceId();
        }
        return false;
    }

    void failDoor(const std::shared_ptr<EosDoorState>& door, const std::string& reason) {
        if (!door) return;
        std::lock_guard<std::mutex> lock(door->mu);
        door->failureReason = reason;
        door->failed.store(true);
        door->open.store(false);
        door->ready.store(false);
    }

    void failInit(const std::string& reason) {
        _initState = InitState::Failed;
        _initError = reason;
        const unsigned long long elapsedMs = _initStartedUs != 0
            ? static_cast<unsigned long long>((qnet::nowUs() - _initStartedUs) / 1000ull)
            : 0ull;
        QLOG("[eos] init failed after %llums: %s", elapsedMs, reason.c_str());
        failDoor(_playerSlot.door, reason);
        failDoor(_specSlot.door, reason);
        if (_activeJoin) completeJoinFailure(reason);
        // wake joins queued while init was in flight so joinLobby() never waits forever on init failure
        while (!_queuedJoins.empty()) {
            auto req = std::move(_queuedJoins.front());
            _queuedJoins.pop_front();
            std::lock_guard<std::mutex> lock(req->mu);
            req->error = reason;
            req->done = true;
            req->cv.notify_all();
        }
        std::deque<std::shared_ptr<JoinRequest>> pending;
        {
            std::lock_guard<std::mutex> lock(_mu);
            if (!_pendingJoins.empty()) pending.swap(_pendingJoins);
        }
        for (auto& req : pending) {
            std::lock_guard<std::mutex> lock(req->mu);
            req->error = reason;
            req->done = true;
            req->cv.notify_all();
        }
    }

    static void EOS_CALL onDeleteDeviceId(const EOS_Connect_DeleteDeviceIdCallbackInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        QLOG("[eos] delete device ID result=%s", EOS_EResult_ToString(data->ResultCode));
        self->beginCreateDeviceId();
    }

    void beginCreateDeviceId() {
        EOS_Connect_CreateDeviceIdOptions opts{};
        opts.ApiVersion = EOS_CONNECT_CREATEDEVICEID_API_LATEST;
        opts.DeviceModel = "Windows PC";
        EOS_Connect_CreateDeviceId(_connect, &opts, this, &onCreateDeviceId);
    }

    static void EOS_CALL onCreateDeviceId(const EOS_Connect_CreateDeviceIdCallbackInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        if (data->ResultCode != EOS_EResult::EOS_Success && data->ResultCode != EOS_EResult::EOS_DuplicateNotAllowed) {
            self->failInit("EOS_Connect_CreateDeviceId failed: "
                           + std::string(EOS_EResult_ToString(data->ResultCode)));
            return;
        }
        QLOG("[eos] device ID ready (%s) elapsedMs=%llu",
             EOS_EResult_ToString(data->ResultCode),
             static_cast<unsigned long long>((qnet::nowUs() - self->_initStartedUs) / 1000ull));
        self->beginLogin();
    }

    void beginLogin() {
        _loginStartedUs = qnet::nowUs();
        EOS_Connect_Credentials creds{};
        creds.ApiVersion = EOS_CONNECT_CREDENTIALS_API_LATEST;
        creds.Token = nullptr;
        creds.Type = EOS_EExternalCredentialType::EOS_ECT_DEVICEID_ACCESS_TOKEN;

        EOS_Connect_UserLoginInfo userInfo{};
        userInfo.ApiVersion = EOS_CONNECT_USERLOGININFO_API_LATEST;
        userInfo.DisplayName = "qoh99";

        EOS_Connect_LoginOptions opts{};
        opts.ApiVersion = EOS_CONNECT_LOGIN_API_LATEST;
        opts.Credentials = &creds;
        opts.UserLoginInfo = &userInfo;
        EOS_Connect_Login(_connect, &opts, this, &onLogin);
    }

    static void EOS_CALL onLogin(const EOS_Connect_LoginCallbackInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        if (data->ResultCode != EOS_EResult::EOS_Success || !data->LocalUserId) {
            self->failInit("EOS_Connect_Login failed: "
                           + std::string(EOS_EResult_ToString(data->ResultCode)));
            return;
        }
        self->_localUserId = data->LocalUserId;
        self->_localPuidText = productUserIdToString(self->_localUserId);
        QLOG("[eos] logged in localPuid=%s loginMs=%llu totalInitMs=%llu",
             self->_localPuidText.c_str(),
             static_cast<unsigned long long>((qnet::nowUs() - self->_loginStartedUs) / 1000ull),
             static_cast<unsigned long long>((qnet::nowUs() - self->_initStartedUs) / 1000ull));

        // allow direct ICE alongside TURN so ISPs blocking Epic TURN UDP still gather direct candidates
        const bool forceRelay = envFlagSet("QOH99_EOS_FORCE_RELAY");
        EOS_P2P_SetRelayControlOptions relayOpts{};
        relayOpts.ApiVersion = EOS_P2P_SETRELAYCONTROL_API_LATEST;
        relayOpts.RelayControl = forceRelay ? EOS_ERelayControl::EOS_RC_ForceRelays : EOS_ERelayControl::EOS_RC_AllowRelays;
        const EOS_EResult rc = EOS_P2P_SetRelayControl(self->_p2p, &relayOpts);
        QLOG("[eos] relay control=%s result=%s",
             forceRelay ? "ForceRelays" : "AllowRelays",
             EOS_EResult_ToString(rc));

        EOS_P2P_QueryNATTypeOptions natOpts{};
        natOpts.ApiVersion = EOS_P2P_QUERYNATTYPE_API_LATEST;
        EOS_P2P_QueryNATType(self->_p2p, &natOpts, self, &onQueryNatType);

        self->registerNotifications();
        self->_initState = InitState::Ready;
        self->logP2PDiagnostics("post-login");
    }

    static void EOS_CALL onQueryNatType(const EOS_P2P_OnQueryNATTypeCompleteInfo* data) {
        QLOG("[eos] NAT type=%s result=%s",
             natTypeName(data->NATType),
             EOS_EResult_ToString(data->ResultCode));
    }

    void registerSocketNotifications(const char* socketName, int idx) {
        const EOS_P2P_SocketId sid = makeSocketId(socketName);

        EOS_P2P_AddNotifyPeerConnectionRequestOptions reqOpts{};
        reqOpts.ApiVersion = EOS_P2P_ADDNOTIFYPEERCONNECTIONREQUEST_API_LATEST;
        reqOpts.LocalUserId = _localUserId;
        reqOpts.SocketId = &sid;
        _notifyReqId[idx] = EOS_P2P_AddNotifyPeerConnectionRequest(
            _p2p, &reqOpts, this, &onIncomingConnectionRequest);

        EOS_P2P_AddNotifyPeerConnectionEstablishedOptions estOpts{};
        estOpts.ApiVersion = EOS_P2P_ADDNOTIFYPEERCONNECTIONESTABLISHED_API_LATEST;
        estOpts.LocalUserId = _localUserId;
        estOpts.SocketId = &sid;
        _notifyEstId[idx] = EOS_P2P_AddNotifyPeerConnectionEstablished(
            _p2p, &estOpts, this, &onPeerConnectionEstablished);

        EOS_P2P_AddNotifyPeerConnectionInterruptedOptions intOpts{};
        intOpts.ApiVersion = EOS_P2P_ADDNOTIFYPEERCONNECTIONINTERRUPTED_API_LATEST;
        intOpts.LocalUserId = _localUserId;
        intOpts.SocketId = &sid;
        _notifyIntId[idx] = EOS_P2P_AddNotifyPeerConnectionInterrupted(
            _p2p, &intOpts, this, &onPeerConnectionInterrupted);

        EOS_P2P_AddNotifyPeerConnectionClosedOptions clsOpts{};
        clsOpts.ApiVersion = EOS_P2P_ADDNOTIFYPEERCONNECTIONCLOSED_API_LATEST;
        clsOpts.LocalUserId = _localUserId;
        clsOpts.SocketId = &sid;
        _notifyClosedId[idx] = EOS_P2P_AddNotifyPeerConnectionClosed(
            _p2p, &clsOpts, this, &onRemoteConnectionClosed);
    }

    void registerNotifications() {
        registerSocketNotifications(kPlayerSocketName, 0);
        registerSocketNotifications(kSpectatorSocketName, 1);

        EOS_P2P_AddNotifyIncomingPacketQueueFullOptions qOpts{};
        qOpts.ApiVersion = EOS_P2P_ADDNOTIFYINCOMINGPACKETQUEUEFULL_API_LATEST;
        _notifyQueueFullId = EOS_P2P_AddNotifyIncomingPacketQueueFull(
            _p2p, &qOpts, this, &onIncomingPacketQueueFull);

        EOS_Lobby_AddNotifyLobbyMemberStatusReceivedOptions msOpts{};
        msOpts.ApiVersion = EOS_LOBBY_ADDNOTIFYLOBBYMEMBERSTATUSRECEIVED_API_LATEST;
        _notifyMemberStatusId = EOS_Lobby_AddNotifyLobbyMemberStatusReceived(
            _lobby, &msOpts, this, &onLobbyMemberStatusReceived);
    }

    void unregisterNotifications() {
        if (_p2p) {
            for (int i = 0; i < 2; ++i) {
                if (_notifyReqId[i] != EOS_INVALID_NOTIFICATIONID) {
                    EOS_P2P_RemoveNotifyPeerConnectionRequest(_p2p, _notifyReqId[i]);
                    _notifyReqId[i] = EOS_INVALID_NOTIFICATIONID;
                }
                if (_notifyEstId[i] != EOS_INVALID_NOTIFICATIONID) {
                    EOS_P2P_RemoveNotifyPeerConnectionEstablished(_p2p, _notifyEstId[i]);
                    _notifyEstId[i] = EOS_INVALID_NOTIFICATIONID;
                }
                if (_notifyIntId[i] != EOS_INVALID_NOTIFICATIONID) {
                    EOS_P2P_RemoveNotifyPeerConnectionInterrupted(_p2p, _notifyIntId[i]);
                    _notifyIntId[i] = EOS_INVALID_NOTIFICATIONID;
                }
                if (_notifyClosedId[i] != EOS_INVALID_NOTIFICATIONID) {
                    EOS_P2P_RemoveNotifyPeerConnectionClosed(_p2p, _notifyClosedId[i]);
                    _notifyClosedId[i] = EOS_INVALID_NOTIFICATIONID;
                }
            }
            if (_notifyQueueFullId != EOS_INVALID_NOTIFICATIONID) {
                EOS_P2P_RemoveNotifyIncomingPacketQueueFull(_p2p, _notifyQueueFullId);
                _notifyQueueFullId = EOS_INVALID_NOTIFICATIONID;
            }
        }
        if (_lobby && _notifyMemberStatusId != EOS_INVALID_NOTIFICATIONID) {
            EOS_Lobby_RemoveNotifyLobbyMemberStatusReceived(_lobby, _notifyMemberStatusId);
            _notifyMemberStatusId = EOS_INVALID_NOTIFICATIONID;
        }
    }

    static void EOS_CALL onIncomingPacketQueueFull(
        const EOS_P2P_OnIncomingPacketQueueFullInfo* data) {
        if (!data) return;
        QLOG("[eos] incoming packet queue FULL ch=%u pktBytes=%u curBytes=%llu maxBytes=%llu",
             static_cast<unsigned>(data->OverflowPacketChannel),
             static_cast<unsigned>(data->OverflowPacketSizeBytes),
             static_cast<unsigned long long>(data->PacketQueueCurrentSizeBytes),
             static_cast<unsigned long long>(data->PacketQueueMaxSizeBytes));
    }

    static void EOS_CALL onLobbyMemberStatusReceived(
        const EOS_Lobby_LobbyMemberStatusReceivedCallbackInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        const std::string lobbyText = data->LobbyId ? data->LobbyId : "?";
        const std::string targetText = productUserIdToString(data->TargetUserId);
        QLOG("[eos] lobby member status lobby=%s target=%s status=%s",
             lobbyText.c_str(), targetText.c_str(),
             lobbyMemberStatusName(data->CurrentStatus));

        if (data->TargetUserId != self->_localUserId) return;
        const bool dropped =
            data->CurrentStatus == EOS_ELobbyMemberStatus::EOS_LMS_LEFT
            || data->CurrentStatus == EOS_ELobbyMemberStatus::EOS_LMS_DISCONNECTED
            || data->CurrentStatus == EOS_ELobbyMemberStatus::EOS_LMS_KICKED
            || data->CurrentStatus == EOS_ELobbyMemberStatus::EOS_LMS_CLOSED;
        if (!dropped) return;

        auto markLobbyGone = [&lobbyText](std::vector<std::shared_ptr<EosSessionState>>& list) {
            for (auto& sess : list) {
                if (!sess->isHost && sess->lobbyId == lobbyText)
                    sess->lobbyLeftOrClosed.store(true, std::memory_order_release);
            }
        };
        markLobbyGone(self->_sessions);
        markLobbyGone(self->_specSessions);

        LobbySlot* slots[2] = { &self->_playerSlot, &self->_specSlot };
        for (LobbySlot* slot : slots) {
            if (slot->door && !slot->door->closeRequested.load()
                && slot->created && slot->lobbyId == lobbyText) {
                QLOG("[eos] open %s lobby dropped by backend id=%s status=%s; scheduling recreate",
                     slot->kind, lobbyText.c_str(),
                     lobbyMemberStatusName(data->CurrentStatus));
                slot->created = false;
                slot->createPending = false;
                slot->door->ready.store(false);
                slot->retryCount = 0;
                slot->retryAfterUs = qnet::nowUs() + 500000ull;
            }
        }
    }

    static void EOS_CALL onIncomingConnectionRequest(
        const EOS_P2P_OnIncomingConnectionRequestInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        const bool isSpec = isSpectatorSocket(data->SocketId);
        const bool isPlay = isPlayerSocket(data->SocketId);
        if (!isSpec && !isPlay) return;
        const char* sockName = isSpec ? kSpectatorSocketName : kPlayerSocketName;
        const std::string remoteText = productUserIdToString(data->RemoteUserId);
        if (data->RemoteUserId == self->_localUserId) {
            QLOG("[eos] ignoring self P2P request socket=%s remote=%s",
                 sockName, remoteText.c_str());
            return;
        }
        if (isSpec) {
            if (!self->_specDoor || self->_specDoor->closeRequested.load()) {
                QLOG("[eos] ignoring spectator P2P request (no open spectator door) remote=%s",
                     remoteText.c_str());
                return;
            }
            for (const auto& s : self->_specSessions) {
                if (s->remoteUserId == data->RemoteUserId) {
                    const EOS_P2P_SocketId sid = makeSocketId(sockName);
                    EOS_P2P_AcceptConnectionOptions acc{};
                    acc.ApiVersion = EOS_P2P_ACCEPTCONNECTION_API_LATEST;
                    acc.LocalUserId = self->_localUserId;
                    acc.RemoteUserId = data->RemoteUserId;
                    acc.SocketId = &sid;
                    const EOS_EResult rc = EOS_P2P_AcceptConnection(self->_p2p, &acc);
                    QLOG("[eos] re-accepted existing spectator P2P remote=%s result=%s",
                         remoteText.c_str(), EOS_EResult_ToString(rc));
                    return;
                }
            }
            if (self->_specSessions.size() >= kMaxSpectatorPeers) {
                QLOG("[eos] rejecting spectator P2P request (capacity %zu) remote=%s",
                     kMaxSpectatorPeers, remoteText.c_str());
                return;
            }
        } else {
            if (!self->_hostDoor || self->_hostDoor->closeRequested.load()) {
                QLOG("[eos] ignoring player P2P request (no open host door) remote=%s",
                     remoteText.c_str());
                return;
            }
        }
        const EOS_P2P_SocketId sid = makeSocketId(sockName);
        EOS_P2P_AcceptConnectionOptions acc{};
        acc.ApiVersion = EOS_P2P_ACCEPTCONNECTION_API_LATEST;
        acc.LocalUserId = self->_localUserId;
        acc.RemoteUserId = data->RemoteUserId;
        acc.SocketId = &sid;
        const EOS_EResult rc = EOS_P2P_AcceptConnection(self->_p2p, &acc);
        QLOG("[eos] accepted incoming P2P request socket=%s remote=%s result=%s",
             sockName, remoteText.c_str(), EOS_EResult_ToString(rc));
        if (rc == EOS_EResult::EOS_Success) {
            PendingPeer pending{};
            pending.remoteUserId = data->RemoteUserId;
            pending.remotePuidText = remoteText;
            pending.isSpectator = isSpec;
            pending.acceptedAtUs = qnet::nowUs();
            self->_pendingHostPeers.push_back(std::move(pending));
        }
    }

    static void EOS_CALL onPeerConnectionEstablished(
        const EOS_P2P_OnPeerConnectionEstablishedInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        const bool isSpec = isSpectatorSocket(data->SocketId);
        const bool isPlay = isPlayerSocket(data->SocketId);
        if (!isSpec && !isPlay) return;
        const char* sockName = isSpec ? kSpectatorSocketName : kPlayerSocketName;
        const std::string remoteText = productUserIdToString(data->RemoteUserId);
        const int netType = static_cast<int>(data->NetworkType);
        QLOG("[eos] peer established socket=%s remote=%s type=%s reconnect=%d",
             sockName,
             remoteText.c_str(),
             networkTypeName(netType),
             data->ConnectionType == EOS_EConnectionEstablishedType::EOS_CET_Reconnection ? 1 : 0);

        for (auto& pending : self->_pendingHostPeers) {
            if (pending.remoteUserId == data->RemoteUserId && pending.isSpectator == isSpec) {
                pending.established = true;
                pending.connectionType = netType;
            }
        }
        if (self->_activeJoin && self->_activeJoin->isSpectator == isSpec
            && self->_joinPeerId == data->RemoteUserId) {
            self->_joinEstablished = true;
            self->_joinConnectionType = netType;
            QLOG("[eos] joiner peer established elapsedMs=%llu type=%s",
                 static_cast<unsigned long long>((qnet::nowUs() - self->_joinStartedUs) / 1000ull),
                 networkTypeName(netType));
        }
        auto& list = isSpec ? self->_specSessions : self->_sessions;
        for (auto& sess : list) {
            if (sess->remoteUserId == data->RemoteUserId) {
                sess->established.store(true, std::memory_order_release);
                sess->connectionType.store(netType, std::memory_order_release);
            }
        }
    }

    static void EOS_CALL onPeerConnectionInterrupted(
        const EOS_P2P_OnPeerConnectionInterruptedInfo* data) {
        const char* sockName = (data->SocketId && data->SocketId->SocketName[0])
            ? data->SocketId->SocketName : "?";
        QLOG("[eos] peer interrupted socket=%s remote=%s",
             sockName, productUserIdToString(data->RemoteUserId).c_str());
    }

    static void EOS_CALL onRemoteConnectionClosed(
        const EOS_P2P_OnRemoteConnectionClosedInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        const bool isSpec = isSpectatorSocket(data->SocketId);
        const bool isPlay = isPlayerSocket(data->SocketId);
        if (!isSpec && !isPlay) return;
        const char* sockName = isSpec ? kSpectatorSocketName : kPlayerSocketName;
        const std::string remoteText = productUserIdToString(data->RemoteUserId);
        QLOG("[eos] peer closed socket=%s remote=%s reason=%s(%d)",
             sockName,
             remoteText.c_str(),
             closedReasonName(data->Reason),
             static_cast<int>(data->Reason));
        self->logP2PDiagnostics("peer-closed");
        if (self->_activeJoin && self->_activeJoin->isSpectator == isSpec
            && self->_joinPeerId == data->RemoteUserId && !self->_joinEstablished) {
            self->completeJoinFailure(
                "EOS P2P connection closed before establishing ("
                + std::string(closedReasonName(data->Reason)) + ")");
        }
        auto& list = isSpec ? self->_specSessions : self->_sessions;
        for (auto& sess : list) {
            if (sess->remoteUserId == data->RemoteUserId) {
                sess->markClosed();
            }
        }
    }

    void beginCreateLobby(LobbySlot& slot, int retryCount) {
        if (!slot.door || slot.door->closeRequested.load()) return;
        std::string lobbyId;
        {
            std::lock_guard<std::mutex> lock(slot.door->mu);
            lobbyId = slot.door->lobbyId;
        }
        slot.lobbyId = lobbyId;
        slot.retryCount = retryCount;
        slot.createPending = true;
        slot.retryAfterUs = 0;
        slot.createStartedUs = qnet::nowUs();

        auto* ctx = new ReclaimCtx{ this, &slot, lobbyId, retryCount };

        EOS_Lobby_CreateLobbyOptions opts{};
        opts.ApiVersion = EOS_LOBBY_CREATELOBBY_API_LATEST;
        opts.LocalUserId = _localUserId;
        opts.MaxLobbyMembers = 8;
        opts.PermissionLevel = EOS_ELobbyPermissionLevel::EOS_LPL_PUBLICADVERTISED;
        opts.bPresenceEnabled = EOS_FALSE;
        opts.bAllowInvites = EOS_FALSE;
        opts.BucketId = "qoh99";
        opts.bDisableHostMigration = EOS_TRUE;
        opts.bEnableRTCRoom = EOS_FALSE;
        opts.LobbyId = lobbyId.c_str();
        opts.bEnableJoinById = EOS_TRUE;
        opts.bRejoinAfterKickRequiresInvite = EOS_FALSE;

        QLOG("[eos] creating %s lobby id=%s retry=%d", slot.kind, lobbyId.c_str(), retryCount);
        EOS_Lobby_CreateLobby(_lobby, &opts, ctx, &onCreateLobby);
    }

    static void EOS_CALL onCreateLobby(const EOS_Lobby_CreateLobbyCallbackInfo* data) {
        std::unique_ptr<ReclaimCtx> ctx(static_cast<ReclaimCtx*>(data->ClientData));
        EosWorker* self = ctx->worker;
        LobbySlot& slot = *ctx->slot;
        const unsigned long long elapsedMs = slot.createStartedUs != 0
            ? static_cast<unsigned long long>((qnet::nowUs() - slot.createStartedUs) / 1000ull)
            : 0ull;

        if (!slot.door || slot.door->closeRequested.load() || slot.lobbyId != ctx->lobbyId) {
            slot.createPending = false;
            if (data->ResultCode == EOS_EResult::EOS_Success) {
                self->destroyLobbyById(ctx->lobbyId);
            }
            return;
        }

        if (data->ResultCode == EOS_EResult::EOS_Lobby_LobbyAlreadyExists
            && ctx->retryCount < kMaxLobbyCreateRetries) {
            // keep createPending true across join/leave/retry so run() does not double-create
            slot.createPending = true;
            QLOG("[eos] %s lobby already exists id=%s (retry=%d elapsedMs=%llu); joining to evict stale lobby",
                 slot.kind, ctx->lobbyId.c_str(), ctx->retryCount, elapsedMs);
            EOS_Lobby_JoinLobbyByIdOptions jOpts{};
            jOpts.ApiVersion = EOS_LOBBY_JOINLOBBYBYID_API_LATEST;
            jOpts.LobbyId = ctx->lobbyId.c_str();
            jOpts.LocalUserId = self->_localUserId;
            jOpts.bPresenceEnabled = EOS_FALSE;
            jOpts.bCrossplayOptOut = EOS_FALSE;
            auto* rctx = ctx.release();
            EOS_Lobby_JoinLobbyById(self->_lobby, &jOpts, rctx, &onReclaimExistingLobby);
            return;
        }

        slot.createPending = false;
        if (data->ResultCode != EOS_EResult::EOS_Success) {
            const std::string err =
                "EOS_Lobby_CreateLobby failed (" + std::string(slot.kind) + "): "
                + std::string(EOS_EResult_ToString(data->ResultCode));
            QLOG("[eos] %s elapsedMs=%llu", err.c_str(), elapsedMs);
            self->failDoor(slot.door, err);
            return;
        }

        slot.created = true;
        if (data->LobbyId) slot.lobbyId = data->LobbyId;
        QLOG("[eos] %s lobby created id=%s localPuid=%s retry=%d elapsedMs=%llu",
             slot.kind, slot.lobbyId.c_str(), self->_localPuidText.c_str(),
             ctx->retryCount, elapsedMs);
        if (slot.door && !slot.door->closeRequested.load()) {
            slot.door->ready.store(true);
        } else {
            self->destroySlotLobby(slot);
        }
    }

    static void EOS_CALL onReclaimExistingLobby(const EOS_Lobby_JoinLobbyByIdCallbackInfo* data) {
        std::unique_ptr<ReclaimCtx> ctx(static_cast<ReclaimCtx*>(data->ClientData));
        EosWorker* self = ctx->worker;
        LobbySlot& slot = *ctx->slot;

        if (!slot.door || slot.door->closeRequested.load() || slot.lobbyId != ctx->lobbyId) {
            if (data->ResultCode == EOS_EResult::EOS_Success) {
                self->leaveLobbyAsync(ctx->lobbyId);
            }
            slot.createPending = false;
            return;
        }
        if (data->ResultCode == EOS_EResult::EOS_NotFound) {
            QLOG("[eos] reclaim join %s lobby id=%s returned EOS_NotFound; retrying create",
                 slot.kind, ctx->lobbyId.c_str());
            slot.createPending = false;
            slot.retryCount = ctx->retryCount + 1;
            slot.retryAfterUs = qnet::nowUs() + 100000ull;
            return;
        }
        if (data->ResultCode != EOS_EResult::EOS_Success) {
            slot.createPending = false;
            const std::string err =
                "EOS_Lobby_JoinLobbyById reclaim failed (" + std::string(slot.kind) + "): "
                + std::string(EOS_EResult_ToString(data->ResultCode));
            QLOG("[eos] %s", err.c_str());
            self->failDoor(slot.door, err);
            return;
        }

        EOS_Lobby_CopyLobbyDetailsHandleOptions copyOpts{};
        copyOpts.ApiVersion = EOS_LOBBY_COPYLOBBYDETAILSHANDLE_API_LATEST;
        copyOpts.LobbyId = ctx->lobbyId.c_str();
        copyOpts.LocalUserId = self->_localUserId;
        EOS_HLobbyDetails details = nullptr;
        const EOS_EResult cr = EOS_Lobby_CopyLobbyDetailsHandle(self->_lobby, &copyOpts, &details);
        if (cr != EOS_EResult::EOS_Success || !details) {
            self->leaveLobbyAsync(ctx->lobbyId);
            slot.createPending = false;
            const std::string err =
                "EOS_Lobby_CopyLobbyDetailsHandle reclaim failed (" + std::string(slot.kind) + "): "
                + std::string(EOS_EResult_ToString(cr));
            QLOG("[eos] %s", err.c_str());
            self->failDoor(slot.door, err);
            return;
        }
        EOS_LobbyDetails_GetLobbyOwnerOptions ownOpts{};
        ownOpts.ApiVersion = EOS_LOBBYDETAILS_GETLOBBYOWNER_API_LATEST;
        EOS_ProductUserId owner = EOS_LobbyDetails_GetLobbyOwner(details, &ownOpts);
        EOS_LobbyDetails_GetMemberCountOptions cntOpts{};
        cntOpts.ApiVersion = EOS_LOBBYDETAILS_GETMEMBERCOUNT_API_LATEST;
        const uint32_t memberCount = EOS_LobbyDetails_GetMemberCount(details, &cntOpts);
        EOS_LobbyDetails_Release(details);

        if (owner == self->_localUserId) {
            // leaving evicts the stale lobby cleanly so we create a fresh lobby owned by this socket
            QLOG("[eos] reclaimed stale %s lobby id=%s members=%u; leaving to evict before fresh create",
                 slot.kind, ctx->lobbyId.c_str(), static_cast<unsigned>(memberCount));
            EOS_Lobby_LeaveLobbyOptions lOpts{};
            lOpts.ApiVersion = EOS_LOBBY_LEAVELOBBY_API_LATEST;
            lOpts.LocalUserId = self->_localUserId;
            lOpts.LobbyId = ctx->lobbyId.c_str();
            auto* lctx = ctx.release();
            EOS_Lobby_LeaveLobby(self->_lobby, &lOpts, lctx, &onLeaveForRetry);
            return;
        }
        self->leaveLobbyAsync(ctx->lobbyId);
        slot.createPending = false;
        const std::string err =
            "EOS " + std::string(slot.kind) + " lobby is already owned by another peer ("
            + productUserIdToString(owner) + ")";
        QLOG("[eos] %s", err.c_str());
        self->failDoor(slot.door, err);
    }

    static void EOS_CALL onLeaveForRetry(const EOS_Lobby_LeaveLobbyCallbackInfo* data) {
        std::unique_ptr<ReclaimCtx> ctx(static_cast<ReclaimCtx*>(data->ClientData));
        EosWorker* self = ctx->worker;
        LobbySlot& slot = *ctx->slot;
        QLOG("[eos] leave-for-retry %s lobby id=%s result=%s",
             slot.kind, ctx->lobbyId.c_str(), EOS_EResult_ToString(data->ResultCode));
        slot.createPending = false;
        if (!slot.door || slot.door->closeRequested.load() || slot.lobbyId != ctx->lobbyId) {
            return;
        }
        slot.retryCount = ctx->retryCount + 1;
        slot.retryAfterUs = qnet::nowUs() + 300000ull;
        self->_lobbyTeardownUntilUs = qnet::nowUs() + 400000ull;
    }

    void destroyLobbyById(const std::string& id) {
        if (!_lobby || id.empty()) return;
        EOS_Lobby_DestroyLobbyOptions opts{};
        opts.ApiVersion = EOS_LOBBY_DESTROYLOBBY_API_LATEST;
        opts.LocalUserId = _localUserId;
        opts.LobbyId = id.c_str();
        QLOG("[eos] destroying lobby id=%s", id.c_str());
        EOS_Lobby_DestroyLobby(_lobby, &opts, nullptr, &onDestroyLobbyLog);
        _lobbyTeardownUntilUs = qnet::nowUs() + 400000ull;
    }

    void destroySlotLobby(LobbySlot& slot) {
        if (!_lobby || !slot.created || slot.lobbyId.empty()) {
            slot.created = false;
            return;
        }
        const std::string id = slot.lobbyId;
        slot.created = false;
        destroyLobbyById(id);
    }

    static void EOS_CALL onDestroyLobbyLog(const EOS_Lobby_DestroyLobbyCallbackInfo* data) {
        QLOG("[eos] lobby destroyed id=%s result=%s",
             data->LobbyId ? data->LobbyId : "?",
             EOS_EResult_ToString(data->ResultCode));
    }

    void leaveLobbyAsync(const std::string& lobbyId) {
        if (!_lobby || lobbyId.empty() || !_localUserId) return;
        EOS_Lobby_LeaveLobbyOptions opts{};
        opts.ApiVersion = EOS_LOBBY_LEAVELOBBY_API_LATEST;
        opts.LocalUserId = _localUserId;
        opts.LobbyId = lobbyId.c_str();
        QLOG("[eos] leaving lobby id=%s", lobbyId.c_str());
        EOS_Lobby_LeaveLobby(_lobby, &opts, nullptr, &onLeaveLobbyLog);
        _lobbyTeardownUntilUs = qnet::nowUs() + 400000ull;
    }

    static void EOS_CALL onLeaveLobbyLog(const EOS_Lobby_LeaveLobbyCallbackInfo* data) {
        QLOG("[eos] lobby left id=%s result=%s",
             data->LobbyId ? data->LobbyId : "?",
             EOS_EResult_ToString(data->ResultCode));
    }

    void beginJoin(std::shared_ptr<JoinRequest> req) {
        _activeJoin = std::move(req);
        _joinLobbyId = _activeJoin->lobbyId;
        _joinSocketName = _activeJoin->isSpectator ? kSpectatorSocketName : kPlayerSocketName;
        _joinPeerId = nullptr;
        _joinPeerPuidText.clear();
        _joinLobbyJoined = false;
        _joinEstablished = false;
        _joinConnectionType = static_cast<int>(EOS_ENetworkConnectionType::EOS_NCT_NoConnection);
        _joinNextWakeUs = 0;
        _joinWakeCount = 0;
        _joinStartedUs = qnet::nowUs();
        const uint64_t timeoutMs =
            static_cast<uint64_t>(_activeJoin->timeoutMs > 0 ? _activeJoin->timeoutMs : 25000);
        _joinDeadlineUs = _joinStartedUs + timeoutMs * 1000ull;

        EOS_Lobby_JoinLobbyByIdOptions opts{};
        opts.ApiVersion = EOS_LOBBY_JOINLOBBYBYID_API_LATEST;
        opts.LobbyId = _joinLobbyId.c_str();
        opts.LocalUserId = _localUserId;
        opts.bPresenceEnabled = EOS_FALSE;
        opts.bCrossplayOptOut = EOS_FALSE;

        QLOG("[eos] joining %s lobby id=%s socket=%s localPuid=%s timeoutMs=%llu",
             _activeJoin->isSpectator ? "spectator" : "player",
             _joinLobbyId.c_str(), _joinSocketName.c_str(),
             _localPuidText.c_str(), static_cast<unsigned long long>(timeoutMs));
        EOS_Lobby_JoinLobbyById(_lobby, &opts, this, &onJoinLobbyById);
    }

    static void EOS_CALL onJoinLobbyById(const EOS_Lobby_JoinLobbyByIdCallbackInfo* data) {
        auto* self = static_cast<EosWorker*>(data->ClientData);
        if (!self->_activeJoin) return;
        if (data->ResultCode != EOS_EResult::EOS_Success) {
            self->completeJoinFailure(
                "EOS_Lobby_JoinLobbyById failed: "
                + std::string(EOS_EResult_ToString(data->ResultCode)));
            return;
        }
        self->_joinLobbyJoined = true;
        QLOG("[eos] joined lobby id=%s elapsedMs=%llu",
             self->_joinLobbyId.c_str(),
             static_cast<unsigned long long>((qnet::nowUs() - self->_joinStartedUs) / 1000ull));

        EOS_Lobby_CopyLobbyDetailsHandleOptions copyOpts{};
        copyOpts.ApiVersion = EOS_LOBBY_COPYLOBBYDETAILSHANDLE_API_LATEST;
        copyOpts.LobbyId = self->_joinLobbyId.c_str();
        copyOpts.LocalUserId = self->_localUserId;
        EOS_HLobbyDetails details = nullptr;
        const EOS_EResult cr = EOS_Lobby_CopyLobbyDetailsHandle(self->_lobby, &copyOpts, &details);
        if (cr != EOS_EResult::EOS_Success || !details) {
            self->completeJoinFailure(
                "EOS_Lobby_CopyLobbyDetailsHandle failed: "
                + std::string(EOS_EResult_ToString(cr)));
            return;
        }
        EOS_LobbyDetails_GetLobbyOwnerOptions ownOpts{};
        ownOpts.ApiVersion = EOS_LOBBYDETAILS_GETLOBBYOWNER_API_LATEST;
        EOS_ProductUserId owner = EOS_LobbyDetails_GetLobbyOwner(details, &ownOpts);
        EOS_LobbyDetails_GetMemberCountOptions cntOpts{};
        cntOpts.ApiVersion = EOS_LOBBYDETAILS_GETMEMBERCOUNT_API_LATEST;
        const uint32_t memberCount = EOS_LobbyDetails_GetMemberCount(details, &cntOpts);
        EOS_LobbyDetails_Release(details);

        if (!owner) {
            self->completeJoinFailure("EOS lobby owner is invalid");
            return;
        }
        if (owner == self->_localUserId) {
            self->completeJoinFailure(
                "EOS lobby owner matches local ProductUserId (use QOH99_EOS_EPHEMERAL_ID=1 for single-PC tests)");
            return;
        }
        self->_joinPeerId = owner;
        self->_joinPeerPuidText = productUserIdToString(owner);
        QLOG("[eos] lobby owner=%s members=%u socket=%s; opening P2P",
             self->_joinPeerPuidText.c_str(), static_cast<unsigned>(memberCount),
             self->_joinSocketName.c_str());

        const EOS_P2P_SocketId sid = makeSocketId(self->_joinSocketName.c_str());
        EOS_P2P_AcceptConnectionOptions acc{};
        acc.ApiVersion = EOS_P2P_ACCEPTCONNECTION_API_LATEST;
        acc.LocalUserId = self->_localUserId;
        acc.RemoteUserId = owner;
        acc.SocketId = &sid;
        const EOS_EResult ar = EOS_P2P_AcceptConnection(self->_p2p, &acc);
        QLOG("[eos] joiner AcceptConnection socket=%s result=%s",
             self->_joinSocketName.c_str(), EOS_EResult_ToString(ar));
        self->sendWakePacket(owner, self->_joinSocketName.c_str(), kWakeConnect, ++self->_joinWakeCount);
        self->_joinNextWakeUs = qnet::nowUs() + 500000ull;
    }

    void sendWakePacket(EOS_ProductUserId remote, const char* sockName, uint8_t wakeByte, uint32_t attempt) {
        if (!_p2p || !remote) return;
        const EOS_P2P_SocketId sid = makeSocketId(sockName);
        EOS_P2P_SendPacketOptions sendOpts{};
        sendOpts.ApiVersion = EOS_P2P_SENDPACKET_API_LATEST;
        sendOpts.LocalUserId = _localUserId;
        sendOpts.RemoteUserId = remote;
        sendOpts.SocketId = &sid;
        sendOpts.Channel = kChannelWake;
        sendOpts.DataLengthBytes = 1;
        sendOpts.Data = &wakeByte;
        sendOpts.bAllowDelayedDelivery = EOS_TRUE;
        sendOpts.Reliability = EOS_EPacketReliability::EOS_PR_ReliableOrdered;
        sendOpts.bDisableAutoAcceptConnection = EOS_FALSE;
        const EOS_EResult rc = EOS_P2P_SendPacket(_p2p, &sendOpts);
        const uint64_t now = qnet::nowUs();
        const long long remainMs = _joinDeadlineUs > now
            ? static_cast<long long>((_joinDeadlineUs - now) / 1000ull) : 0;
        const unsigned long long elapsedMs = _joinStartedUs != 0
            ? static_cast<unsigned long long>((now - _joinStartedUs) / 1000ull) : 0ull;
        QLOG("[eos] sent wake byte=0x%02x attempt=%u socket=%s remote=%s result=%s elapsedMs=%llu remainMs=%lld",
             static_cast<unsigned>(wakeByte), attempt, sockName,
             productUserIdToString(remote).c_str(),
             EOS_EResult_ToString(rc), elapsedMs, remainMs);
    }

    void completeJoinFailure(const std::string& reason) {
        const unsigned long long elapsedMs = _joinStartedUs != 0
            ? static_cast<unsigned long long>((qnet::nowUs() - _joinStartedUs) / 1000ull) : 0ull;
        QLOG("[eos] join failed lobby=%s socket=%s elapsedMs=%llu reason=%s",
             _joinLobbyId.c_str(), _joinSocketName.c_str(), elapsedMs, reason.c_str());
        logP2PDiagnostics("join-failed");
        // clear active join state before CloseConnection so a synchronous closed callback cannot overwrite the reason
        auto req = std::move(_activeJoin);
        const EOS_ProductUserId peer = _joinPeerId;
        _joinPeerId = nullptr;
        _joinEstablished = false;
        if (_joinLobbyJoined) {
            leaveLobbyAsync(_joinLobbyId);
            _joinLobbyJoined = false;
        }
        if (peer && _p2p) {
            const EOS_P2P_SocketId sid = makeSocketId(_joinSocketName.c_str());
            EOS_P2P_CloseConnectionOptions cls{};
            cls.ApiVersion = EOS_P2P_CLOSECONNECTION_API_LATEST;
            cls.LocalUserId = _localUserId;
            cls.RemoteUserId = peer;
            cls.SocketId = &sid;
            EOS_P2P_CloseConnection(_p2p, &cls);
        }
        if (req) {
            std::lock_guard<std::mutex> lock(req->mu);
            req->error = reason;
            req->done = true;
            req->cv.notify_all();
        }
    }

    void promotePendingPeers() {
        const uint64_t now = qnet::nowUs();
        for (auto it = _pendingHostPeers.begin(); it != _pendingHostPeers.end();) {
            if (it->isSpectator) {
                if (!_specDoor || _specDoor->closeRequested.load()) {
                    it = _pendingHostPeers.erase(it);
                    continue;
                }
            } else {
                if (!_hostDoor || _hostDoor->closeRequested.load()) {
                    it = _pendingHostPeers.erase(it);
                    continue;
                }
            }

            if (it->established) {
                auto st = std::make_shared<EosSessionState>();
                st->remoteUserId = it->remoteUserId;
                st->remotePuidText = it->remotePuidText;
                st->lobbyId = it->isSpectator ? _specSlot.lobbyId : _playerSlot.lobbyId;
                st->socketName = it->isSpectator ? kSpectatorSocketName : kPlayerSocketName;
                st->isHost = true;
                st->isSpectator = it->isSpectator;
                // launchOnlineSynchronized closes ctrl after game start; EosSession::close() tears down P2P when the match ends
                st->keepAliveOnControlClose = true;
                st->createdAtUs = now;
                st->established.store(true);
                st->connectionType.store(it->connectionType);
                if (it->isSpectator) {
                    if (!st->bridgeSock.openLoopback(0)) {
                        QLOG("[eos] failed to open host spectator loopback bridge");
                    } else {
                        QLOG("[eos] host spectator session ready remote=%s type=%s bridgePort=%u",
                             st->remotePuidText.c_str(),
                             networkTypeName(it->connectionType),
                             static_cast<unsigned>(st->bridgeSock.boundPort()));
                        _specSessions.push_back(st);
                        std::lock_guard<std::mutex> lock(_specDoor->mu);
                        _specDoor->pendingControlTurns.push_back(std::move(st));
                    }
                } else {
                    std::string loopErr;
                    if (!openLoopbackPair(st, loopErr)) {
                        QLOG("[eos] failed to create host loopback bridge: %s", loopErr.c_str());
                    } else {
                        QLOG("[eos] host session ready remote=%s type=%s gamePort=%u bridgePort=%u",
                             st->remotePuidText.c_str(),
                             networkTypeName(it->connectionType),
                             static_cast<unsigned>(st->gameSock.boundPort()),
                             static_cast<unsigned>(st->bridgeSock.boundPort()));
                        _sessions.push_back(st);
                        std::lock_guard<std::mutex> lock(_hostDoor->mu);
                        _hostDoor->accepted.push_back(std::move(st));
                    }
                }
                it = _pendingHostPeers.erase(it);
            } else if (now - it->acceptedAtUs > 30000000ull) {
                QLOG("[eos] pending %s peer timed out remote=%s",
                     it->isSpectator ? "spectator" : "player",
                     it->remotePuidText.c_str());
                it = _pendingHostPeers.erase(it);
            } else {
                ++it;
            }
        }
    }

    void serviceJoin() {
        if (!_activeJoin) return;
        bool cancelled = false;
        {
            std::lock_guard<std::mutex> lock(_activeJoin->mu);
            cancelled = _activeJoin->cancelled;
        }
        if (cancelled) {
            completeJoinFailure("Cancelled");
            return;
        }
        const uint64_t now = qnet::nowUs();
        if (_joinEstablished) {
            auto st = std::make_shared<EosSessionState>();
            st->remoteUserId = _joinPeerId;
            st->remotePuidText = _joinPeerPuidText;
            st->lobbyId = _joinLobbyId;
            st->socketName = _joinSocketName;
            st->isHost = false;
            st->isSpectator = _activeJoin->isSpectator;
            // launchOnlineSynchronized closes ctrl after game start; EosSession::close() tears down P2P when the match ends
            st->keepAliveOnControlClose = true;
            st->createdAtUs = now;
            st->established.store(true);
            st->connectionType.store(_joinConnectionType);
            std::string loopErr;
            if (!openLoopbackPair(st, loopErr)) {
                completeJoinFailure(loopErr);
                return;
            }
            QLOG("[eos] joiner %s session ready remote=%s type=%s gamePort=%u bridgePort=%u totalJoinMs=%llu",
                 st->isSpectator ? "spectator" : "player",
                 st->remotePuidText.c_str(),
                 networkTypeName(_joinConnectionType),
                 static_cast<unsigned>(st->gameSock.boundPort()),
                 static_cast<unsigned>(st->bridgeSock.boundPort()),
                 static_cast<unsigned long long>((now - _joinStartedUs) / 1000ull));
            if (st->isSpectator) _specSessions.push_back(st);
            else _sessions.push_back(st);
            _joinPeerId = nullptr;
            _joinLobbyJoined = false;
            _joinEstablished = false;
            auto req = std::move(_activeJoin);
            {
                std::lock_guard<std::mutex> lock(req->mu);
                req->session = std::move(st);
                req->done = true;
                req->cv.notify_all();
            }
            return;
        }
        if (_joinPeerId && _joinNextWakeUs != 0 && now >= _joinNextWakeUs) {
            sendWakePacket(_joinPeerId, _joinSocketName.c_str(), kWakeConnect, ++_joinWakeCount);
            _joinNextWakeUs = now + 500000ull;
        }
        if (now >= _joinDeadlineUs) {
            completeJoinFailure("Timed out establishing EOS P2P connection");
        }
    }

    bool serviceSessionList(std::vector<std::shared_ptr<EosSessionState>>& list) {
        bool sentAny = false;
        for (auto it = list.begin(); it != list.end();) {
            auto& st = *it;
            const EOS_P2P_SocketId sid = makeSocketId(st->socketName.c_str());
            if (st->closeRequested.load(std::memory_order_acquire)) {
                st->bridgeSock.close();
                if (_p2p && st->remoteUserId) {
                    EOS_P2P_CloseConnectionOptions cls{};
                    cls.ApiVersion = EOS_P2P_CLOSECONNECTION_API_LATEST;
                    cls.LocalUserId = _localUserId;
                    cls.RemoteUserId = st->remoteUserId;
                    cls.SocketId = &sid;
                    EOS_P2P_CloseConnection(_p2p, &cls);
                }
                if (!st->isHost && !st->lobbyId.empty()
                    && !st->lobbyLeftOrClosed.load(std::memory_order_acquire)) {
                    leaveLobbyAsync(st->lobbyId);
                }
                st->logSummary();
                st->markClosed();
                it = list.erase(it);
                continue;
            }
            if (st->peerClosed.load(std::memory_order_acquire)) {
                st->bridgeSock.close();
                st->logSummary();
                it = list.erase(it);
                continue;
            }

            std::deque<uint8_t> wakesToSend;
            std::deque<std::vector<uint8_t>> toSend;
            {
                std::lock_guard<std::mutex> lock(st->mu);
                if (!st->txWakeBytes.empty()) wakesToSend.swap(st->txWakeBytes);
                if (!st->txChunks.empty()) toSend.swap(st->txChunks);
            }
            for (uint8_t wb : wakesToSend) {
                sendWakePacket(st->remoteUserId, st->socketName.c_str(), wb, 0);
                sentAny = true;
            }
            for (const auto& chunk : toSend) {
                EOS_P2P_SendPacketOptions sendOpts{};
                sendOpts.ApiVersion = EOS_P2P_SENDPACKET_API_LATEST;
                sendOpts.LocalUserId = _localUserId;
                sendOpts.RemoteUserId = st->remoteUserId;
                sendOpts.SocketId = &sid;
                sendOpts.Channel = kChannelControl;
                sendOpts.DataLengthBytes = static_cast<uint32_t>(chunk.size());
                sendOpts.Data = chunk.data();
                sendOpts.bAllowDelayedDelivery = EOS_TRUE;
                sendOpts.Reliability = EOS_EPacketReliability::EOS_PR_ReliableOrdered;
                sendOpts.bDisableAutoAcceptConnection = EOS_FALSE;
                const EOS_EResult rc = EOS_P2P_SendPacket(_p2p, &sendOpts);
                if (rc == EOS_EResult::EOS_Success) {
                    st->ctrlTxChunks.fetch_add(1, std::memory_order_relaxed);
                    sentAny = true;
                } else {
                    QLOG("[eos] control send failed socket=%s result=%s bytes=%zu",
                         st->socketName.c_str(), EOS_EResult_ToString(rc), chunk.size());
                    st->lastErr.store(static_cast<int>(rc));
                    st->markClosed();
                    break;
                }
            }

            if (st->bridgeSock.isOpen()) {
                uint8_t buf[2048];
                Endpoint from{};
                for (;;) {
                    const int n = st->bridgeSock.recvFrom(buf, sizeof(buf), from);
                    if (n <= 0) break;
                    if (static_cast<size_t>(n) > EOS_P2P_MAX_PACKET_SIZE) {
                        st->udpDrops.fetch_add(1, std::memory_order_relaxed);
                        if (!st->dropLogged.exchange(true)) {
                            QLOG("[eos] dropped oversized UDP datagram socket=%s bytes=%d max=%d",
                                 st->socketName.c_str(), n, EOS_P2P_MAX_PACKET_SIZE);
                        }
                        continue;
                    }
                    EOS_P2P_SendPacketOptions sendOpts{};
                    sendOpts.ApiVersion = EOS_P2P_SENDPACKET_API_LATEST;
                    sendOpts.LocalUserId = _localUserId;
                    sendOpts.RemoteUserId = st->remoteUserId;
                    sendOpts.SocketId = &sid;
                    sendOpts.Channel = kChannelUdpData;
                    sendOpts.DataLengthBytes = static_cast<uint32_t>(n);
                    sendOpts.Data = buf;
                    sendOpts.bAllowDelayedDelivery = EOS_FALSE;
                    sendOpts.Reliability = EOS_EPacketReliability::EOS_PR_UnreliableUnordered;
                    sendOpts.bDisableAutoAcceptConnection = EOS_FALSE;
                    const EOS_EResult rc = EOS_P2P_SendPacket(_p2p, &sendOpts);
                    if (rc == EOS_EResult::EOS_Success) {
                        st->udpTxPkts.fetch_add(1, std::memory_order_relaxed);
                        st->udpTxBytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                        sentAny = true;
                    } else {
                        st->udpDrops.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }
            ++it;
        }
        return sentAny;
    }

    bool flushOutgoingSessions() {
        const bool sentPlayer = serviceSessionList(_sessions);
        const bool sentSpec = serviceSessionList(_specSessions);
        return sentPlayer || sentSpec;
    }

    void drainIncomingPackets() {
        if (!_p2p || !_localUserId) return;
        uint8_t rxBuf[1200];
        for (;;) {
            EOS_P2P_ReceivePacketOptions recvOpts{};
            recvOpts.ApiVersion = EOS_P2P_RECEIVEPACKET_API_LATEST;
            recvOpts.LocalUserId = _localUserId;
            recvOpts.MaxDataSizeBytes = sizeof(rxBuf);
            recvOpts.RequestedChannel = nullptr;

            EOS_ProductUserId peerId = nullptr;
            EOS_P2P_SocketId outSid{};
            uint8_t outChannel = 0;
            uint32_t bytesWritten = 0;
            const EOS_EResult rc = EOS_P2P_ReceivePacket(
                _p2p, &recvOpts, &peerId, &outSid, &outChannel, rxBuf, &bytesWritten);
            if (rc == EOS_EResult::EOS_NotFound) break;
            if (rc != EOS_EResult::EOS_Success) {
                QLOG("[eos] receive packet error=%s", EOS_EResult_ToString(rc));
                break;
            }
            const bool isSpec = isSpectatorSocket(&outSid);
            const bool isPlay = isPlayerSocket(&outSid);
            if (!isSpec && !isPlay) continue;

            auto& list = isSpec ? _specSessions : _sessions;
            std::shared_ptr<EosSessionState> target;
            for (auto& sess : list) {
                if (sess->remoteUserId == peerId) {
                    target = sess;
                    break;
                }
            }
            if (!target) continue;

            if (outChannel == kChannelWake) {
                if (isSpec && target->isHost && bytesWritten >= 1
                    && rxBuf[0] == kWakeNewControlTurn && _specDoor
                    && !_specDoor->closeRequested.load()) {
                    QLOG("[eos] spectator requested new control exchange remote=%s",
                         target->remotePuidText.c_str());
                    target->controlOpen.store(true, std::memory_order_release);
                    std::lock_guard<std::mutex> lock(_specDoor->mu);
                    _specDoor->pendingControlTurns.push_back(target);
                }
                continue;
            }

            if (outChannel == kChannelControl) {
                std::vector<TcpConn::Received> msgs;
                if (!target->decoder.pushChunk(rxBuf, bytesWritten, msgs)) {
                    QLOG("[eos] control framing error socket=%s remote=%s",
                         target->socketName.c_str(), target->remotePuidText.c_str());
                    target->lastErr.store(-1);
                    target->markClosed();
                } else if (!msgs.empty()) {
                    std::lock_guard<std::mutex> lock(target->mu);
                    for (auto& m : msgs) target->rxMsgs.push_back(std::move(m));
                    target->ctrlRxMsgs.fetch_add(
                        static_cast<uint64_t>(msgs.size()), std::memory_order_relaxed);
                    target->cv.notify_all();
                }
            } else if (outChannel == kChannelUdpData) {
                if (!target->bridgeSock.isOpen()) continue;
                Endpoint dest{};
                if (isSpec && target->isHost) {
                    const uint16_t port = _specDoor
                        ? _specDoor->sidecarTargetPort.load(std::memory_order_acquire)
                        : 0u;
                    if (port == 0 || !Endpoint::parse("127.0.0.1", port, dest)) {
                        target->udpDrops.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                } else {
                    dest = target->gameEndpoint;
                }
                target->bridgeSock.sendTo(dest, rxBuf, bytesWritten);
                target->udpRxPkts.fetch_add(1, std::memory_order_relaxed);
                target->udpRxBytes.fetch_add(bytesWritten, std::memory_order_relaxed);
            }
        }
    }

    void updateHighResTimer(bool want) {
        // without 1ms timer resolution Wait/Sleep in the bridge thread quantizes to 15.6ms and inflates RTT by ~30ms
        if (want && !_highResTimer) {
            if (timeBeginPeriod(1) == TIMERR_NOERROR) _highResTimer = true;
        } else if (!want && _highResTimer) {
            timeEndPeriod(1);
            _highResTimer = false;
        }
    }

    void serviceLobbySlot(LobbySlot& slot, uint64_t now) {
        if (slot.door && slot.door->closeRequested.load()) {
            if (slot.created) destroySlotLobby(slot);
            slot.door->open.store(false);
            slot.door->ready.store(false);
            slot.door.reset();
            slot.lobbyId.clear();
            slot.retryCount = 0;
            slot.retryAfterUs = 0;
            return;
        }
        if (slot.door && !slot.created && !slot.createPending
            && !slot.door->failed.load() && !slot.door->closeRequested.load()
            && now >= slot.retryAfterUs) {
            beginCreateLobby(slot, slot.retryCount);
        }
    }

    void run() {
        while (!_stopping.load(std::memory_order_acquire)) {
            std::shared_ptr<EosHostDoor::Impl> newHostDoor;
            bool hostDoorChanged = false;
            std::shared_ptr<EosSpectatorDoor::Impl> newSpecDoor;
            bool specDoorChanged = false;
            std::deque<std::shared_ptr<JoinRequest>> newJoins;
            {
                std::lock_guard<std::mutex> lock(_mu);
                if (_hostDoorChanged) {
                    newHostDoor = _pendingHostDoor;
                    hostDoorChanged = true;
                    _hostDoorChanged = false;
                }
                if (_specDoorChanged) {
                    newSpecDoor = _pendingSpecDoor;
                    specDoorChanged = true;
                    _specDoorChanged = false;
                }
                if (!_pendingJoins.empty()) newJoins.swap(_pendingJoins);
            }

            if (hostDoorChanged) {
                if (_hostDoor != newHostDoor) {
                    if (_playerSlot.created) destroySlotLobby(_playerSlot);
                    _pendingHostPeers.erase(
                        std::remove_if(_pendingHostPeers.begin(), _pendingHostPeers.end(),
                                       [](const PendingPeer& p) { return !p.isSpectator; }),
                        _pendingHostPeers.end());
                    _hostDoor = std::move(newHostDoor);
                    _playerSlot.door = _hostDoor;
                    _playerSlot.retryCount = 0;
                    _playerSlot.retryAfterUs = 0;
                    if (_hostDoor) _hostDoor->open.store(true);
                }
            }
            if (specDoorChanged) {
                if (_specDoor != newSpecDoor) {
                    if (_specSlot.created) destroySlotLobby(_specSlot);
                    _pendingHostPeers.erase(
                        std::remove_if(_pendingHostPeers.begin(), _pendingHostPeers.end(),
                                       [](const PendingPeer& p) { return p.isSpectator; }),
                        _pendingHostPeers.end());
                    _specDoor = std::move(newSpecDoor);
                    _specSlot.door = _specDoor;
                    _specSlot.retryCount = 0;
                    _specSlot.retryAfterUs = 0;
                    if (_specDoor) _specDoor->open.store(true);
                }
            }

            if (!newJoins.empty()) {
                for (auto& req : newJoins) {
                    if (_initState == InitState::Failed) {
                        std::lock_guard<std::mutex> lock(req->mu);
                        req->error = _initError;
                        req->done = true;
                        req->cv.notify_all();
                    } else {
                        _queuedJoins.push_back(std::move(req));
                    }
                }
            }

            const uint64_t now = qnet::nowUs();
            const bool hasWork = _hostDoor != nullptr
                              || _specDoor != nullptr
                              || _activeJoin != nullptr
                              || !_queuedJoins.empty()
                              || !_sessions.empty()
                              || !_specSessions.empty()
                              || (now < _lobbyTeardownUntilUs);

            if (hasWork && _initState == InitState::Uninit) {
                (void)ensurePlatformInitialized();
            }

            if (_platform) EOS_Platform_Tick(_platform);

            if (_initState == InitState::Ready) {
                serviceLobbySlot(_playerSlot, now);
                if (!_playerSlot.door && _hostDoor) _hostDoor.reset();
                serviceLobbySlot(_specSlot, now);
                if (!_specSlot.door && _specDoor) _specDoor.reset();
                if (!_activeJoin && !_queuedJoins.empty()) {
                    auto next = std::move(_queuedJoins.front());
                    _queuedJoins.pop_front();
                    beginJoin(std::move(next));
                }
                promotePendingPeers();
                serviceJoin();
                drainIncomingPackets();
                const bool sentAny = flushOutgoingSessions();
                if (sentAny && _platform) {
                    // flush queued sends into the SDK immediately instead of waiting for next loop tick
                    EOS_Platform_Tick(_platform);
                    drainIncomingPackets();
                }

                if ((_activeJoin != nullptr || !_sessions.empty() || !_specSessions.empty())
                    && now >= _nextDiagUs) {
                    logP2PDiagnostics("periodic");
                    _nextDiagUs = now + 5000000ull;
                }
            }

            updateHighResTimer(_activeJoin != nullptr || !_sessions.empty() || !_specSessions.empty());

            const size_t totalSessions = _sessions.size() + _specSessions.size();
            UdpSock* waitSock = nullptr;
            if (totalSessions == 1) {
                auto& only = !_sessions.empty() ? _sessions.front() : _specSessions.front();
                if (only->bridgeSock.isOpen()) waitSock = &only->bridgeSock;
            }
            if (waitSock != nullptr) {
                waitSock->waitReadable(1);
            } else if (hasWork) {
                Sleep(totalSessions > 0 ? 1 : 5);
            } else {
                std::unique_lock<std::mutex> lock(_mu);
                _wakeCv.wait_for(lock, std::chrono::milliseconds(25));
            }
        }

        if (_playerSlot.created) destroySlotLobby(_playerSlot);
        if (_specSlot.created) destroySlotLobby(_specSlot);
        auto closeAll = [this](std::vector<std::shared_ptr<EosSessionState>>& list) {
            for (auto& st : list) {
                st->bridgeSock.close();
                if (_p2p && st->remoteUserId) {
                    const EOS_P2P_SocketId sid = makeSocketId(st->socketName.c_str());
                    EOS_P2P_CloseConnectionOptions cls{};
                    cls.ApiVersion = EOS_P2P_CLOSECONNECTION_API_LATEST;
                    cls.LocalUserId = _localUserId;
                    cls.RemoteUserId = st->remoteUserId;
                    cls.SocketId = &sid;
                    EOS_P2P_CloseConnection(_p2p, &cls);
                }
                if (!st->isHost && !st->lobbyId.empty()
                    && !st->lobbyLeftOrClosed.load(std::memory_order_acquire))
                    leaveLobbyAsync(st->lobbyId);
                st->logSummary();
                st->markClosed();
            }
            list.clear();
        };
        closeAll(_sessions);
        closeAll(_specSessions);
        if (_activeJoin) completeJoinFailure("Shutdown");
        while (!_queuedJoins.empty()) {
            auto req = std::move(_queuedJoins.front());
            _queuedJoins.pop_front();
            std::lock_guard<std::mutex> lock(req->mu);
            req->error = "Shutdown";
            req->done = true;
            req->cv.notify_all();
        }

        if (_platform) {
            const uint64_t endUs = qnet::nowUs() + 250000ull;
            while (qnet::nowUs() < endUs) {
                EOS_Platform_Tick(_platform);
                Sleep(10);
            }
            unregisterNotifications();
            EOS_Platform_Release(_platform);
            _platform = nullptr;
            _connect = nullptr;
            _lobby = nullptr;
            _p2p = nullptr;
        }
        if (_eosInitialized) {
            EOS_Shutdown();
            _eosInitialized = false;
        }
        updateHighResTimer(false);
    }

    std::mutex _mu;
    std::condition_variable _wakeCv;
    std::thread _thread;
    bool _started = false;
    std::atomic<bool> _stopping{ false };

    std::shared_ptr<EosHostDoor::Impl> _pendingHostDoor;
    bool _hostDoorChanged = false;
    std::shared_ptr<EosSpectatorDoor::Impl> _pendingSpecDoor;
    bool _specDoorChanged = false;
    std::deque<std::shared_ptr<JoinRequest>> _pendingJoins;

    InitState _initState = InitState::Uninit;
    uint64_t _initStartedUs = 0;
    uint64_t _loginStartedUs = 0;
    std::string _initError;
    std::string _cacheDir;
    bool _eosInitialized = false;
    EOS_HPlatform _platform = nullptr;
    EOS_HConnect _connect = nullptr;
    EOS_HLobby _lobby = nullptr;
    EOS_HP2P _p2p = nullptr;
    EOS_ProductUserId _localUserId = nullptr;
    std::string _localPuidText;

    EOS_NotificationId _notifyReqId[2] = { EOS_INVALID_NOTIFICATIONID, EOS_INVALID_NOTIFICATIONID };
    EOS_NotificationId _notifyEstId[2] = { EOS_INVALID_NOTIFICATIONID, EOS_INVALID_NOTIFICATIONID };
    EOS_NotificationId _notifyIntId[2] = { EOS_INVALID_NOTIFICATIONID, EOS_INVALID_NOTIFICATIONID };
    EOS_NotificationId _notifyClosedId[2] = { EOS_INVALID_NOTIFICATIONID, EOS_INVALID_NOTIFICATIONID };
    EOS_NotificationId _notifyQueueFullId = EOS_INVALID_NOTIFICATIONID;
    EOS_NotificationId _notifyMemberStatusId = EOS_INVALID_NOTIFICATIONID;

    std::shared_ptr<EosHostDoor::Impl> _hostDoor;
    std::shared_ptr<EosSpectatorDoor::Impl> _specDoor;
    LobbySlot _playerSlot{ "player" };
    LobbySlot _specSlot{ "spectator" };
    std::vector<PendingPeer> _pendingHostPeers;

    std::deque<std::shared_ptr<JoinRequest>> _queuedJoins;
    std::shared_ptr<JoinRequest> _activeJoin;
    std::string _joinLobbyId;
    std::string _joinSocketName;
    EOS_ProductUserId _joinPeerId = nullptr;
    std::string _joinPeerPuidText;
    bool _joinLobbyJoined = false;
    bool _joinEstablished = false;
    int _joinConnectionType = static_cast<int>(EOS_ENetworkConnectionType::EOS_NCT_NoConnection);
    uint64_t _joinStartedUs = 0;
    uint64_t _joinNextWakeUs = 0;
    uint64_t _joinDeadlineUs = 0;
    uint32_t _joinWakeCount = 0;

    std::vector<std::shared_ptr<EosSessionState>> _sessions;
    std::vector<std::shared_ptr<EosSessionState>> _specSessions;
    uint64_t _lobbyTeardownUntilUs = 0;
    uint64_t _nextDiagUs = 0;
    bool _highResTimer = false;
};

}

bool isAvailable() {
    static const bool available = probeEosDll();
    return available;
}

EosControlLink::EosControlLink(std::shared_ptr<EosSessionState> state)
    : _state(std::move(state)) {}

EosControlLink::~EosControlLink() = default;

bool EosControlLink::sendMsg(uint8_t type, const void* body, size_t bodyLen) {
    if (!_state || !_state->open.load(std::memory_order_acquire)
        || !_state->controlOpen.load(std::memory_order_acquire))
        return false;
    auto chunks = encodeControlChunks(type, body, bodyLen);
    if (chunks.empty()) {
        _state->lastErr.store(-2);
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(_state->mu);
        for (auto& c : chunks) _state->txChunks.push_back(std::move(c));
    }
    EosWorker::instance().wake();
    return true;
}

ControlLink::Rs EosControlLink::recvMsgEx(Received& out, int timeoutMs) {
    if (!_state) return Rs::Closed;
    std::unique_lock<std::mutex> lock(_state->mu);
    const auto pred = [this]() {
        return !_state->rxMsgs.empty()
            || _state->peerClosed.load(std::memory_order_acquire)
            || !_state->open.load(std::memory_order_acquire)
            || !_state->controlOpen.load(std::memory_order_acquire);
    };
    if (timeoutMs <= 0) {
        if (!pred()) return Rs::Timeout;
    } else {
        if (!_state->cv.wait_for(lock, std::chrono::milliseconds(timeoutMs), pred))
            return Rs::Timeout;
    }
    if (!_state->rxMsgs.empty()) {
        out = std::move(_state->rxMsgs.front());
        _state->rxMsgs.pop_front();
        return Rs::Msg;
    }
    return Rs::Closed;
}

bool EosControlLink::isOpen() const {
    return _state && _state->open.load(std::memory_order_acquire)
        && _state->controlOpen.load(std::memory_order_acquire);
}

int EosControlLink::lastError() const {
    return _state ? _state->lastErr.load(std::memory_order_relaxed) : 0;
}

void EosControlLink::close() {
    if (!_state) return;
    if (_state->keepAliveOnControlClose) {
        _state->controlOpen.store(false, std::memory_order_release);
        _state->cv.notify_all();
        return;
    }
    _state->requestClose();
    EosWorker::instance().wake();
}

void EosControlLink::closeGraceful(int capMs) {
    if (!_state) return;
    (void)flush(capMs);
    Sleep(50);
    close();
}

bool EosControlLink::flush(int capMs) {
    if (!_state) return true;
    const uint64_t deadlineUs = qnet::nowUs()
        + static_cast<uint64_t>(capMs > 0 ? capMs : 0) * 1000ull;
    for (;;) {
        {
            std::lock_guard<std::mutex> lock(_state->mu);
            if (_state->txChunks.empty()) return true;
        }
        if (!_state->open.load(std::memory_order_acquire)) return false;
        if (qnet::nowUs() >= deadlineUs) return false;
        EosWorker::instance().wake();
        Sleep(2);
    }
}

EosSession::EosSession(std::shared_ptr<EosSessionState> state)
    : _state(std::move(state)), _control(_state) {}

EosSession::~EosSession() {
    close();
}

bool EosSession::beginNewControlExchange() {
    if (!_state || !_state->open.load(std::memory_order_acquire)
        || _state->peerClosed.load(std::memory_order_acquire))
        return false;
    {
        std::lock_guard<std::mutex> lock(_state->mu);
        _state->rxMsgs.clear();
        if (_state->isSpectator) _state->txWakeBytes.push_back(kWakeNewControlTurn);
    }
    _state->controlOpen.store(true, std::memory_order_release);
    EosWorker::instance().wake();
    return true;
}

UdpSock& EosSession::gameSocket() {
    return _state->gameSock;
}

Endpoint EosSession::bridgeEndpoint() const {
    return _state ? _state->bridgeEndpoint : Endpoint{};
}

const char* EosSession::connectionTypeName() const {
    return _state
        ? networkTypeName(_state->connectionType.load(std::memory_order_relaxed))
        : "unknown";
}

std::string EosSession::lobbyId() const {
    return _state ? _state->lobbyId : std::string();
}

void EosSession::close() {
    if (!_state) return;
    _state->requestClose();
    EosWorker::instance().wake();
    // wait briefly so EOS closes the connection and leaves the lobby before exit
    const uint64_t endUs = qnet::nowUs() + 200000ull;
    while (!_state->peerClosed.load(std::memory_order_acquire) && qnet::nowUs() < endUs) {
        Sleep(5);
    }
    _state->gameSock.close();
}

EosSpectatorVisitor::EosSpectatorVisitor(std::shared_ptr<EosSessionState> state)
    : _state(std::move(state)), _control(_state) {}

std::string EosSpectatorVisitor::peerLabel() const {
    if (!_state) return "eos:unknown";
    return "eos:" + _state->remotePuidText;
}

EosHostDoor::EosHostDoor() = default;
EosHostDoor::~EosHostDoor() { close(); }

bool EosHostDoor::open(const std::string& lobbyId, std::string& error) {
    close();
    if (!isAvailable()) {
        error = "EOSSDK-Win32-Shipping.dll is unavailable";
        return false;
    }
    if (!isValidLobbyId(lobbyId)) {
        error = "invalid EOS lobby id";
        return false;
    }
    _impl = std::make_shared<Impl>();
    _impl->lobbyId = lobbyId;
    _impl->open.store(true);
    EosWorker::instance().setHostDoor(_impl);
    return true;
}

bool EosHostDoor::isOpen() const {
    return _impl && _impl->open.load(std::memory_order_acquire);
}

bool EosHostDoor::isReady() const {
    return _impl && _impl->ready.load(std::memory_order_acquire);
}

bool EosHostDoor::hasFailed() const {
    return _impl && _impl->failed.load(std::memory_order_acquire);
}

std::string EosHostDoor::failureReason() const {
    if (!_impl) return {};
    std::lock_guard<std::mutex> lock(_impl->mu);
    return _impl->failureReason;
}

bool EosHostDoor::hasPending() const {
    if (!_impl) return false;
    std::lock_guard<std::mutex> lock(_impl->mu);
    return !_impl->accepted.empty();
}

std::unique_ptr<EosSession> EosHostDoor::acceptOne() {
    if (!_impl) return nullptr;
    std::shared_ptr<EosSessionState> st;
    {
        std::lock_guard<std::mutex> lock(_impl->mu);
        if (_impl->accepted.empty()) return nullptr;
        st = std::move(_impl->accepted.front());
        _impl->accepted.pop_front();
    }
    return std::make_unique<EosSession>(std::move(st));
}

void EosHostDoor::close() {
    if (!_impl) return;
    _impl->closeRequested.store(true);
    _impl->open.store(false);
    EosWorker::instance().clearHostDoor(_impl);
    _impl.reset();
}

EosSpectatorDoor::EosSpectatorDoor() = default;
EosSpectatorDoor::~EosSpectatorDoor() { close(); }

bool EosSpectatorDoor::open(const std::string& lobbyId, std::string& error) {
    close();
    if (!isAvailable()) {
        error = "EOSSDK-Win32-Shipping.dll is unavailable";
        return false;
    }
    if (!isValidLobbyId(lobbyId)) {
        error = "invalid EOS spectator lobby id";
        return false;
    }
    _impl = std::make_shared<Impl>();
    _impl->lobbyId = lobbyId;
    _impl->open.store(true);
    EosWorker::instance().setSpecDoor(_impl);
    return true;
}

void EosSpectatorDoor::setSidecarTargetPort(uint16_t port) {
    if (_impl) _impl->sidecarTargetPort.store(port, std::memory_order_release);
}

bool EosSpectatorDoor::isOpen() const {
    return _impl && _impl->open.load(std::memory_order_acquire);
}

bool EosSpectatorDoor::isReady() const {
    return _impl && _impl->ready.load(std::memory_order_acquire);
}

bool EosSpectatorDoor::hasFailed() const {
    return _impl && _impl->failed.load(std::memory_order_acquire);
}

std::string EosSpectatorDoor::failureReason() const {
    if (!_impl) return {};
    std::lock_guard<std::mutex> lock(_impl->mu);
    return _impl->failureReason;
}

std::unique_ptr<EosSpectatorVisitor> EosSpectatorDoor::acceptControlTurn() {
    if (!_impl) return nullptr;
    std::shared_ptr<EosSessionState> st;
    {
        std::lock_guard<std::mutex> lock(_impl->mu);
        if (_impl->pendingControlTurns.empty()) return nullptr;
        st = std::move(_impl->pendingControlTurns.front());
        _impl->pendingControlTurns.pop_front();
    }
    return std::make_unique<EosSpectatorVisitor>(std::move(st));
}

void EosSpectatorDoor::close() {
    if (!_impl) return;
    _impl->closeRequested.store(true);
    _impl->open.store(false);
    _impl->sidecarTargetPort.store(0, std::memory_order_release);
    EosWorker::instance().clearSpecDoor(_impl);
    _impl.reset();
}

namespace {

std::unique_ptr<EosSession> joinLobbyCommon(
    const std::string& lobbyId,
    bool isSpectator,
    int timeoutMs,
    const std::function<bool()>& keepWaiting,
    std::string& error) {
    if (!isAvailable()) {
        error = "EOSSDK-Win32-Shipping.dll is unavailable";
        return nullptr;
    }
    if (!isValidLobbyId(lobbyId)) {
        error = "invalid EOS lobby id";
        return nullptr;
    }
    auto req = std::make_shared<JoinRequest>();
    req->lobbyId = lobbyId;
    req->isSpectator = isSpectator;
    req->timeoutMs = timeoutMs > 0 ? timeoutMs : 25000;
    EosWorker::instance().enqueueJoin(req);

    std::unique_lock<std::mutex> lock(req->mu);
    while (!req->done) {
        req->cv.wait_for(lock, std::chrono::milliseconds(20));
        if (!req->done && keepWaiting && !keepWaiting()) {
            req->cancelled = true;
            EosWorker::instance().wake();
            req->cv.wait_for(lock, std::chrono::milliseconds(1000),
                             [&req]() { return req->done; });
            error = "Cancelled";
            return nullptr;
        }
    }
    if (!req->session) {
        error = req->error.empty() ? "EOS join failed" : req->error;
        return nullptr;
    }
    return std::make_unique<EosSession>(std::move(req->session));
}

}

std::unique_ptr<EosSession> joinLobby(
    const std::string& lobbyId,
    int timeoutMs,
    const std::function<bool()>& keepWaiting,
    std::string& error) {
    return joinLobbyCommon(lobbyId, false, timeoutMs, keepWaiting, error);
}

std::unique_ptr<EosSession> joinSpectatorLobby(
    const std::string& lobbyId,
    int timeoutMs,
    const std::function<bool()>& keepWaiting,
    std::string& error) {
    return joinLobbyCommon(lobbyId, true, timeoutMs, keepWaiting, error);
}

#endif

}
