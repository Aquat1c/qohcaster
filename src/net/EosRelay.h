#pragma once

#include "ControlLink.h"
#include "EosFraming.h"
#include "Sockets.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace qnet::eos {

bool isAvailable();

std::string effectiveLobbyId(const Endpoint& advertised);

std::string lobbyIdOverride();

std::string effectiveSpectatorLobbyId(const Endpoint& advertised);

std::string spectatorLobbyIdOverride();

struct EosSessionState;

class EosControlLink final : public ControlLink {
public:
    explicit EosControlLink(std::shared_ptr<EosSessionState> state);
    ~EosControlLink() override;

    EosControlLink(const EosControlLink&) = delete;
    EosControlLink& operator=(const EosControlLink&) = delete;

    bool sendMsg(uint8_t type, const void* body, size_t bodyLen) override;
    Rs recvMsgEx(Received& out, int timeoutMs) override;
    bool isOpen() const override;
    int lastError() const override;
    void close() override;
    void closeGraceful(int capMs = 1000) override;
    bool flush(int capMs) override;
    const char* transportName() const override { return "eos-p2p"; }

private:
    std::shared_ptr<EosSessionState> _state;
};

class EosSession {
public:
    explicit EosSession(std::shared_ptr<EosSessionState> state);
    ~EosSession();

    EosSession(const EosSession&) = delete;
    EosSession& operator=(const EosSession&) = delete;

    ControlLink& controlLink() { return _control; }
    bool beginNewControlExchange();
    UdpSock& gameSocket();
    Endpoint bridgeEndpoint() const;
    const char* connectionTypeName() const;
    std::string lobbyId() const;
    void close();

private:
    std::shared_ptr<EosSessionState> _state;
    EosControlLink _control;
};

class EosSpectatorVisitor {
public:
    explicit EosSpectatorVisitor(std::shared_ptr<EosSessionState> state);
    ~EosSpectatorVisitor() = default;

    EosSpectatorVisitor(const EosSpectatorVisitor&) = delete;
    EosSpectatorVisitor& operator=(const EosSpectatorVisitor&) = delete;

    ControlLink& controlLink() { return _control; }
    std::string peerLabel() const;

private:
    std::shared_ptr<EosSessionState> _state;
    EosControlLink _control;
};

class EosHostDoor {
public:
    EosHostDoor();
    ~EosHostDoor();

    EosHostDoor(const EosHostDoor&) = delete;
    EosHostDoor& operator=(const EosHostDoor&) = delete;

    bool open(const std::string& lobbyId, std::string& error);
    bool isOpen() const;
    bool isReady() const;
    bool hasFailed() const;
    std::string failureReason() const;
    bool hasPending() const;
    std::unique_ptr<EosSession> acceptOne();
    void close();

    struct Impl;

private:
    std::shared_ptr<Impl> _impl;
};

class EosSpectatorDoor {
public:
    EosSpectatorDoor();
    ~EosSpectatorDoor();

    EosSpectatorDoor(const EosSpectatorDoor&) = delete;
    EosSpectatorDoor& operator=(const EosSpectatorDoor&) = delete;

    bool open(const std::string& lobbyId, std::string& error);
    void setSidecarTargetPort(uint16_t port);
    bool isOpen() const;
    bool isReady() const;
    bool hasFailed() const;
    std::string failureReason() const;
    std::unique_ptr<EosSpectatorVisitor> acceptControlTurn();
    void close();

    struct Impl;

private:
    std::shared_ptr<Impl> _impl;
};

std::unique_ptr<EosSession> joinLobby(
    const std::string& lobbyId,
    int timeoutMs,
    const std::function<bool()>& keepWaiting,
    std::string& error);

std::unique_ptr<EosSession> joinSpectatorLobby(
    const std::string& lobbyId,
    int timeoutMs,
    const std::function<bool()>& keepWaiting,
    std::string& error);

}
