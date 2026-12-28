#include "ControlLink.h"

#include "AutopunchSession.h"
#include "SecureRandom.h"
#include "../Log.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>
#include <utility>

namespace qnet {
namespace {

bool isLinkType(uint8_t type) {
    return type == MSG_REL_DATA || type == MSG_REL_ACK
        || type == MSG_KEEPALIVE || type == MSG_LINK_HELLO
        || type == MSG_LINK_HELLO_ACK;
}

uint64_t nowMsOf() { return nowUs() / 1000ull; }

}

void UdpControlLink::begin(UdpSock& socket, uint64_t nowMs) {
    _udp = &socket;
    _state = State::Connecting;
    _havePeer = false;
    _peerExpected = false;
    _relStarted = false;
    _inbox.clear();
    _lastErr = 0;
    _failure.clear();
    _stats = Stats{};
    _rejectLogCount = 0;
    _lastHelloMs = nowMs;
    _lastInboundMs = 0;
    _nonce = 0;
    _helloTargetCount = 0;
}

void UdpControlLink::startClient(UdpSock& socket, const Endpoint& peer,
                                 uint64_t nowMs) {
    begin(socket, nowMs);
    _isHost = false;
    _peer = peer;
    _havePeer = true;
    addHelloTarget(peer);

    _nonceDegraded = false;
    _nonce = secureRandom64(_nonceDegraded);
    if (_nonce == 0) {
        _nonce = nowUs() | 1ull;
        _nonceDegraded = true;
    }

    sendHello(nowMs);
}

bool UdpControlLink::greeted(const Endpoint& source) const {
    for (size_t i = 0; i < _helloTargetCount; ++i)
        if (_helloTargets[i] == source) return true;
    return false;
}

bool UdpControlLink::addHelloTarget(const Endpoint& target) {
    if (target.sa.sin_addr.s_addr == 0 || target.sa.sin_port == 0) return false;
    for (size_t i = 0; i < _helloTargetCount; ++i)
        if (_helloTargets[i] == target) return true;
    if (_helloTargetCount >= kMaxHelloTargets) return false;
    _helloTargets[_helloTargetCount++] = target;
    if (!_havePeer) { _peer = target; _havePeer = true; }
    if (_state == State::Connecting && !_isHost && _udp != nullptr && _nonce != 0) {
        const LinkHello hello{ kProtocolVersion, _nonce };
        sendRawTo(target, MSG_LINK_HELLO, &hello, sizeof(hello));
        _stats.hellosSent++;
    }
    return true;
}

void UdpControlLink::startHostListen(UdpSock& socket, uint64_t nowMs) {
    begin(socket, nowMs);
    _isHost = true;
}

void UdpControlLink::expectPeer(const Endpoint& peer) {
    _peer = peer;
    _peerExpected = true;
}

void UdpControlLink::initReliable(uint64_t nowMs) {
    _rel.init(
        [this](const uint8_t* data, size_t len) {
            if (_udp == nullptr) return;
            // hearing a path proves one direction only: talking to that address alone can go nowhere
            for (size_t i = 0; i < _helloTargetCount; ++i)
                _udp->sendTo(_helloTargets[i], data, len);
        },
        [this](uint8_t innerType, const uint8_t* body, size_t len) {
            Received received;
            received.type = innerType;
            received.body.assign(body, body + len);
            _inbox.push_back(std::move(received));
        },
        true, nowMs);
    _relStarted = true;
    _lastInboundMs = nowMs;
}

void UdpControlLink::fail(const std::string& why) {
    if (_state != State::Closed && _failure.empty()) _failure = why;
    _state = State::Closed;
}

void UdpControlLink::close() {
    _state = State::Closed;
    _inbox.clear();
    _relStarted = false;
    _udp = nullptr;
}

bool UdpControlLink::flush(int capMs) {
    const uint64_t deadlineUs =
        nowUs() + static_cast<uint64_t>(capMs > 0 ? capMs : 0) * 1000ull;
    while (_state == State::Established && _udp != nullptr
           && _rel.unackedCount() > 0) {
        service();
        // a listener owns this socket: reading it here would swallow other peers' packets
        if (_externalPump) _externalPump(0);
        else drainSocket(nowMsOf());
        if (_state != State::Established || _rel.unackedCount() == 0) break;
        if (nowUs() >= deadlineUs) return false;
        if (_externalPump) _externalPump(5);
        else _udp->waitReadable(5);
    }
    return _state == State::Established;
}

void UdpControlLink::closeGraceful(int capMs) {
    if (capMs > 0) (void)flush(capMs);
    close();
}

void UdpControlLink::sendRawTo(const Endpoint& to, uint8_t type,
                               const void* body, size_t bodyLen) {
    if (_udp == nullptr) return;
    uint8_t buffer[kMaxMsgSize];
    const size_t n = packMsg(type, body, bodyLen, buffer, sizeof(buffer));
    if (n == 0) return;
    if (!_udp->sendTo(to, buffer, n)) {
        _lastErr = _udp->lastError();
        _stats.sendFailures++;
    }
}

void UdpControlLink::sendRaw(uint8_t type, const void* body, size_t bodyLen) {
    if (!_havePeer) return;
    sendRawTo(_peer, type, body, bodyLen);
}

void UdpControlLink::sendHello(uint64_t nowMs) {
    const LinkHello hello{ kProtocolVersion, _nonce };
    for (size_t i = 0; i < _helloTargetCount; ++i) {
        sendRawTo(_helloTargets[i], MSG_LINK_HELLO, &hello, sizeof(hello));
        _stats.hellosSent++;
    }
    _lastHelloMs = nowMs;
}

bool UdpControlLink::sendMsg(uint8_t type, const void* body, size_t bodyLen) {
    if (_state != State::Established || _udp == nullptr) return false;
    if (_rel.unackedCount() >= kLinkMaxUnacked) {
        fail("the other side stopped acknowledging control messages");
        return false;
    }
    // refuse before ReliableChannel: it burns a sequence number before packMsg fails and the dead entry wedges the window
    if (sizeof(MsgHeader) + sizeof(RelData) + bodyLen > kLinkMaxDatagram)
        return false;
    _rel.send(type, body, bodyLen, nowMsOf());
    return true;
}

bool UdpControlLink::offerDatagram(const uint8_t* bytes, size_t length,
                                   const Endpoint& from) {
    if (_state == State::Closed || _udp == nullptr) return false;
    return classify(bytes, length, from, nowMsOf());
}

bool UdpControlLink::classify(const uint8_t* bytes, size_t length,
                              const Endpoint& from, uint64_t nowMs) {
    uint8_t type = 0;
    const uint8_t* body = nullptr;
    size_t bodyLen = 0;
    if (!unpackMsg(bytes, length, type, body, bodyLen)) return false;
    if (!isLinkType(type)) return false;

    _stats.controlDatagrams++;
    _lastInboundMs = nowMs;

    switch (type) {
    case MSG_LINK_HELLO: {
        if (!_isHost) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO from=%s reason=not-host state=%u",
                     from.str().c_str(), static_cast<unsigned>(_state));
            }
            return true;
        }
        if (bodyLen != sizeof(LinkHello)) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO from=%s reason=bad-size state=%u",
                     from.str().c_str(), static_cast<unsigned>(_state));
            }
            return true;
        }
        LinkHello hello{};
        std::memcpy(&hello, body, sizeof(hello));
        _stats.hellosReceived++;

        if (_state == State::Established) {
            // one joiner greets every address it knows and a nat may give each its own source port
            if (ownsNonce(hello.nonce) && addHelloTarget(from)) {
                LinkHello ack{ kProtocolVersion, _nonce };
                sendRawTo(from, MSG_LINK_HELLO_ACK, &ack, sizeof(ack));
                _stats.helloAcksSent++;
            } else {
                _stats.rejected++;
                if (_rejectLogCount < 8) {
                    ++_rejectLogCount;
                    QLOG("[ctrl-link] rejected HELLO from=%s reason=%s state=%u",
                         from.str().c_str(),
                         ownsNonce(hello.nonce) ? "target-limit" : "nonce-mismatch",
                         static_cast<unsigned>(_state));
                }
            }
            return true;
        }
        if (_peerExpected && !(from == _peer)) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO from=%s reason=unexpected-peer state=%u",
                     from.str().c_str(), static_cast<unsigned>(_state));
            }
            return true;
        }
        if (_state != State::Connecting) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO from=%s reason=bad-state state=%u",
                     from.str().c_str(), static_cast<unsigned>(_state));
            }
            return true;
        }

        _peer = from;
        _havePeer = true;
        _nonce = hello.nonce;
        addHelloTarget(from);
        initReliable(nowMs);
        _state = State::Established;

        LinkHello ack{ kProtocolVersion, _nonce };
        sendRaw(MSG_LINK_HELLO_ACK, &ack, sizeof(ack));
        _stats.helloAcksSent++;
        QLOG("[ctrl-link] host established peer=%s acksTx=%u",
             _peer.str().c_str(), _stats.helloAcksSent);
        return true;
    }

    case MSG_LINK_HELLO_ACK: {
        if (_isHost) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO_ACK from=%s reason=is-host peer=%s targets=%zu",
                     from.str().c_str(), _havePeer ? _peer.str().c_str() : "none",
                     _helloTargetCount);
            }
            return true;
        }
        if (bodyLen != sizeof(LinkHello)) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO_ACK from=%s reason=bad-size peer=%s targets=%zu",
                     from.str().c_str(), _havePeer ? _peer.str().c_str() : "none",
                     _helloTargetCount);
            }
            return true;
        }
        LinkHello ack{};
        std::memcpy(&ack, body, sizeof(ack));
        _stats.helloAcksReceived++;

        if (ack.nonce != _nonce || _nonce == 0) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO_ACK from=%s reason=nonce-mismatch peer=%s targets=%zu",
                     from.str().c_str(), _havePeer ? _peer.str().c_str() : "none",
                     _helloTargetCount);
            }
            return true;
        }
        if (!greeted(from)) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected HELLO_ACK from=%s reason=ungreeted-source peer=%s targets=%zu",
                     from.str().c_str(), _havePeer ? _peer.str().c_str() : "none",
                     _helloTargetCount);
            }
            return true;
        }
        if (_state != State::Connecting) return true;

        _peer = from;
        _havePeer = true;
        initReliable(nowMs);
        _state = State::Established;
        QLOG("[ctrl-link] client established peer=%s hellosTx=%u acksRx=%u rejected=%u",
             _peer.str().c_str(), _stats.hellosSent, _stats.helloAcksReceived,
             _stats.rejected);
        return true;
    }

    default:
        break;
    }

    if (_state != State::Established || !_havePeer) { _stats.rejected++; return true; }
    if (!(from == _peer)) {
        if (!greeted(from)) {
            _stats.rejected++;
            if (_rejectLogCount < 8) {
                ++_rejectLogCount;
                QLOG("[ctrl-link] rejected control type=%u from=%s peer=%s",
                     static_cast<unsigned>(type), from.str().c_str(),
                     _peer.str().c_str());
            }
            return true;
        }
        // only the host follows: if both ends chase the last source they can swap paths forever
        if (_isHost) _peer = from;
    }
    _rel.onDatagram(type, body, bodyLen, nowMs);
    return true;
}

void UdpControlLink::drainSocket(uint64_t nowMs) {
    if (_udp == nullptr) return;
    for (;;) {
        uint8_t buffer[2048];
        Endpoint from{};
        const int received = _udp->recvFrom(buffer, sizeof(buffer), from);
        if (received <= 0) break;
        const size_t length = static_cast<size_t>(received);
        if (classify(buffer, length, from, nowMs)) continue;
        _stats.foreignDatagrams++;
        if (_foreign) _foreign(buffer, length, from);
    }
}

void UdpControlLink::service() {
    if (_udp == nullptr || _state == State::Closed) return;
    const uint64_t nowMs = nowMsOf();

    if (_state == State::Connecting) {
        if (!_isHost && nowMs - _lastHelloMs >= kLinkHelloIntervalMs)
            sendHello(nowMs);
        return;
    }

    if (_relStarted) {
        _rel.update(nowMs);
        if (_lastInboundMs != 0 && nowMs > _lastInboundMs
            && nowMs - _lastInboundMs > _idleTimeoutMs)
            fail("the other side stopped responding");
        else if (_rel.unackedCount() >= kLinkMaxUnacked)
            fail("the other side stopped acknowledging control messages");
    }
}

void UdpControlLink::poll(int waitMs) {
    if (_udp == nullptr || _state == State::Closed) return;
    service();
    if (_state == State::Closed) return;
    if (!_externalPump) drainSocket(nowMsOf());
    if (waitMs <= 0) return;
    if (_externalPump) _externalPump(waitMs);
    else _udp->waitReadable(waitMs);
}

ControlLink::Rs UdpControlLink::recvMsgEx(Received& out, int timeoutMs) {
    out.type = MSG_NONE;
    out.body.clear();
    if (_state == State::Closed || _udp == nullptr) return Rs::Closed;

    if (timeoutMs < 0) timeoutMs = 0;
    const uint64_t deadlineUs = nowUs() + static_cast<uint64_t>(timeoutMs) * 1000ull;

    for (;;) {
        service();
        if (_state == State::Closed) return Rs::Closed;
        // poll once in both ownership models: a zero-timeout caller never reaches the blocking wait below
        if (_externalPump) _externalPump(0);
        else drainSocket(nowMsOf());

        if (!_inbox.empty()) {
            out = std::move(_inbox.front());
            _inbox.pop_front();
            return Rs::Msg;
        }
        if (_state == State::Closed) return Rs::Closed;

        const uint64_t now = nowUs();
        if (now >= deadlineUs) return Rs::Timeout;

        const uint64_t remainMs = (deadlineUs - now) / 1000ull;
        if (remainMs == 0) {
            return Rs::Timeout;
        }
        const int slice = static_cast<int>(remainMs < 5ull ? remainMs : 5ull);
        if (_externalPump) _externalPump(slice);
        else _udp->waitReadable(slice);
    }
}

bool UdpControlLink::connect(int timeoutMs) {
    if (_state == State::Established) return true;
    if (_state != State::Connecting || _udp == nullptr) return false;

    const uint64_t deadlineUs = nowUs() + static_cast<uint64_t>(timeoutMs) * 1000ull;
    for (;;) {
        service();
        if (_state == State::Closed) return false;
        if (!_externalPump) drainSocket(nowMsOf());
        if (_state == State::Established) return true;
        if (nowUs() >= deadlineUs) {
            fail(_isHost
                     ? "no player reached this host over the punched route"
                     : "the host did not answer over the punched route");
            return false;
        }
        if (_externalPump) _externalPump(5);
        else _udp->waitReadable(5);
    }
}

bool dialControlLink(UdpSock& socket, const Endpoint& advertised,
                     const Endpoint* punchRelay, int budgetMs,
                     UdpControlLink& link,
                     const std::function<bool(const ControlDialStatus&)>& onTick,
                     std::string& error,
                     ControlDialStatus* finalStatus) {
    autopunch::AutopunchSession punch;
    if (punchRelay != nullptr) {
        punch.configure(socket.boundPort(), *punchRelay);
        // host order: the network-order port from an Endpoint is silently wrong here
        punch.setTarget(advertised.sa.sin_addr.s_addr,
                        ntohs(advertised.sa.sin_port));
    }

    const uint64_t startMs = nowUs() / 1000ull;
    link.startClient(socket, advertised, startMs);
    link.setForeignSink(
        [&punch](const uint8_t* bytes, size_t length, const Endpoint& from) {
            punch.handleInbound(bytes, length, from, nowUs() / 1000ull);
        });
    // drop the punch sink before returning: a late relay answer would call through a dangling reference
    const auto detachPunch = [&link]() { link.setForeignSink({}); };

    const auto sendVia = [](void* context, const Endpoint& destination,
                            const void* bytes, size_t length) -> bool {
        return static_cast<UdpSock*>(context)->sendTo(destination, bytes,
                                                      length);
    };

    const auto buildStatus = [&](uint64_t elapsedMs) -> ControlDialStatus {
        ControlDialStatus status{};
        status.elapsedMs = elapsedMs;
        status.punchAvailable = punch.configured();
        status.peerMappingKnown = punch.havePeerMapping();
        status.mappingsReceived = punch.stats().mappingsReceived;
        status.mappingsRejected = punch.stats().mappingsRejected;
        status.mappingTargetMismatches =
            punch.stats().mappingTargetMismatches;
        status.mappingExternalPortAliases =
            punch.stats().mappingExternalPortAliases;
        status.mappingSameIpAlternates =
            punch.stats().mappingSameIpAlternates;
        status.lastMappingInternalPort =
            punch.stats().lastMappingInternalPort;
        status.lastMappingNatPort = punch.stats().lastMappingNatPort;
        status.lastMappingIpv4NetworkOrder =
            punch.stats().lastMappingIpv4NetworkOrder;
        status.punchesSent = punch.stats().punchesSent;
        status.sweepPunchesSent = punch.stats().sweepPunchesSent;
        status.punchesReceived = punch.stats().punchesReceived;
        status.shiftedPortProbesLearned =
            punch.stats().shiftedPortProbesLearned;
        return status;
    };

    Endpoint lastAddedMapping{};
    bool haveAddedMapping = false;
    uint64_t lastTickMs = startMs;
    for (;;) {
        const uint64_t nowMs = nowUs() / 1000ull;
        if (punch.configured()) punch.service(sendVia, &socket, nowMs);

        if (punch.havePeerMapping()
            && (!haveAddedMapping
                || !(lastAddedMapping == punch.peerMapping()))) {
            if (link.addHelloTarget(punch.peerMapping())) {
                lastAddedMapping = punch.peerMapping();
                haveAddedMapping = true;
            }
        }

        link.poll(5);
        if (link.established()) {
            if (finalStatus != nullptr)
                *finalStatus = buildStatus(nowUs() / 1000ull - startMs);
            error.clear();
            detachPunch();
            return true;
        }
        if (link.state() == UdpControlLink::State::Closed) {
            if (finalStatus != nullptr)
                *finalStatus = buildStatus(nowUs() / 1000ull - startMs);
            error = link.failureText().empty() ? "the control link closed"
                                               : link.failureText();
            detachPunch();
            return false;
        }

        const uint64_t elapsedMs = nowUs() / 1000ull - startMs;
        if (elapsedMs >= static_cast<uint64_t>(budgetMs)) break;

        if (onTick && nowMs - lastTickMs >= 100) {
            lastTickMs = nowMs;
            if (!onTick(buildStatus(elapsedMs))) {
                if (finalStatus != nullptr)
                    *finalStatus = buildStatus(nowUs() / 1000ull - startMs);
                error = "Cancelled";
                link.close();
                detachPunch();
                return false;
            }
        }
    }

    if (finalStatus != nullptr)
        *finalStatus = buildStatus(nowUs() / 1000ull - startMs);
    error = punch.stats().ownMappingsRejected > 0
            && !punch.havePeerMapping()
        ? "The host did not answer. This looks like your own internet address: "
          "a host in the same network has to be joined by its local address."
        : punchRelay != nullptr
        ? "The host did not answer. It may not be hosting, the address may be "
          "wrong, or neither network allowed a route between you."
        : "The host did not answer, and hole punching was unavailable.";
    link.close();
    detachPunch();
    return false;
}

void UdpControlListener::open(UdpSock& socket) {
    close();
    _udp = &socket;
}

void UdpControlListener::openInjected(UdpSock& socket, InjectedPump pump) {
    close();
    _udp = &socket;
    _injectedPump = std::move(pump);
}

void UdpControlListener::setInjectedPump(InjectedPump pump,
                                         InjectedWait wait) {
    _injectedPump = std::move(pump);
    _injectedWait = std::move(wait);
}

void UdpControlListener::close() {
    for (Slot& slot : _links)
        if (slot.link) slot.link->close();
    _links.clear();
    _udp = nullptr;
    _injectedPump = {};
    _injectedWait = {};
    _rejectedForCapacity = 0;
    _datagramsReceived = 0;
    _helloDatagramsReceived = 0;
    _foreignDatagramsReceived = 0;
}

void UdpControlListener::offerDatagram(const uint8_t* bytes, size_t length,
                                       const Endpoint& from) {
    if (_udp == nullptr || bytes == nullptr || length == 0) return;
    ++_datagramsReceived;
    dispatch(bytes, length, from, nowUs() / 1000ull);
}

void UdpControlListener::dispatch(const uint8_t* bytes, size_t length,
                                  const Endpoint& from, uint64_t nowMs) {
    for (Slot& slot : _links) {
        if (!slot.link) continue;
        if (slot.link->havePeer()
            && (slot.link->peer() == from || slot.link->greeted(from))) {
            if (slot.link->offerDatagram(bytes, length, from)) return;
            break;
        }
    }

    uint8_t type = 0;
    const uint8_t* body = nullptr;
    size_t bodyLen = 0;
    if (!unpackMsg(bytes, length, type, body, bodyLen)
        || type != MSG_LINK_HELLO || bodyLen != sizeof(LinkHello)) {
        ++_foreignDatagramsReceived;
        if (_foreign) _foreign(bytes, length, from);
        return;
    }
    ++_helloDatagramsReceived;

    LinkHello hello{};
    std::memcpy(&hello, body, sizeof(hello));
    for (Slot& slot : _links) {
        // a second link for the same nonce takes the slot the joiner is not talking to and negotiation times out
        if (slot.link && slot.link->ownsNonce(hello.nonce)) {
            slot.link->offerDatagram(bytes, length, from);
            return;
        }
    }

    if (_links.size() >= kLinkMaxPeers) {
        _rejectedForCapacity++;
        return;
    }

    Slot slot;
    slot.link = std::make_unique<UdpControlLink>();
    UdpControlLink* link = slot.link.get();
    link->startHostListen(*_udp, nowMs);
    link->expectPeer(from);
    link->setExternalPump([this](int waitMs) { pump(waitMs); });
    link->setForeignSink(_foreign);
    link->offerDatagram(bytes, length, from);
    _links.push_back(std::move(slot));
}

void UdpControlListener::pump(int waitMs) {
    if (_udp == nullptr) return;
    // links pump through us: without this a link inside recvMsgEx re-enters and drains the socket under its own loop
    if (_pumping) return;
    _pumping = true;

    if (_tick) _tick();
    if (_injectedPump) {
        _injectedPump(*this);
    } else {
        for (;;) {
            uint8_t buffer[2048];
            Endpoint from{};
            const int received = _udp->recvFrom(buffer, sizeof(buffer), from);
            if (received <= 0) break;
            offerDatagram(buffer, static_cast<size_t>(received), from);
        }
    }
    const uint64_t nowMs = nowMsOf();
    for (Slot& slot : _links) {
        if (!slot.link) continue;
        slot.link->service();
        // a dialer that gave up sends no goodbye and would hold one of the few slots for the whole idle limit
        if (!slot.claimed
            && slot.link->inboundSilenceMs(nowMs) > kLinkUnclaimedIdleMs)
            slot.link->close();
    }

    for (size_t i = _links.size(); i-- > 0;) {
        Slot& slot = _links[i];
        if (!slot.claimed && slot.link
            && slot.link->state() == UdpControlLink::State::Closed)
            _links.erase(_links.begin() + static_cast<ptrdiff_t>(i));
    }

    if (waitMs > 0) {
        if (_injectedPump) {
            if (_injectedWait) _injectedWait(waitMs);
            else std::this_thread::sleep_for(std::chrono::milliseconds(waitMs));
        } else {
            _udp->waitReadable(waitMs);
        }
    }
    _pumping = false;
}

UdpControlLink* UdpControlListener::acceptOne() {
    const uint64_t nowMs = nowMsOf();
    for (Slot& slot : _links) {
        if (!slot.claimed && slot.link && slot.link->established()
            && slot.link->inboundSilenceMs(nowMs) <= kLinkAcceptSilenceMs) {
            slot.claimed = true;
            return slot.link.get();
        }
    }
    return nullptr;
}

void UdpControlListener::release(UdpControlLink* link) {
    for (size_t i = 0; i < _links.size(); ++i) {
        if (_links[i].link.get() == link) {
            _links[i].link->close();
            _links.erase(_links.begin() + static_cast<ptrdiff_t>(i));
            return;
        }
    }
}

}
