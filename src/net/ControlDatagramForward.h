#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace qnet {

inline constexpr uint8_t kControlForwardMagic[4] = { 'Q', '9', 'C', 'F' };
inline constexpr size_t kControlForwardHeaderBytes = 12;
inline constexpr size_t kControlForwardMaxPayload = 1200;

inline bool isControlDatagram(const uint8_t* bytes, size_t length) {
    return bytes != nullptr && length >= 4
        && bytes[0] == 'Q' && bytes[1] == '9'
        && bytes[2] == '9' && bytes[3] == 'N';
}

inline bool isControlOrPunchDatagram(const uint8_t* bytes, size_t length) {
    if (bytes == nullptr) return false;
    if (isControlDatagram(bytes, length)) return true;
    return (length == 1 && bytes[0] == 0x00u) || length == 8;
}

inline size_t encodeControlForwardDatagram(
    uint32_t srcIpv4BE, uint16_t srcPortBE,
    const uint8_t* payload, size_t payloadLen,
    uint8_t* out, size_t outCap) {
    if (payload == nullptr || out == nullptr) return 0;
    if (payloadLen == 0 || payloadLen > kControlForwardMaxPayload) return 0;
    const size_t total = kControlForwardHeaderBytes + payloadLen;
    if (outCap < total) return 0;
    std::memcpy(out, kControlForwardMagic, sizeof(kControlForwardMagic));
    std::memcpy(out + 4, &srcIpv4BE, sizeof(srcIpv4BE));
    std::memcpy(out + 8, &srcPortBE, sizeof(srcPortBE));
    out[10] = static_cast<uint8_t>((payloadLen >> 8) & 0xFFu);
    out[11] = static_cast<uint8_t>(payloadLen & 0xFFu);
    std::memcpy(out + kControlForwardHeaderBytes, payload, payloadLen);
    return total;
}

inline bool decodeControlForwardDatagram(
    const uint8_t* frame, size_t frameLen,
    uint32_t& outSrcIpv4BE, uint16_t& outSrcPortBE,
    const uint8_t*& outPayload, size_t& outPayloadLen) {
    if (frame == nullptr || frameLen < kControlForwardHeaderBytes)
        return false;
    if (std::memcmp(frame, kControlForwardMagic,
                    sizeof(kControlForwardMagic)) != 0) {
        return false;
    }
    const size_t payloadLen =
        (static_cast<size_t>(frame[10]) << 8)
        | static_cast<size_t>(frame[11]);
    if (payloadLen == 0 || payloadLen > kControlForwardMaxPayload)
        return false;
    if (frameLen != kControlForwardHeaderBytes + payloadLen)
        return false;
    std::memcpy(&outSrcIpv4BE, frame + 4, sizeof(outSrcIpv4BE));
    std::memcpy(&outSrcPortBE, frame + 8, sizeof(outSrcPortBE));
    outPayload = frame + kControlForwardHeaderBytes;
    outPayloadLen = payloadLen;
    return true;
}

}
