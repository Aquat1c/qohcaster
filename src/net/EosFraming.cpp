#include "EosFraming.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace qnet::eos {

namespace {

uint64_t fnv1a64(const std::string& input) {
    uint64_t hash = 14695981039346656037ull;
    for (unsigned char c : input) {
        hash ^= static_cast<uint64_t>(c);
        hash *= 1099511628211ull;
    }
    return hash;
}

uint32_t readU32LE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0])
         | (static_cast<uint32_t>(p[1]) << 8)
         | (static_cast<uint32_t>(p[2]) << 16)
         | (static_cast<uint32_t>(p[3]) << 24);
}

void writeU32LE(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

}

std::string lobbyIdForAdvertisedEndpoint(const Endpoint& ep) {
    const std::string key = "qoh99-eos-v1:" + ep.str();
    const uint64_t hash = fnv1a64(key);
    char out[24];
    std::snprintf(out, sizeof(out), "q99_%016llx",
                  static_cast<unsigned long long>(hash));
    return std::string(out);
}

std::string spectatorLobbyIdForAdvertisedEndpoint(const Endpoint& ep) {
    const std::string key = "qoh99-eos-spec-v1:" + ep.str();
    const uint64_t hash = fnv1a64(key);
    char out[24];
    std::snprintf(out, sizeof(out), "q99s_%016llx",
                  static_cast<unsigned long long>(hash));
    return std::string(out);
}

bool isValidLobbyId(const std::string& lobbyId) {
    if (lobbyId.size() < 4 || lobbyId.size() > 64) return false;
    for (unsigned char c : lobbyId) {
        const bool ok = (c >= 'a' && c <= 'z')
                     || (c >= 'A' && c <= 'Z')
                     || (c >= '0' && c <= '9')
                     || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::vector<std::vector<uint8_t>> encodeControlChunks(uint8_t type,
                                                      const void* body,
                                                      size_t bodyLen) {
    if (bodyLen > kControlMaxMessageBytes) return {};
    if (bodyLen > 0 && body == nullptr) return {};

    std::vector<uint8_t> frame(kControlHeaderBytes + bodyLen);
    frame[0] = type;
    writeU32LE(frame.data() + 1, static_cast<uint32_t>(bodyLen));
    if (bodyLen > 0) std::memcpy(frame.data() + kControlHeaderBytes, body, bodyLen);

    std::vector<std::vector<uint8_t>> chunks;
    size_t offset = 0;
    while (offset < frame.size()) {
        const size_t n = (std::min)(kControlChunkPayload, frame.size() - offset);
        chunks.emplace_back(frame.begin() + static_cast<std::ptrdiff_t>(offset),
                            frame.begin() + static_cast<std::ptrdiff_t>(offset + n));
        offset += n;
    }
    return chunks;
}

bool ControlStreamDecoder::pushChunk(const uint8_t* data, size_t len,
                                     std::vector<TcpConn::Received>& out) {
    if (_failed) return false;
    if (len > 0 && data == nullptr) {
        _failed = true;
        _buffer.clear();
        return false;
    }
    if (len > kControlMaxMessageBytes + kControlHeaderBytes
        || _buffer.size() > (kControlMaxMessageBytes + kControlHeaderBytes) * 2u - len) {
        _failed = true;
        _buffer.clear();
        return false;
    }
    if (len > 0) _buffer.insert(_buffer.end(), data, data + len);

    size_t offset = 0;
    while (_buffer.size() - offset >= kControlHeaderBytes) {
        const uint8_t type = _buffer[offset];
        const uint32_t bodyLen = readU32LE(_buffer.data() + offset + 1);
        if (bodyLen > kControlMaxMessageBytes) {
            _failed = true;
            _buffer.clear();
            return false;
        }
        const size_t frameLen = kControlHeaderBytes + bodyLen;
        if (_buffer.size() - offset < frameLen) break;

        TcpConn::Received msg;
        msg.type = type;
        if (bodyLen > 0) {
            msg.body.assign(
                _buffer.begin() + static_cast<std::ptrdiff_t>(offset + kControlHeaderBytes),
                _buffer.begin() + static_cast<std::ptrdiff_t>(offset + frameLen));
        }
        out.push_back(std::move(msg));
        offset += frameLen;
    }

    if (offset > 0) {
        _buffer.erase(_buffer.begin(),
                      _buffer.begin() + static_cast<std::ptrdiff_t>(offset));
    }
    return true;
}

void ControlStreamDecoder::reset() {
    _buffer.clear();
    _failed = false;
}

}
