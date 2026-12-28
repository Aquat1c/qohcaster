#pragma once

#include "Protocol.h"
#include "Sockets.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace qnet::eos {

inline constexpr size_t kMaxPacketBytes = 1170;
inline constexpr size_t kControlChunkPayload = 1100;
inline constexpr size_t kControlHeaderBytes = 5;
inline constexpr size_t kControlMaxMessageBytes = 65536;

std::string lobbyIdForAdvertisedEndpoint(const Endpoint& ep);

std::string spectatorLobbyIdForAdvertisedEndpoint(const Endpoint& ep);

bool isValidLobbyId(const std::string& lobbyId);

std::vector<std::vector<uint8_t>> encodeControlChunks(uint8_t type,
                                                      const void* body,
                                                      size_t bodyLen);

class ControlStreamDecoder {
public:
    bool pushChunk(const uint8_t* data, size_t len,
                   std::vector<TcpConn::Received>& out);
    void reset();
    bool failed() const { return _failed; }

private:
    std::vector<uint8_t> _buffer;
    bool _failed = false;
};

}
