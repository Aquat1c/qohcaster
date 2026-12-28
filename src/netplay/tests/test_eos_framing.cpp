#include "TestHarness.h"

#include "net/EosFraming.h"
#include "net/Sockets.h"

#include <cstdint>
#include <string>
#include <vector>

namespace {

qnet::Endpoint makeEp(const char* ip, uint16_t port) {
    qnet::Endpoint ep{};
    qnet::Endpoint::parse(ip, port, ep);
    return ep;
}

}

QNP_TEST(EosFramingLobbyIdIsDeterministicAndValid) {
    const qnet::Endpoint a = makeEp("91.214.211.2", 10800);
    const qnet::Endpoint b = makeEp("91.214.211.2", 10800);
    const qnet::Endpoint c = makeEp("91.214.211.2", 10801);
    const qnet::Endpoint d = makeEp("89.253.4.251", 10800);

    const std::string idA = qnet::eos::lobbyIdForAdvertisedEndpoint(a);
    const std::string idB = qnet::eos::lobbyIdForAdvertisedEndpoint(b);
    const std::string idC = qnet::eos::lobbyIdForAdvertisedEndpoint(c);
    const std::string idD = qnet::eos::lobbyIdForAdvertisedEndpoint(d);

    const std::string specA = qnet::eos::spectatorLobbyIdForAdvertisedEndpoint(a);
    const std::string specB = qnet::eos::spectatorLobbyIdForAdvertisedEndpoint(b);
    const std::string specC = qnet::eos::spectatorLobbyIdForAdvertisedEndpoint(c);

    QNP_CHECK(idA == idB);
    QNP_CHECK(idA.size() == 20u);
    QNP_CHECK(idA.rfind("q99_", 0) == 0);
    QNP_CHECK(qnet::eos::isValidLobbyId(idA));
    QNP_CHECK(idA != idC);
    QNP_CHECK(idA != idD);

    QNP_CHECK(specA == specB);
    QNP_CHECK(specA.size() == 21u);
    QNP_CHECK(specA.rfind("q99s_", 0) == 0);
    QNP_CHECK(qnet::eos::isValidLobbyId(specA));
    QNP_CHECK(specA != idA);
    QNP_CHECK(specA != specC);
}

QNP_TEST(EosFramingSingleAndEmptyMessages) {
    qnet::eos::ControlStreamDecoder dec;
    std::vector<qnet::TcpConn::Received> out;

    const auto emptyChunks = qnet::eos::encodeControlChunks(0x12, nullptr, 0);
    QNP_CHECK(emptyChunks.size() == 1u);
    QNP_CHECK(emptyChunks[0].size() == qnet::eos::kControlHeaderBytes);
    QNP_CHECK(dec.pushChunk(emptyChunks[0].data(), emptyChunks[0].size(), out));
    QNP_CHECK(out.size() == 1u);
    QNP_CHECK(out[0].type == 0x12);
    QNP_CHECK(out[0].body.empty());

    const std::string payload = "hello-eos";
    const auto smallChunks =
        qnet::eos::encodeControlChunks(0x34, payload.data(), payload.size());
    QNP_CHECK(smallChunks.size() == 1u);
    QNP_CHECK(smallChunks[0].size() <= qnet::eos::kControlChunkPayload);
    out.clear();
    QNP_CHECK(dec.pushChunk(smallChunks[0].data(), smallChunks[0].size(), out));
    QNP_CHECK(out.size() == 1u);
    QNP_CHECK(out[0].type == 0x34);
    QNP_CHECK(out[0].body.size() == payload.size());
    QNP_CHECK(std::string(out[0].body.begin(), out[0].body.end()) == payload);
}

QNP_TEST(EosFramingMultiChunkAndSplitHeaderRoundTrip) {
    std::vector<uint8_t> big(4096);
    for (size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);

    const auto chunks = qnet::eos::encodeControlChunks(0x55, big.data(), big.size());
    QNP_CHECK(chunks.size() == 4u);
    for (const auto& c : chunks) {
        QNP_CHECK(!c.empty());
        QNP_CHECK(c.size() <= qnet::eos::kControlChunkPayload);
        QNP_CHECK(c.size() <= qnet::eos::kMaxPacketBytes);
    }

    qnet::eos::ControlStreamDecoder dec;
    std::vector<qnet::TcpConn::Received> out;
    for (size_t i = 0; i < chunks.size(); ++i) {
        QNP_CHECK(dec.pushChunk(chunks[i].data(), chunks[i].size(), out));
        if (i + 1 < chunks.size()) QNP_CHECK(out.empty());
    }
    QNP_CHECK(out.size() == 1u);
    QNP_CHECK(out[0].type == 0x55);
    QNP_CHECK(out[0].body == big);

    std::vector<uint8_t> combined;
    const auto m1 = qnet::eos::encodeControlChunks(0x01, "abc", 3);
    const auto m2 = qnet::eos::encodeControlChunks(0x02, "defg", 4);
    combined.insert(combined.end(), m1[0].begin(), m1[0].end());
    combined.insert(combined.end(), m2[0].begin(), m2[0].end());

    dec.reset();
    out.clear();
    for (uint8_t b : combined)
        QNP_CHECK(dec.pushChunk(&b, 1, out));
    QNP_CHECK(out.size() == 2u);
    QNP_CHECK(out[0].type == 0x01);
    QNP_CHECK(std::string(out[0].body.begin(), out[0].body.end()) == "abc");
    QNP_CHECK(out[1].type == 0x02);
    QNP_CHECK(std::string(out[1].body.begin(), out[1].body.end()) == "defg");
}

QNP_TEST(EosFramingRejectsOversizedMessage) {
    const std::vector<uint8_t> tooBig(qnet::eos::kControlMaxMessageBytes + 1, 0);
    QNP_CHECK(qnet::eos::encodeControlChunks(0x01, tooBig.data(), tooBig.size()).empty());

    const uint8_t badHeader[5] = { 0x01, 0xFF, 0xFF, 0xFF, 0x00 };
    qnet::eos::ControlStreamDecoder dec;
    std::vector<qnet::TcpConn::Received> out;
    QNP_CHECK(!dec.pushChunk(badHeader, sizeof(badHeader), out));
    QNP_CHECK(dec.failed());
    QNP_CHECK(!dec.pushChunk(badHeader, 1, out));
}
