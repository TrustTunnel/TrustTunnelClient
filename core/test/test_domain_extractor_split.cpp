// Regression test for AG-63112.
//
// The anti-DPI "Split TLS record in the middle of SNI" mode rewrites one TLS
// ClientHello record into two records: the first record ends in the middle of
// the SNI host name, and the second record holds the rest of the same
// ClientHello handshake message.
//
// The SNI scanner (DomainExtractor) must reassemble the handshake message
// across the two record payloads and find the host name. Before the fix it
// gave up on the first record and returned DES_NOTFOUND.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "vpn/internal/domain_extractor.h"

using namespace ag;

namespace {

constexpr size_t TLS_RECORD_HEADER_SIZE = 5;

// Build a minimal TLS ClientHello record with one SNI extension.
// Returns [ContentType(1)][Version(2)][Length(2)][Handshake...].
std::vector<uint8_t> build_client_hello(const std::string &hostname) {
    std::vector<uint8_t> sni_ext;
    uint16_t name_len = static_cast<uint16_t>(hostname.size());
    uint16_t list_len = static_cast<uint16_t>(1 + 2 + name_len);
    uint16_t ext_len = static_cast<uint16_t>(2 + list_len);

    sni_ext.push_back(0x00);
    sni_ext.push_back(0x00);
    sni_ext.push_back(static_cast<uint8_t>((ext_len >> 8) & 0xFF));
    sni_ext.push_back(static_cast<uint8_t>(ext_len & 0xFF));
    sni_ext.push_back(static_cast<uint8_t>((list_len >> 8) & 0xFF));
    sni_ext.push_back(static_cast<uint8_t>(list_len & 0xFF));
    sni_ext.push_back(0x00);
    sni_ext.push_back(static_cast<uint8_t>((name_len >> 8) & 0xFF));
    sni_ext.push_back(static_cast<uint8_t>(name_len & 0xFF));
    sni_ext.insert(sni_ext.end(), hostname.begin(), hostname.end());

    std::vector<uint8_t> extensions = sni_ext;
    uint16_t extensions_len = static_cast<uint16_t>(extensions.size());

    std::vector<uint8_t> ch_body;
    ch_body.push_back(0x03);
    ch_body.push_back(0x03);
    ch_body.insert(ch_body.end(), 32, 0xAB);
    ch_body.push_back(0x00);
    ch_body.push_back(0x00);
    ch_body.push_back(0x02);
    ch_body.push_back(0x00);
    ch_body.push_back(0x2F);
    ch_body.push_back(0x01);
    ch_body.push_back(0x00);
    ch_body.push_back(static_cast<uint8_t>((extensions_len >> 8) & 0xFF));
    ch_body.push_back(static_cast<uint8_t>(extensions_len & 0xFF));
    ch_body.insert(ch_body.end(), extensions.begin(), extensions.end());

    std::vector<uint8_t> handshake;
    handshake.push_back(0x01);
    uint32_t ch_len = static_cast<uint32_t>(ch_body.size());
    handshake.push_back(static_cast<uint8_t>((ch_len >> 16) & 0xFF));
    handshake.push_back(static_cast<uint8_t>((ch_len >> 8) & 0xFF));
    handshake.push_back(static_cast<uint8_t>(ch_len & 0xFF));
    handshake.insert(handshake.end(), ch_body.begin(), ch_body.end());

    std::vector<uint8_t> record;
    record.push_back(0x16);
    record.push_back(0x03);
    record.push_back(0x01);
    uint16_t rec_len = static_cast<uint16_t>(handshake.size());
    record.push_back(static_cast<uint8_t>((rec_len >> 8) & 0xFF));
    record.push_back(static_cast<uint8_t>(rec_len & 0xFF));
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

// Split one TLS record into two at the middle of the SNI host name, exactly as
// the anti-DPI "Split TLS record in the middle of SNI" mode does: insert a new
// TLS record header at the split position and fix both record lengths.
// Returns the split buffer and the position of the inserted record header.
std::pair<std::vector<uint8_t>, size_t> split_middle_of_sni(
        const std::vector<uint8_t> &record, const std::string &hostname) {
    auto it = std::search(record.begin(), record.end(), hostname.begin(), hostname.end());
    size_t host_offset = static_cast<size_t>(it - record.begin());
    size_t split_abs = host_offset + hostname.size() / 2;
    size_t body_pos = split_abs - TLS_RECORD_HEADER_SIZE;

    uint8_t content_type = record[0];
    uint16_t orig_version = (static_cast<uint16_t>(record[1]) << 8) | record[2];
    uint16_t orig_length = (static_cast<uint16_t>(record[3]) << 8) | record[4];
    if (body_pos == 0 || body_pos > orig_length) {
        return {{}, 0};
    }

    std::vector<uint8_t> data = record;
    size_t insert_pos = TLS_RECORD_HEADER_SIZE + body_pos;
    data.insert(
            data.begin() + static_cast<std::vector<uint8_t>::difference_type>(insert_pos), TLS_RECORD_HEADER_SIZE, 0);

    data[insert_pos + 0] = content_type;
    data[insert_pos + 1] = static_cast<uint8_t>((orig_version >> 8) & 0xFF);
    data[insert_pos + 2] = static_cast<uint8_t>(orig_version & 0xFF);
    uint16_t second_len = orig_length - static_cast<uint16_t>(body_pos);
    data[insert_pos + 3] = static_cast<uint8_t>((second_len >> 8) & 0xFF);
    data[insert_pos + 4] = static_cast<uint8_t>(second_len & 0xFF);
    data[3] = static_cast<uint8_t>((body_pos >> 8) & 0xFF);
    data[4] = static_cast<uint8_t>(body_pos & 0xFF);
    return {std::move(data), insert_pos};
}

} // namespace

// Control: the same ClientHello in a single TLS record is parsed correctly.
TEST(DomainExtractorSplitSni, UnsplitClientHelloControl) {
    const std::string host = "www.example.com";
    std::vector<uint8_t> record = build_client_hello(host);

    DomainExtractor extractor;
    DomainExtractorResult r = extractor.proceed(DEPD_OUTGOING, IPPROTO_TCP, record.data(), record.size());

    EXPECT_EQ(r.status, DES_FOUND);
    EXPECT_EQ(r.domain, host);
}

// The split ClientHello arrives in one buffer that holds both TLS records.
TEST(DomainExtractorSplitSni, SplitMiddleOfSniInOneBuffer) {
    const std::string host = "www.example.com";
    std::vector<uint8_t> record = build_client_hello(host);
    auto [split, second_hdr] = split_middle_of_sni(record, host);
    ASSERT_GE(second_hdr, TLS_RECORD_HEADER_SIZE + 1u);

    DomainExtractor extractor;
    DomainExtractorResult r = extractor.proceed(DEPD_OUTGOING, IPPROTO_TCP, split.data(), split.size());

    EXPECT_EQ(r.status, DES_FOUND);
    EXPECT_EQ(r.domain, host);
}

// The two split TLS records arrive in two consecutive TCP segments.
TEST(DomainExtractorSplitSni, SplitMiddleOfSniInTwoSegments) {
    const std::string host = "www.example.com";
    std::vector<uint8_t> record = build_client_hello(host);
    auto [split, second_hdr] = split_middle_of_sni(record, host);
    ASSERT_GE(second_hdr, TLS_RECORD_HEADER_SIZE + 1u);

    DomainExtractor extractor;
    DomainExtractorResult r1 = extractor.proceed(DEPD_OUTGOING, IPPROTO_TCP, split.data(), second_hdr);
    ASSERT_EQ(r1.status, DES_WANT_MORE) << "scanner must wait for the rest of the split handshake";

    DomainExtractorResult r2 =
            extractor.proceed(DEPD_OUTGOING, IPPROTO_TCP, split.data() + second_hdr, split.size() - second_hdr);

    EXPECT_EQ(r2.status, DES_FOUND);
    EXPECT_EQ(r2.domain, host);
}
