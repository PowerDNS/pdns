/*
 * This file is part of PowerDNS or dnsdist.
 * Copyright -- PowerDNS.COM B.V. and its contributors
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of version 2 of the GNU General Public License as
 * published by the Free Software Foundation.
 *
 * In addition, for the avoidance of any doubt, permission is granted to
 * link this program with OpenSSL and to (re)distribute the binaries
 * produced as the result of such linking.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */
#ifndef BOOST_TEST_DYN_LINK
#define BOOST_TEST_DYN_LINK
#endif

#define BOOST_TEST_NO_MAIN

#include <boost/test/unit_test.hpp>

#include "doq-common.hh"

BOOST_AUTO_TEST_SUITE(doq_common)

#if defined(HAVE_DNS_OVER_QUIC) || defined(HAVE_DNS_OVER_HTTP3)

static void checkPBEqual(const PacketBuffer& pbA, const PacketBuffer& pbB)
{
  BOOST_CHECK_EQUAL(makeHexDump(std::string(pbA.begin(), pbA.end())), makeHexDump(std::string(pbB.begin(), pbB.end())));
}

static void checkPBNotEqual(const PacketBuffer& pbA, const PacketBuffer& pbB)
{
  BOOST_CHECK_NE(makeHexDump(std::string(pbA.begin(), pbA.end())), makeHexDump(std::string(pbB.begin(), pbB.end())));
}

BOOST_AUTO_TEST_CASE(test_fillRandom)
{
  PacketBuffer buffer;
  dnsdist::doq::fillRandom(buffer, 1U);
  BOOST_CHECK_EQUAL(buffer.size(), 1U);
  dnsdist::doq::fillRandom(buffer, 1U);
  BOOST_CHECK_EQUAL(buffer.size(), 2U);
}

BOOST_AUTO_TEST_CASE(test_getCID)
{
  auto result = dnsdist::doq::getCID();
  BOOST_REQUIRE(result.has_value());
  // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
  BOOST_CHECK_EQUAL(result.value().size(), dnsdist::doq::LOCAL_CONN_ID_LEN);
}

BOOST_AUTO_TEST_CASE(test_retryTokens)
{
  const auto now = time(nullptr);
  const auto retryTokenKey1 = dnsdist::crypto::authenticated::newKey(false);
  const auto retryTokenKey2 = dnsdist::crypto::authenticated::newKey(false);

  const auto dcid1 = dnsdist::doq::getCID();
  BOOST_REQUIRE(dcid1.has_value());
  const auto dcid2 = dnsdist::doq::getCID();
  BOOST_REQUIRE(dcid2.has_value());

  const ComboAddress addr1("192.0.2.1");
  const ComboAddress addr2("192.0.2.2");

  {
    /* check that we DO NOT get the same token for the same parameters */
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    const auto token1 = dnsdist::doq::mintToken(retryTokenKey1, *dcid1, addr1, now);
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    const auto token2 = dnsdist::doq::mintToken(retryTokenKey1, *dcid1, addr1, now);
    checkPBNotEqual(token1, token2);

    {
      /* check normal validation */
      auto validated = dnsdist::doq::validateToken(retryTokenKey1, token1, addr1, now);
      BOOST_REQUIRE(validated.has_value());
      // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
      checkPBEqual(validated.value(), dcid1.value());
      validated = dnsdist::doq::validateToken(retryTokenKey1, token2, addr1, now);
      BOOST_REQUIRE(validated.has_value());
      // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
      checkPBEqual(validated.value(), dcid1.value());
    }
    {
      /* too small token */
      PacketBuffer smallToken;
      dnsdist::doq::fillRandom(smallToken, token1.size() - 1U);
      auto validated = dnsdist::doq::validateToken(retryTokenKey2, smallToken, addr1, now);
      // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
      BOOST_REQUIRE(!validated.has_value());
    }
    {
      /* corrupted token */
      auto corruptedToken = token1;
      corruptedToken.at(0) ^= 1U;
      auto validated = dnsdist::doq::validateToken(retryTokenKey2, corruptedToken, addr1, now);
      BOOST_REQUIRE(!validated.has_value());
    }
    {
      /* wrong key */
      auto validated = dnsdist::doq::validateToken(retryTokenKey2, token1, addr1, now);
      BOOST_REQUIRE(!validated.has_value());
    }
    {
      /* wrong peer */
      auto validated = dnsdist::doq::validateToken(retryTokenKey1, token1, addr2, now);
      BOOST_REQUIRE(!validated.has_value());
    }
    {
      /* expired */
      auto validated = dnsdist::doq::validateToken(retryTokenKey1, token1, addr2, now + 61U);
      BOOST_REQUIRE(!validated.has_value());
    }
  }
}

BOOST_AUTO_TEST_CASE(test_resetTokens)
{
  PacketBuffer resetKey1;
  PacketBuffer resetKey2;
  dnsdist::doq::fillRandom(resetKey1, dnsdist::doq::s_resetTokenBytes);
  dnsdist::doq::fillRandom(resetKey2, dnsdist::doq::s_resetTokenBytes);
  const auto dcid1 = dnsdist::doq::getCID();
  BOOST_REQUIRE(dcid1.has_value());
  const auto dcid2 = dnsdist::doq::getCID();
  BOOST_REQUIRE(dcid2.has_value());

  // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
  auto resetToken1 = dnsdist::doq::computeResetToken(resetKey1, *dcid1);
  BOOST_REQUIRE(resetToken1.has_value());

  {
    /* exact same values */
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    auto resetToken2 = dnsdist::doq::computeResetToken(resetKey1, *dcid1);
    BOOST_REQUIRE(resetToken1.has_value());
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    checkPBEqual(resetToken1.value(), resetToken2.value());
  }

  {
    /* different connection ID */
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    auto resetToken2 = dnsdist::doq::computeResetToken(resetKey1, *dcid2);
    BOOST_REQUIRE(resetToken1.has_value());
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    checkPBNotEqual(resetToken1.value(), resetToken2.value());
  }

  {
    /* different key */
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    auto resetToken2 = dnsdist::doq::computeResetToken(resetKey2, *dcid1);
    BOOST_REQUIRE(resetToken1.has_value());
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    checkPBNotEqual(resetToken1.value(), resetToken2.value());
  }

  {
    /* too small incoming packet */
    PacketBuffer packet;
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    auto result = dnsdist::doq::getStatelessResetPacket(resetKey1, *dcid1, packet);
    BOOST_CHECK(!result);
  }

  auto checkValidResetPacket = [](const PacketBuffer& packet, const PacketBuffer& resetToken) {
    BOOST_CHECK_EQUAL((packet.at(0) & (1U << 6U)) >> 6U, 1U);
    BOOST_CHECK_EQUAL((packet.at(0) & (1U << 7U)) >> 7U, 1U);
    BOOST_REQUIRE_GT(packet.size(), dnsdist::doq::s_resetTokenBytes + 5U + dnsdist::doq::LOCAL_CONN_ID_LEN);
    BOOST_CHECK_EQUAL(memcmp(resetToken.data(), &packet.at(packet.size() - dnsdist::doq::s_resetTokenBytes), dnsdist::doq::s_resetTokenBytes), 0U);
  };

  {
    /* incoming packet smaller than 43 bytes (RFC 9000 section 10.3) */
    PacketBuffer packet;
    const size_t initialSize = 42U;
    dnsdist::doq::fillRandom(packet, initialSize);
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    auto result = dnsdist::doq::getStatelessResetPacket(resetKey1, *dcid1, packet);
    BOOST_CHECK(result);
    BOOST_CHECK_EQUAL(packet.size(), initialSize - 1U);
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    const auto token = dnsdist::doq::computeResetToken(resetKey1, *dcid1);
    BOOST_REQUIRE(token.has_value());
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    checkValidResetPacket(packet, token.value());
  }

  {
    /* incoming packet equal to 43 bytes (RFC 9000 section 10.3) */
    PacketBuffer packet;
    const size_t initialSize = 43U;
    dnsdist::doq::fillRandom(packet, initialSize);
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    auto result = dnsdist::doq::getStatelessResetPacket(resetKey1, *dcid1, packet);
    BOOST_CHECK(result);
    BOOST_CHECK_EQUAL(packet.size(), initialSize - 1U);
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    const auto token = dnsdist::doq::computeResetToken(resetKey1, *dcid1);
    BOOST_REQUIRE(token.has_value());
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    checkValidResetPacket(packet, token.value());
  }

  {
    /* incoming packet larger than 43 bytes (RFC 9000 section 10.3) */
    PacketBuffer packet;
    const size_t initialSize = 44U;
    dnsdist::doq::fillRandom(packet, initialSize);
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    auto result = dnsdist::doq::getStatelessResetPacket(resetKey1, *dcid1, packet);
    BOOST_CHECK(result);
    BOOST_CHECK_LT(packet.size(), initialSize);
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    const auto token = dnsdist::doq::computeResetToken(resetKey1, *dcid1);
    BOOST_REQUIRE(token.has_value());
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): we required it before
    checkValidResetPacket(packet, token.value());
  }
}

#endif /* defined(HAVE_DNS_OVER_QUIC) || defined(HAVE_DNS_OVER_HTTP3) */

BOOST_AUTO_TEST_SUITE_END();
