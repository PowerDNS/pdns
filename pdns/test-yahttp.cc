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

#include "config.h"

#include <boost/test/unit_test.hpp>

#include <yahttp/yahttp.hpp>

BOOST_AUTO_TEST_SUITE(test_yahttp)

BOOST_AUTO_TEST_CASE(test_QueryParsing)
{
  const std::string payload{"GET / HTTP/1.1\r\nHost: powerdns.com\r\n\r\n"};

  YaHTTP::AsyncRequestLoader yarl{};
  YaHTTP::Request req{};

  yarl.initialize(&req);
  BOOST_REQUIRE(yarl.feed(payload));
  yarl.finalize();
}

BOOST_AUTO_TEST_CASE(test_ResponseParsing)
{
  const std::string body{"body"};
  const std::string payload{"HTTP/1.1 200 OK\r\nContent-type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body};

  YaHTTP::AsyncResponseLoader yarl{};
  YaHTTP::Response resp{};

  yarl.initialize(&resp);
  BOOST_REQUIRE(yarl.feed(payload));
  yarl.finalize();
}

BOOST_AUTO_TEST_CASE(test_ResponseParsing_SeparateStatusLine)
{
  const std::string body{"body"};
  const std::string statusLine{"HTTP/1.1 200 OK\r\n"};
  const std::string remaining{"Content-type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body};

  YaHTTP::AsyncResponseLoader yarl{};
  YaHTTP::Response resp{};

  yarl.initialize(&resp);
  BOOST_REQUIRE(!yarl.feed(statusLine));
  BOOST_REQUIRE(yarl.feed(remaining));
  yarl.finalize();
}

BOOST_AUTO_TEST_SUITE_END()
