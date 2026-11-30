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
#include <cstdint>
#include <yahttp/yahttp.hpp>

bool g_slogStructured{false};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  try {
    YaHTTP::AsyncRequestLoader yarl;
    YaHTTP::Request req;

    yarl.initialize(&req);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    bool finished = yarl.feed(std::string(reinterpret_cast<const char*>(data), size));
    if (finished) {
      yarl.finalize();
    }
  }
  // NOLINTNEXTLINE(bugprone-empty-catch)
  catch (const YaHTTP::ParseError& e) {
  }
  // NOLINTNEXTLINE(bugprone-empty-catch)
  catch (const std::exception& e) {
  }
  // NOLINTNEXTLINE(bugprone-empty-catch)
  catch (...) {
  }

  try {
    YaHTTP::AsyncResponseLoader yarl;
    YaHTTP::Response resp;

    yarl.initialize(&resp);
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    bool finished = yarl.feed(std::string(reinterpret_cast<const char*>(data), size));
    if (finished) {
      yarl.finalize();
    }
  }
  // NOLINTNEXTLINE(bugprone-empty-catch)
  catch (const YaHTTP::ParseError& e) {
  }
  // NOLINTNEXTLINE(bugprone-empty-catch)
  catch (const std::exception& e) {
  }
  // NOLINTNEXTLINE(bugprone-empty-catch)
  catch (...) {
  }

  return 0;
}
