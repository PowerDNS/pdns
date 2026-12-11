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
#pragma once

#include "config.h"
#include "expected.hh"
#include "misc.hh"

#if defined(HAVE_BPF)
namespace dnsdist::bpf
{
enum class MapType : uint8_t
{
  Hash,
  Array,
  Trie,
  ProgArray,
  Xsk,
};

pdns::expected<FDWrapper, std::string> createMap(MapType type, size_t keySize, size_t valueSize, size_t maxEntries, bool prealloc = true, std::optional<std::string> path = std::nullopt);
pdns::expected<FDWrapper, std::string> createPinnedMapIfNotExists(MapType type, const std::string& path, size_t keySize, size_t valueSize, size_t maxEntries, bool prealloc);

[[nodiscard]] bool getNextMapKey(const FDWrapper& desc, const void* key, void* nextKey);

enum class MapUpdateOptions : uint8_t
{
  CreateOnly, // BPF_NOEXIST
  UpdateOnly, // BPF_EXIST
  CreateOrUpdate, // BPF_ANY
};

[[nodiscard]] pdns::expected<bool, std::string> updateMapEntry(const FDWrapper& desc, const void* key, const void* value, MapUpdateOptions options);
[[nodiscard]] pdns::expected<bool, std::string> lookupMapEntry(const FDWrapper& desc, const void* key, void* value);
[[nodiscard]] pdns::expected<bool, std::string> deleteMapEntry(const FDWrapper& desc, const void* key);

enum class ProgramType : uint8_t
{
  SocketFilter,
  XDP,
};

pdns::expected<FDWrapper, std::string> loadProgram(ProgramType type, const void* content, size_t contentSize);
}
#endif /* HAVE_BPF */
