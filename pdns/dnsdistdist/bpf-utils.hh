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

struct bpf_object;

#if defined(HAVE_EBPF) || defined(HAVE_XSK)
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

/* Loads a BPF program in kernel space. This function uses direct syscall loading, without using libbpf, and thus does
   not handle setting up maps. See the loadProgramWithMaps() function below. */
pdns::expected<FDWrapper, std::string> loadProgramWithoutMaps(ProgramType type, const void* content, size_t contentSize);

#if defined(HAVE_LIBBPF)
using BPFObjectPtr = std::unique_ptr<bpf_object, void (*)(bpf_object*)>;
struct BPFProgramData
{
  /* This object needs to exist as long as the related program is in use. */
  BPFObjectPtr d_objPtr{nullptr, nullptr};
  FDWrapper d_programDescriptor{};
};

/* Loads a BPF program in kernel space via libbpf, creating and pinning maps if needed. */
pdns::expected<BPFProgramData, std::string> loadProgramWithMaps(ProgramType type, const void* content, size_t contentSize, const std::string& mapPinningPath);
#if defined(HAVE_XSK)
pdns::expected<bool, std::string> attachXSKProgramToInterface(const FDWrapper& desc, const std::string& itfName, bool forceGeneric);
#endif /* HAVE_XSK */
#endif /* HAVE_LIBBPF */
}
#endif /* HAVE_EBPF || HAVE_XSK */
