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
#include "bpf-utils.hh"

#if defined(HAVE_EBPF) || defined(HAVE_XSK)
#include <net/if.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#if defined(HAVE_LIBBPF)
#include <bpf/libbpf.h>
#endif /* HAVE_LIBBPF */

namespace dnsdist::bpf
{
static __u64 ptr_to_u64(const void* ptr)
{
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast,modernize-avoid-c-style-cast)
  return (__u64)(unsigned long)ptr;
}

/* these can be static as they are not declared in libbpf.h: */
static int bpf_pin_map(int descriptor, const std::string& path)
{
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.bpf_fd = descriptor;
  attr.pathname = ptr_to_u64(path.c_str());
  return static_cast<int>(syscall(SYS_bpf, BPF_OBJ_PIN, &attr, sizeof(attr)));
}

static int bpf_load_pinned_map(const std::string& path)
{
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.pathname = ptr_to_u64(path.c_str());
  return static_cast<int>(syscall(SYS_bpf, BPF_OBJ_GET, &attr, sizeof(attr)));
}

[[nodiscard]] static pdns::expected<bool, std::string> bpf_check_map_sizes(int descriptor, uint32_t expectedKeySize, uint32_t expectedValueSize)
{
  bpf_map_info info{};
  memset(&info, 0, sizeof(info));

  bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.info.bpf_fd = descriptor;
  attr.info.info_len = sizeof(info);
  attr.info.info = ptr_to_u64(&info);

  auto err = static_cast<int>(syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)));
  if (err != 0) {
    return pdns::unexpected<std::string>("Error checking the size of eBPF map: " + stringerror());
  }
  if (attr.info.info_len != sizeof(info)) {
    return pdns::unexpected<std::string>("Error checking the size of eBPF map: invalid info size returned");
  }
  if (info.key_size != expectedKeySize) {
    return pdns::unexpected<std::string>("Error checking the size of eBPF map: key size mismatch (" + std::to_string(info.key_size) + " VS " + std::to_string(expectedKeySize) + ")");
  }
  if (info.value_size != expectedValueSize) {
    return pdns::unexpected<std::string>("Error checking the size of eBPF map: value size mismatch (" + std::to_string(info.value_size) + " VS " + std::to_string(expectedValueSize) + ")");
  }
  return true;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static int bpf_create_map(enum bpf_map_type map_type, int key_size, int value_size,
                          int max_entries, int map_flags)
{
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.map_type = map_type;
  attr.key_size = key_size;
  attr.value_size = value_size;
  attr.max_entries = max_entries;
  attr.map_flags = map_flags;
  return static_cast<int>(syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr)));
}

static int bpf_update_elem(int descriptor, const void* key, const void* value, unsigned long long flags)
{
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.map_fd = descriptor;
  attr.key = ptr_to_u64(key);
  attr.value = ptr_to_u64(value);
  attr.flags = flags;
  return static_cast<int>(syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)));
}

static int bpf_lookup_elem(int descriptor, const void* key, void* value)
{
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.map_fd = descriptor;
  attr.key = ptr_to_u64(key);
  attr.value = ptr_to_u64(value);
  return static_cast<int>(syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)));
}

static int bpf_delete_elem(int descriptor, const void* key)
{
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.map_fd = descriptor;
  attr.key = ptr_to_u64(key);
  return static_cast<int>(syscall(SYS_bpf, BPF_MAP_DELETE_ELEM, &attr, sizeof(attr)));
}

static int bpf_get_next_key(int descriptor, const void* key, void* next_key)
{
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.map_fd = descriptor;
  attr.key = ptr_to_u64(key);
  attr.next_key = ptr_to_u64(next_key);
  return static_cast<int>(syscall(SYS_bpf, BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr)));
}

static int bpf_prog_load(enum bpf_prog_type prog_type,
                         const struct bpf_insn* insns, size_t prog_len,
                         const char* license, int kern_version)
{
  std::array<char, 65535> log_buf{};
  union bpf_attr attr{};
  memset(&attr, 0, sizeof(attr));
  attr.prog_type = prog_type;
  // NOLINTNEXTLINE(modernize-avoid-c-style-cast)
  attr.insns = ptr_to_u64((void*)insns);
  attr.insn_cnt = static_cast<int>(prog_len / sizeof(struct bpf_insn));
  // NOLINTNEXTLINE(modernize-avoid-c-style-cast)
  attr.license = ptr_to_u64((void*)license);
  attr.log_buf = ptr_to_u64(log_buf.data());
  attr.log_size = log_buf.size();
  attr.log_level = 1;
  /* assign one field outside of struct init to make sure any
   * padding is zero initialized
   */
  attr.kern_version = kern_version;

  long res = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
  if (res == -1) {
    if (errno == ENOSPC) {
      /* not enough space in the log buffer */
      attr.log_level = 0;
      attr.log_size = 0;
      attr.log_buf = ptr_to_u64(nullptr);
      res = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
      if (res != -1) {
        return static_cast<int>(res);
      }
    }
    throw std::runtime_error("Error loading BPF program: (" + stringerror() + "):\n" + std::string(log_buf.data(), log_buf.size()));
  }
  return static_cast<int>(res);
}

[[nodiscard]] static pdns::expected<bpf_map_type, std::string> convertMapType(MapType type)
{
  switch (type) {
  case MapType::Hash:
    return BPF_MAP_TYPE_HASH;
  case MapType::Array:
    return BPF_MAP_TYPE_ARRAY;
  case MapType::Trie:
    return BPF_MAP_TYPE_LPM_TRIE;
  case MapType::ProgArray:
    return BPF_MAP_TYPE_PROG_ARRAY;
  case MapType::Xsk:
    return BPF_MAP_TYPE_XSKMAP;
  }
  return pdns::unexpected<std::string>("Unsupported BPF map type: " + std::to_string(static_cast<int>(type)));
}

pdns::expected<FDWrapper, std::string> createMap(MapType type, size_t keySize, size_t valueSize, size_t maxEntries, bool prealloc, std::optional<std::string> path)
{
  auto mapType = convertMapType(type);
  if (!mapType.has_value()) {
    return pdns::unexpected<std::string>(mapType.error());
  }

  auto desc = FDWrapper(bpf_create_map(mapType.value(), static_cast<int>(keySize), static_cast<int>(valueSize), static_cast<int>(maxEntries), prealloc ? 0 : BPF_F_NO_PREALLOC));
  if (desc.getHandle() == -1) {
    return pdns::unexpected<std::string>("Error creating a BPF map of size " + std::to_string(maxEntries) + ": " + stringerror());
  }

  if (path.has_value() && !path.value().empty() && bpf_pin_map(desc.getHandle(), path.value()) != 0) {
    return pdns::unexpected<std::string>("Unable to pin map to path '" + path.value() + "': " + stringerror());
  }

  return desc;
}

pdns::expected<FDWrapper, std::string> createPinnedMapIfNotExists(MapType type, const std::string& path, size_t keySize, size_t valueSize, size_t maxEntries, bool prealloc)
{
  auto desc = FDWrapper(bpf_load_pinned_map(path));
  if (desc.getHandle() != -1) {
    /* sanity checks: key and value size */
    auto check = bpf_check_map_sizes(desc.getHandle(), keySize, valueSize);
    if (!check.has_value()) {
      return pdns::unexpected<std::string>(check.error());
    }

    return desc;
  }

  return createMap(type, keySize, valueSize, maxEntries, prealloc, path);
}

bool getNextMapKey(const FDWrapper& desc, const void* key, void* nextKey)
{
  return bpf_get_next_key(desc.getHandle(), key, nextKey) == 0;
}

[[nodiscard]] static pdns::expected<uint64_t, std::string> convertMapUpdateOptions(MapUpdateOptions options)
{
  switch (options) {
  case MapUpdateOptions::CreateOnly:
    return BPF_NOEXIST;
  case MapUpdateOptions::UpdateOnly:
    return BPF_EXIST;
  case MapUpdateOptions::CreateOrUpdate:
    return BPF_ANY;
  }
  return pdns::unexpected<std::string>("Unsupported BPF update map option: " + std::to_string(static_cast<int>(options)));
}

[[nodiscard]] pdns::expected<bool, std::string> updateMapEntry(const FDWrapper& desc, const void* key, const void* value, MapUpdateOptions options)
{
  auto updateOpt = convertMapUpdateOptions(options);
  if (!updateOpt.has_value()) {
    return pdns::unexpected<std::string>(updateOpt.error());
  }
  auto res = bpf_update_elem(desc.getHandle(), key, value, updateOpt.value());
  if (res != 0) {
    return pdns::unexpected<std::string>(stringerror());
  }
  return true;
}

[[nodiscard]] pdns::expected<bool, std::string> lookupMapEntry(const FDWrapper& desc, const void* key, void* value)
{
  auto res = bpf_lookup_elem(desc.getHandle(), key, value);
  if (res == -1) {
    auto savederrno = errno;
    if (errno == ENOENT) {
      return false;
    }
    return pdns::unexpected<std::string>(stringerror(savederrno));
  }
  return true;
}

[[nodiscard]] pdns::expected<bool, std::string> deleteMapEntry(const FDWrapper& desc, const void* key)
{
  auto res = bpf_delete_elem(desc.getHandle(), key);
  if (res == -1) {
    auto savederrno = errno;
    if (errno == ENOENT) {
      return false;
    }
    return pdns::unexpected<std::string>(stringerror(savederrno));
  }
  return true;
}

[[nodiscard]] static pdns::expected<bpf_prog_type, std::string> convertProgType(ProgramType type)
{
  switch (type) {
  case ProgramType::SocketFilter:
    return BPF_PROG_TYPE_SOCKET_FILTER;
  case ProgramType::XDP:
    return BPF_PROG_TYPE_XDP;
  }
  return pdns::unexpected<std::string>("Unsupported BPF program type: " + std::to_string(static_cast<int>(type)));
}

pdns::expected<FDWrapper, std::string> loadProgramWithoutMaps(ProgramType type, const void* content, size_t contentSize)
{
  auto programType = convertProgType(type);
  if (!programType.has_value()) {
    return pdns::unexpected<std::string>(programType.error());
  }

  try {
    auto descriptor = FDWrapper(bpf_prog_load(programType.value(),
                                              // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
                                              reinterpret_cast<const bpf_insn*>(content),
                                              contentSize,
                                              "GPL",
                                              0));
    if (descriptor.getHandle() == -1) {
      return pdns::unexpected<std::string>("Error loading BPF filter: " + stringerror());
    }

    return descriptor;
  }
  catch (const std::exception& exp) {
    return pdns::unexpected<std::string>(exp.what());
  }
}

#if defined(HAVE_LIBBPF)
pdns::expected<BPFProgramData, std::string> loadProgramWithMaps(ProgramType type, const void* content, size_t contentSize, const std::string& mapPinningPath)
{
  auto programType = convertProgType(type);
  if (!programType.has_value()) {
    return pdns::unexpected<std::string>(programType.error());
  }

  bpf_object_open_opts opts{};
  opts.sz = sizeof(opts);
  if (!mapPinningPath.empty()) {
    opts.pin_root_path = mapPinningPath.c_str();
  }
  auto obj = std::unique_ptr<bpf_object, decltype(&bpf_object__close)>(bpf_object__open_mem(content, contentSize, &opts), bpf_object__close);
  if (obj == nullptr) {
    return pdns::unexpected<std::string>("Error opening XDP program: " + stringerror());
  }

  bpf_program* program = nullptr;
  bpf_program* mainProgram = nullptr;
  bpf_object__for_each_program(program, obj.get())
  {
    bpf_program__set_type(program, programType.value());
    if (mainProgram == nullptr) {
      mainProgram = program;
    }
  }

  if (mainProgram == nullptr) {
    return pdns::unexpected<std::string>("No program found in XDP object");
  }

  auto ret = bpf_object__load(obj.get());
  if (ret != 0) {
    return pdns::unexpected<std::string>("Error loading XDP program: " + stringerror());
  }

  /* be careful, this descriptor is owned by the bpf_object */
  auto desc = bpf_program__fd(mainProgram);
  if (desc == -1) {
    return pdns::unexpected<std::string>("Unable to get XDP program descriptor");
  }

  return BPFProgramData{std::move(obj), desc};
}

#if defined(HAVE_XSK)
pdns::expected<bool, std::string> attachXSKProgramToInterface(int desc, const std::string& itfName, bool forceGeneric)
{
  auto itfIndex = if_nametoindex(itfName.c_str());
  if (itfIndex == 0) {
    return pdns::unexpected<std::string>("Unable to get the index of the network interface named: '" + itfName + "': " + stringerror());
  }

  uint32_t flags = forceGeneric ? XDP_FLAGS_SKB_MODE : 0U;
  auto ret = bpf_xdp_attach(static_cast<int>(itfIndex), desc, flags, nullptr);
  if (ret != 0) {
    return pdns::unexpected<std::string>("Unable to attach the XSK program to the network interface named: '" + itfName + "': " + stringerror());
  }
  return true;
}
#endif /* HAVE_XSK */
#endif /* HAVE_LIBBPF */
}
#endif /* HAVE_EBPF || HAVE_XSK */
