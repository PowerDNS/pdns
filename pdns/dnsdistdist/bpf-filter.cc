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
#include "bpf-filter.hh"
#include "bpf-utils.hh"
#include "iputils.hh"
#include "dolog.hh"

#ifdef HAVE_EBPF

#include <array>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <linux/bpf.h>

#include "ext/libbpf/libbpf.h"

#include "misc.hh"

struct KeyV6
{
  // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
  uint8_t src[16];
};

struct QNameKey
{
  // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
  uint8_t qname[255];
};

struct QNameAndQTypeKey
{
  // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
  uint8_t qname[255];
  uint16_t qtype;
};

struct QNameValue
{
  uint64_t counter{0};
  uint16_t qtype{0};
};

BPFFilter::Map::Map(BPFFilter::MapConfiguration config, BPFFilter::MapFormat format) :
  d_config(std::move(config))
{
  if (d_config.d_type == BPFFilter::MapType::Filters) {
    /* special case, this is a map of eBPF programs */
    auto desc = dnsdist::bpf::createMap(dnsdist::bpf::MapType::ProgArray, sizeof(uint32_t), sizeof(uint32_t), d_config.d_maxItems);
    if (!desc.has_value()) {
      throw std::runtime_error(desc.error());
    }
    d_fd = std::move(desc.value());
    return;
  }

  size_t keySize = 0;
  size_t valueSize = 0;
  bool prealloc = true;
  dnsdist::bpf::MapType type = dnsdist::bpf::MapType::Hash;
  if (format == MapFormat::Legacy) {
    switch (d_config.d_type) {
    case MapType::IPv4:
      keySize = sizeof(uint32_t);
      valueSize = sizeof(uint64_t);
      break;
    case MapType::IPv6:
      keySize = sizeof(KeyV6);
      valueSize = sizeof(uint64_t);
      break;
    case MapType::QNames:
      keySize = sizeof(QNameKey);
      valueSize = sizeof(QNameValue);
      break;
    default:
      throw std::runtime_error("Unsupported eBPF map type: " + std::to_string(static_cast<uint8_t>(d_config.d_type)) + " for legacy eBPF, perhaps you are trying to use an external program instead?");
    }
  }
  else {
    switch (d_config.d_type) {
    case MapType::IPv4:
      keySize = sizeof(uint32_t);
      valueSize = sizeof(CounterAndActionValue);
      break;
    case MapType::IPv6:
      keySize = sizeof(KeyV6);
      valueSize = sizeof(CounterAndActionValue);
      break;
    case MapType::CIDR4:
      keySize = sizeof(CIDR4);
      valueSize = sizeof(CounterAndActionValue);
      prealloc = false;
      type = dnsdist::bpf::MapType::Trie;
      break;
    case MapType::CIDR6:
      keySize = sizeof(CIDR6);
      valueSize = sizeof(CounterAndActionValue);
      prealloc = false;
      type = dnsdist::bpf::MapType::Trie;
      break;
    case MapType::QNames:
      keySize = sizeof(QNameAndQTypeKey);
      valueSize = sizeof(CounterAndActionValue);
      break;
    default:
      throw std::runtime_error("Unsupported eBPF map type: " + std::to_string(static_cast<uint8_t>(d_config.d_type)));
    }
  }

  if (!d_config.d_pinnedPath.empty()) {
    auto desc = dnsdist::bpf::createPinnedMapIfNotExists(type, d_config.d_pinnedPath, keySize, valueSize, d_config.d_maxItems, prealloc);
    if (!desc.has_value()) {
      throw std::runtime_error(desc.error());
    }
    d_fd = std::move(desc.value());
    switch (d_config.d_type) {
    case MapType::IPv4: {
      uint32_t key = 0;
      while (dnsdist::bpf::getNextMapKey(d_fd, &key, &key)) {
        ++d_count;
      }
      break;
    }
    case MapType::IPv6: {
      KeyV6 key{};
      memset(&key, 0, sizeof(key));
      while (dnsdist::bpf::getNextMapKey(d_fd, &key, &key)) {
        ++d_count;
      }
      break;
    }
    case MapType::CIDR4: {
      CIDR4 key{};
      memset(&key, 0, sizeof(key));
      while (dnsdist::bpf::getNextMapKey(d_fd, &key, &key)) {
        ++d_count;
      }
      break;
    }
    case MapType::CIDR6: {
      CIDR6 key{};
      memset(&key, 0, sizeof(key));
      while (dnsdist::bpf::getNextMapKey(d_fd, &key, &key)) {
        ++d_count;
      }
      break;
    }
    case MapType::QNames: {
      if (format == MapFormat::Legacy) {
        QNameKey key{};
        memset(&key, 0, sizeof(key));
        while (dnsdist::bpf::getNextMapKey(d_fd, &key, &key)) {
          ++d_count;
        }
      }
      else {
        QNameAndQTypeKey key{};
        memset(&key, 0, sizeof(key));
        while (dnsdist::bpf::getNextMapKey(d_fd, &key, &key)) {
          ++d_count;
        }
      }
      break;
    }

    default:
      throw std::runtime_error("Unsupported eBPF map type: " + std::to_string(static_cast<uint8_t>(d_config.d_type)));
    }
  }
  else {
    auto desc = dnsdist::bpf::createMap(type, keySize, valueSize, d_config.d_maxItems, prealloc, d_config.d_pinnedPath);
    if (!desc.has_value()) {
      throw std::runtime_error(desc.error());
    }
    d_fd = std::move(desc.value());
  }
}

BPFFilter::BPFFilter(std::unordered_map<std::string, MapConfiguration>& configs, BPFFilter::MapFormat format, bool external) :
  d_mapFormat(format), d_external(external)
{
  if (d_mapFormat != BPFFilter::MapFormat::Legacy && !d_external) {
    throw std::runtime_error("Unsupported eBPF map format, the current internal implemenation only supports the legacy format");
  }

  struct rlimit old_limit{};
  if (getrlimit(RLIMIT_MEMLOCK, &old_limit) != 0) {
    throw std::runtime_error("Unable to get memory lock limit: " + stringerror());
  }

  const rlim_t new_limit_size = 1024UL * 1024UL;

  /* Check if the current soft memlock limit is at least the limit */
  if (old_limit.rlim_cur < new_limit_size) {
    SLOG(infolog("The current limit of locked memory (soft: %d, hard: %d) is too low for eBPF, trying to raise it to %d", old_limit.rlim_cur, old_limit.rlim_max, new_limit_size),
         dnsdist::logging::getTopLogger("bpf")->info(Logr::Info, "The current limit of locked memory is too low for eBPF, trying to raise it", "soft", Logging::Loggable(old_limit.rlim_cur), "hard", Logging::Loggable(old_limit.rlim_max), "target", Logging::Loggable(new_limit_size)));

    struct rlimit new_limit{};
    new_limit.rlim_cur = new_limit_size;
    new_limit.rlim_max = new_limit_size;

    if (setrlimit(RLIMIT_MEMLOCK, &new_limit) != 0) {
      SLOG(warnlog("Unable to raise the maximum amount of locked memory for eBPF from %d to %d, consider raising RLIMIT_MEMLOCK or setting LimitMEMLOCK in the systemd unit: %d", old_limit.rlim_cur, new_limit.rlim_cur, stringerror()),
           dnsdist::logging::getTopLogger("bpf")->info(Logr::Warning, "Unable to raise the maximum amount of locked memory for eBPF, consider raising RLIMIT_MEMLOCK or setting LimitMEMLOCK in the systemd unit", "current", Logging::Loggable(old_limit.rlim_cur), "target", Logging::Loggable(new_limit_size)));
    }
  }

  auto maps = d_maps.lock();

  maps->d_v4 = BPFFilter::Map(configs["ipv4"], d_mapFormat);
  maps->d_v6 = BPFFilter::Map(configs["ipv6"], d_mapFormat);
  maps->d_qnames = BPFFilter::Map(configs["qnames"], d_mapFormat);

  if (d_mapFormat != BPFFilter::MapFormat::Legacy) {
    maps->d_cidr4 = BPFFilter::Map(configs["cidr4"], d_mapFormat);
    maps->d_cidr6 = BPFFilter::Map(configs["cidr6"], d_mapFormat);
  }

  if (!external) {
    BPFFilter::MapConfiguration filters;
    filters.d_maxItems = 1;
    filters.d_type = BPFFilter::MapType::Filters;
    maps->d_filters = BPFFilter::Map(std::move(filters), d_mapFormat);

    // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
    const struct bpf_insn main_filter[] = {
#include "bpf-filter.main.ebpf"
    };

    // ABANDON EVERY HOPE - SCARY CODE STARTS HERE

    // This EBF program is huge, and unfortunately not constant; this causes
    // the compiler to emit a lot of code (and eat a lot of memory to do so).
    // Therefore we include an incomplete but constant version of the program
    // and patch it locally, relying upon the fact that there is only one place
    // to change.
    // NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,modernize-avoid-c-arrays)
    struct bpf_insn qname_filter[] = {
#include "bpf-filter.qname.ebpf"
    };

    // The program above contains
    //   BPF_LD_MAP_FD(BPF_REG_1,0)
    // instead of
    //   BPF_LD_MAP_FD(BPF_REG_1,maps->d_qnames.d_fd.getHandle())
    // and this is the only use of BPF_LD_MAP_FD in the program.
    // We will search for that instruction, relying upon the fact that,
    // in that particular program, there is only one such instruction.
    {
      unsigned int pos{0};
      unsigned int limit{sizeof(qname_filter) / sizeof(struct bpf_insn)};
      for (; pos < limit; ++pos) {
        if (qname_filter[pos].code == (BPF_LD | BPF_DW | BPF_IMM)) { // NOLINT(cppcoreguidelines-pro-bounds-constant-array-index)
          // We have found our instruction.
          break;
        }
      }
      // BPF_LD_MAP_FP actually is a sequence of two bpf instructions,
      // because it loads a 64-bit value. So it can't be the last
      // instruction either...
      if (pos >= limit - 1) {
        throw std::runtime_error("Assumption in the layout of the eBPF filter program no longer stands");
      }
      auto data = static_cast<__u64>(maps->d_qnames.d_fd.getHandle());
      qname_filter[pos].imm = static_cast<__s32>(data); // NOLINT(cppcoreguidelines-pro-bounds-constant-array-index)
      qname_filter[pos + 1].imm = static_cast<__s32>(data >> 32U); // NOLINT(cppcoreguidelines-pro-bounds-constant-array-index)
    }

    // SCARY CODE ENDS HERE

    auto program = dnsdist::bpf::loadProgramWithoutMaps(dnsdist::bpf::ProgramType::SocketFilter,
                                                        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-array-to-pointer-decay)
                                                        main_filter,
                                                        sizeof(main_filter));
    if (!program.has_value()) {
      throw std::runtime_error("Error load the main eBPF filter: " + program.error());
    }
    d_mainfilter = std::move(program.value());

    program = dnsdist::bpf::loadProgramWithoutMaps(dnsdist::bpf::ProgramType::SocketFilter,
                                                   // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-array-to-pointer-decay)
                                                   qname_filter,
                                                   sizeof(qname_filter));

    if (!program.has_value()) {
      throw std::runtime_error("Error load the qname eBPF filter: " + program.error());
    }

    d_qnamefilter = std::move(program.value());

    uint32_t key = 0;
    int qnamefd = d_qnamefilter.getHandle();
    auto res = dnsdist::bpf::updateMapEntry(maps->d_filters.d_fd, &key, &qnamefd, dnsdist::bpf::MapUpdateOptions::CreateOrUpdate);
    if (!res.has_value()) {
      throw std::runtime_error("Error updating BPF filters map: " + res.error());
    }
  }
}

void BPFFilter::addSocket(int sock)
{
  int descriptor = d_mainfilter.getHandle();
  int res = setsockopt(sock, SOL_SOCKET, SO_ATTACH_BPF, &descriptor, sizeof(descriptor));

  if (res != 0) {
    throw std::runtime_error("Error attaching BPF filter to this socket: " + stringerror());
  }
}

void BPFFilter::removeSocket(int sock)
{
  int descriptor = d_mainfilter.getHandle();
  int res = setsockopt(sock, SOL_SOCKET, SO_DETACH_BPF, &descriptor, sizeof(descriptor));

  if (res != 0) {
    throw std::runtime_error("Error detaching BPF filter from this socket: " + stringerror());
  }
}

static bool fillMapKey(const ComboAddress& addr, uint32_t& v4key, std::array<uint8_t, 16>& v6key, const void** key)
{
  if (addr.isIPv4()) {
    v4key = htonl(addr.sin4.sin_addr.s_addr);
    *key = &v4key;
  }
  else if (addr.isIPv6()) {
    for (size_t idx = 0; idx < v6key.size(); idx++) {
      // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index)
      v6key.at(idx) = addr.sin6.sin6_addr.s6_addr[idx];
    }
    *key = &v6key;
  }
  else {
    return false;
  }
  return true;
}

void BPFFilter::block(const ComboAddress& addr, BPFFilter::MatchAction action)
{
  CounterAndActionValue value;
  value.counter = 0;
  value.action = action;

  const void* key = nullptr;
  uint32_t v4key{};
  std::array<uint8_t, 16> v6key{};
  static_assert(std::tuple_size<decltype(v6key)>{} == sizeof(addr.sin6.sin6_addr.s6_addr), "POSIX mandates s6_addr to be an array of 16 uint8_t");
  if (!fillMapKey(addr, v4key, v6key, &key)) {
    throw std::runtime_error("Trying to add a BPF block for an unsupported address family");
  }

  auto maps = d_maps.lock();
  auto& map = addr.isIPv4() ? maps->d_v4 : maps->d_v6;
  if (map.d_count >= map.d_config.d_maxItems) {
    throw std::runtime_error("Table full when trying to block " + addr.toString());
  }

  auto got = dnsdist::bpf::lookupMapEntry(map.d_fd, key, &value);
  if (!got.has_value()) {
    throw std::runtime_error("Error trying to lookup " + addr.toString() + " to block it: " + got.error());
  }
  if (got.value()) {
    throw std::runtime_error("Trying to block an already blocked address: " + addr.toString());
  }

  auto res = dnsdist::bpf::updateMapEntry(map.d_fd, key, &value, dnsdist::bpf::MapUpdateOptions::CreateOnly);
  if (res.has_value()) {
    ++map.d_count;
  }
  else {
    throw std::runtime_error("Error adding blocked address " + addr.toString() + ": " + res.error());
  }
}

void BPFFilter::unblock(const ComboAddress& addr)
{
  const void* key = nullptr;
  uint32_t v4key{};
  std::array<uint8_t, 16> v6key{};
  static_assert(std::tuple_size<decltype(v6key)>{} == sizeof(addr.sin6.sin6_addr.s6_addr), "POSIX mandates s6_addr to be an array of 16 uint8_t");
  if (!fillMapKey(addr, v4key, v6key, &key)) {
    throw std::runtime_error("Trying to remove a BPF block for an unsupported address family");
  }

  auto maps = d_maps.lock();
  auto& map = addr.isIPv4() ? maps->d_v4 : maps->d_v6;
  auto res = dnsdist::bpf::deleteMapEntry(map.d_fd, key);
  if (res.has_value()) {
    if (res.value()) {
      --map.d_count;
    }
    else {
      throw std::runtime_error("No such address in BPF rule: " + addr.toString());
    }
  }
  else {
    throw std::runtime_error("Error removing blocked address " + addr.toString() + ": " + res.error());
  }
}

void BPFFilter::addRangeRule(const Netmask& addr, bool force, BPFFilter::MatchAction action)
{
  CounterAndActionValue value;
  const void* key = nullptr;
  CIDR4 v4key{};
  CIDR6 v6key{};
  if (addr.isIPv4()) {
    v4key = CIDR4(addr);
    key = &v4key;
  }
  else if (addr.isIPv6()) {
    v6key = CIDR6(addr);
    key = &v6key;
  }
  else {
    throw std::runtime_error("Trying to add a range BPF block for an unsupported address family");
  }
  auto maps = d_maps.lock();
  auto& map = addr.isIPv4() ? maps->d_cidr4 : maps->d_cidr6;
  if (map.d_fd.getHandle() == -1) {
    throw std::runtime_error("Trying to use an unsupported map type, likely adding a range to a legacy eBPF program");
  }
  if (map.d_count >= map.d_config.d_maxItems) {
    throw std::runtime_error("Table full when trying to add this rule: " + addr.toString());
  }

  auto res = dnsdist::bpf::lookupMapEntry(map.d_fd, key, &value);
  if (!res.has_value()) {
    throw std::runtime_error("Error lookup up range " + addr.toString() + " in BPF map: " + res.error());
  }
  bool entryExisted = res.value();
  if (((entryExisted && value.action == action) || (!entryExisted && action == BPFFilter::MatchAction::Pass)) && !force) {
    throw std::runtime_error("Trying to add a useless rule: " + addr.toString());
  }

  value.counter = 0;
  value.action = action;

  auto updateResult = dnsdist::bpf::updateMapEntry(map.d_fd, key, &value, force ? dnsdist::bpf::MapUpdateOptions::CreateOrUpdate : dnsdist::bpf::MapUpdateOptions::CreateOnly);
  if (updateResult.has_value() && updateResult.value() && !entryExisted) {
    ++map.d_count;
  }
  else if (!updateResult.has_value()) {
    throw std::runtime_error("Error adding a range rule for " + addr.toString() + ": " + updateResult.error());
  }
}

void BPFFilter::rmRangeRule(const Netmask& addr)
{
  CounterAndActionValue value;
  value.counter = 0;
  value.action = MatchAction::Pass;
  const void* key = nullptr;
  CIDR4 v4key{};
  CIDR6 v6key{};
  if (addr.isIPv4()) {
    v4key = CIDR4(addr);
    key = &v4key;
  }
  else if (addr.isIPv6()) {
    v6key = CIDR6(addr);
    key = &v6key;
  }
  else {
    throw std::runtime_error("Trying to remove a range BPF block for an unsupported address family");
  }
  auto maps = d_maps.lock();
  auto& map = addr.isIPv4() ? maps->d_cidr4 : maps->d_cidr6;
  auto res = dnsdist::bpf::deleteMapEntry(map.d_fd, key);
  if (res.has_value()) {
    if (res.value()) {
      --map.d_count;
    }
    else {
      throw std::runtime_error("No such range in BPF rule: " + addr.toString());
    }
  }
  else {
    throw std::runtime_error("Error removing range rule " + addr.toString() + ": " + res.error());
  }
}

void BPFFilter::block(const DNSName& qname, BPFFilter::MatchAction action, uint16_t qtype)
{
  CounterAndActionValue cadvalue;
  QNameValue qvalue;
  void* value = nullptr;

  if (d_external) {
    cadvalue.counter = 0;
    cadvalue.action = action;
    value = &cadvalue;
  }
  else {
    qvalue.counter = 0;
    qvalue.qtype = qtype;
    value = &qvalue;
  }

  QNameAndQTypeKey key{};
  memset(&key, 0, sizeof(key));

  std::string keyStr = qname.toDNSStringLC();
  if (keyStr.size() > sizeof(key.qname)) {
    throw std::runtime_error("Invalid QName to block " + qname.toLogString());
  }
  memcpy(&key.qname, keyStr.c_str(), keyStr.size());
  key.qtype = qtype;

  {
    auto maps = d_maps.lock();
    auto& map = maps->d_qnames;
    if (map.d_count >= map.d_config.d_maxItems) {
      throw std::runtime_error("Table full when trying to block " + qname.toLogString());
    }

    auto res = dnsdist::bpf::lookupMapEntry(map.d_fd, &key, value);
    if (res.has_value() && res.value()) {
      throw std::runtime_error("Trying to block an already blocked qname: " + qname.toLogString());
    }
    res = dnsdist::bpf::updateMapEntry(map.d_fd, &key, value, dnsdist::bpf::MapUpdateOptions::CreateOnly);
    if (res.has_value() && res.value()) {
      ++map.d_count;
    }
    else if (!res.has_value()) {
      throw std::runtime_error("Error adding blocked qname " + qname.toLogString() + ": " + res.error());
    }
  }
}

void BPFFilter::unblock(const DNSName& qname, uint16_t qtype)
{
  QNameAndQTypeKey key{};
  memset(&key, 0, sizeof(key));
  std::string keyStr = qname.toDNSStringLC();

  if (keyStr.size() > sizeof(key.qname)) {
    throw std::runtime_error("Invalid QName to block " + qname.toLogString());
  }
  memcpy(&key.qname, keyStr.c_str(), keyStr.size());
  key.qtype = qtype;

  {
    auto maps = d_maps.lock();
    auto& map = maps->d_qnames;
    auto res = dnsdist::bpf::deleteMapEntry(map.d_fd, &key);
    if (res.has_value()) {
      if (res.value()) {
        --map.d_count;
      }
      else {
        throw std::runtime_error("No such qname in BPF rule: " + qname.toString());
      }
    }
    else {
      throw std::runtime_error("Error removing qname: " + qname.toString() + ": " + res.error());
    }
  }
}

std::vector<std::pair<ComboAddress, uint64_t>> BPFFilter::getAddrStats()
{
  std::vector<std::pair<ComboAddress, uint64_t>> result;
  {
    auto maps = d_maps.lock();
    result.reserve(maps->d_v4.d_count + maps->d_v6.d_count);
  }

  sockaddr_in v4Addr{};
  memset(&v4Addr, 0, sizeof(v4Addr));
  v4Addr.sin_family = AF_INET;

  uint32_t v4Key = 0;
  CounterAndActionValue value{};

  std::array<uint8_t, 16> v6Key{};
  sockaddr_in6 v6Addr{};
  memset(&v6Addr, 0, sizeof(v6Addr));
  v6Addr.sin6_family = AF_INET6;

  static_assert(sizeof(v6Addr.sin6_addr.s6_addr) == v6Key.size(), "POSIX mandates s6_addr to be an array of 16 uint8_t");

  auto maps = d_maps.lock();

  {
    auto& map = maps->d_v4;
    auto res = dnsdist::bpf::getNextMapKey(map.d_fd, nullptr, &v4Key);
    while (res) {
      auto found = dnsdist::bpf::lookupMapEntry(map.d_fd, &v4Key, &value);
      if (found.has_value() && found.value()) {
        v4Addr.sin_addr.s_addr = ntohl(v4Key);
        result.emplace_back(ComboAddress(&v4Addr), value.counter);
      }

      res = dnsdist::bpf::getNextMapKey(map.d_fd, &v4Key, &v4Key);
    }
  }

  {
    auto& map = maps->d_v6;
    auto res = dnsdist::bpf::getNextMapKey(map.d_fd, nullptr, v6Key.data());
    while (res) {
      auto found = dnsdist::bpf::lookupMapEntry(map.d_fd, &v6Key, &value);
      if (found.has_value() && found.value()) {
        memcpy(&v6Addr.sin6_addr.s6_addr, v6Key.data(), v6Key.size());
        result.emplace_back(ComboAddress(&v6Addr), value.counter);
      }

      res = dnsdist::bpf::getNextMapKey(map.d_fd, v6Key.data(), v6Key.data());
    }
  }

  return result;
}

std::vector<std::pair<Netmask, CounterAndActionValue>> BPFFilter::getRangeRule()
{
  CIDR4 cidr4{};
  CIDR6 cidr6{};
  std::vector<std::pair<Netmask, CounterAndActionValue>> result;

  sockaddr_in v4Addr{};
  sockaddr_in6 v6Addr{};
  CounterAndActionValue value;

  memset(&cidr4, 0, sizeof(cidr4));
  memset(&cidr6, 0, sizeof(cidr6));
  memset(&v4Addr, 0, sizeof(v4Addr));
  memset(&v6Addr, 0, sizeof(v6Addr));
  v4Addr.sin_family = AF_INET;
  v6Addr.sin6_family = AF_INET6;
  auto maps = d_maps.lock();
  result.reserve(maps->d_cidr4.d_count + maps->d_cidr6.d_count);
  {
    auto& map = maps->d_cidr4;
    auto res = dnsdist::bpf::getNextMapKey(map.d_fd, nullptr, &cidr4);
    while (res) {
      auto found = dnsdist::bpf::lookupMapEntry(map.d_fd, &cidr4, &value);
      if (found.has_value() && found.value()) {
        v4Addr.sin_addr.s_addr = cidr4.addr.s_addr;
        result.emplace_back(Netmask(&v4Addr, cidr4.cidr), value);
      }

      res = dnsdist::bpf::getNextMapKey(map.d_fd, &cidr4, &cidr4);
    }
  }

  {
    auto& map = maps->d_cidr6;
    auto res = dnsdist::bpf::getNextMapKey(map.d_fd, nullptr, &cidr6);
    while (res) {
      auto found = dnsdist::bpf::lookupMapEntry(map.d_fd, &cidr6, &value);
      if (found.has_value() && found.value()) {
        v6Addr.sin6_addr = cidr6.addr;
        result.emplace_back(Netmask(&v6Addr, cidr6.cidr), value);
      }

      res = dnsdist::bpf::getNextMapKey(map.d_fd, &cidr6, &cidr6);
    }
  }
  return result;
}

std::vector<std::tuple<DNSName, uint16_t, uint64_t>> BPFFilter::getQNameStats()
{
  std::vector<std::tuple<DNSName, uint16_t, uint64_t>> result;

  if (d_mapFormat == MapFormat::Legacy) {
    QNameKey nextKey = {{0}};
    QNameValue value;

    auto maps = d_maps.lock();
    auto& map = maps->d_qnames;
    result.reserve(map.d_count);
    auto res = dnsdist::bpf::getNextMapKey(map.d_fd, nullptr, &nextKey);
    while (res) {
      auto found = dnsdist::bpf::lookupMapEntry(map.d_fd, &nextKey, &value);
      if (found.has_value() && found.value()) {
        nextKey.qname[sizeof(nextKey.qname) - 1] = '\0';
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        result.emplace_back(DNSName(reinterpret_cast<const char*>(nextKey.qname), sizeof(nextKey.qname), 0, false), value.qtype, value.counter);
      }

      res = dnsdist::bpf::getNextMapKey(map.d_fd, &nextKey, &nextKey);
    }
  }
  else {
    QNameAndQTypeKey nextKey{};
    memset(&nextKey, 0, sizeof(nextKey));
    CounterAndActionValue value;

    auto maps = d_maps.lock();
    auto& map = maps->d_qnames;
    result.reserve(map.d_count);
    auto res = dnsdist::bpf::getNextMapKey(map.d_fd, nullptr, &nextKey);
    while (res) {
      auto found = dnsdist::bpf::lookupMapEntry(map.d_fd, &nextKey, &value);
      if (found.has_value() && found.value()) {
        nextKey.qname[sizeof(nextKey.qname) - 1] = '\0';
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        result.emplace_back(DNSName(reinterpret_cast<const char*>(nextKey.qname), sizeof(nextKey.qname), 0, false), nextKey.qtype, value.counter);
      }

      res = dnsdist::bpf::getNextMapKey(map.d_fd, &nextKey, &nextKey);
    }
  }

  return result;
}

uint64_t BPFFilter::getHits(const ComboAddress& requestor)
{
  CounterAndActionValue counter;

  const void* key = nullptr;
  uint32_t v4key{};
  std::array<uint8_t, 16> v6key{};
  static_assert(std::tuple_size<decltype(v6key)>{} == sizeof(requestor.sin6.sin6_addr.s6_addr), "POSIX mandates s6_addr to be an array of 16 uint8_t");
  if (!fillMapKey(requestor, v4key, v6key, &key)) {
    throw std::runtime_error("Trying to get block hits for an unsupported address family");
  }

  auto maps = d_maps.lock();
  auto& map = requestor.isIPv4() ? maps->d_v4 : maps->d_v6;
  auto found = dnsdist::bpf::lookupMapEntry(map.d_fd, key, &counter);
  if (found.has_value() && found.value()) {
    return counter.counter;
  }
  if (!found.has_value()) {
    throw std::runtime_error("Error trying to get the block hits for requestor " + requestor.toStringWithPort() + ": " + found.error());
  }

  return 0U;
}

#else

BPFFilter::BPFFilter(std::unordered_map<std::string, MapConfiguration>& configs, BPFFilter::MapFormat format, bool external)
{
  (void)configs;
  (void)format;
  (void)external;
}

void BPFFilter::addSocket(int)
{
  throw std::runtime_error("eBPF support not enabled");
}

void BPFFilter::removeSocket(int)
{
  throw std::runtime_error("eBPF support not enabled");
}

void BPFFilter::block(const ComboAddress&, BPFFilter::MatchAction)
{
  throw std::runtime_error("eBPF support not enabled");
}

void BPFFilter::unblock(const ComboAddress&)
{
  throw std::runtime_error("eBPF support not enabled");
}

void BPFFilter::block(const DNSName&, BPFFilter::MatchAction, uint16_t)
{
  throw std::runtime_error("eBPF support not enabled");
}

void BPFFilter::unblock(const DNSName&, uint16_t)
{
  throw std::runtime_error("eBPF support not enabled");
}

void BPFFilter::addRangeRule(const Netmask&, bool, BPFFilter::MatchAction)
{
  throw std::runtime_error("eBPF support not enabled");
}
void BPFFilter::rmRangeRule(const Netmask&)
{
  throw std::runtime_error("eBPF support not enabled");
}

std::vector<std::pair<Netmask, CounterAndActionValue>> BPFFilter::getRangeRule()
{
  std::vector<std::pair<Netmask, CounterAndActionValue>> result;
  return result;
}
std::vector<std::pair<ComboAddress, uint64_t>> BPFFilter::getAddrStats()
{
  std::vector<std::pair<ComboAddress, uint64_t>> result;
  return result;
}

std::vector<std::tuple<DNSName, uint16_t, uint64_t>> BPFFilter::getQNameStats()
{
  std::vector<std::tuple<DNSName, uint16_t, uint64_t>> result;
  return result;
}

uint64_t BPFFilter::getHits(const ComboAddress&)
{
  return 0;
}
#endif /* HAVE_EBPF */

bool BPFFilter::supportsMatchAction(MatchAction action) const
{
#ifdef HAVE_EBPF
  if (action == BPFFilter::MatchAction::Drop) {
    return true;
  }
  return d_mapFormat == BPFFilter::MapFormat::WithActions;
#else
  (void)action;
  return false;
#endif /* HAVE_EBPF */
}

bool BPFFilter::isExternal() const
{
#ifdef HAVE_EBPF
  return d_external;
#endif /* HAVE_EBPF */
  return false;
}
