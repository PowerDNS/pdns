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
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "packetcache.hh"
#include "utility.hh"
#include "base32.hh"
#include "base64.hh"
#include <string>
#include <sys/types.h>
#include <boost/algorithm/string.hpp>
#include "dnssecinfra.hh"
#include "dnsseckeeper.hh"
#include "dns.hh"
#include "dnsbackend.hh"
#include "ueberbackend.hh"
#include "dnspacket.hh"
#include "nameserver.hh"
#include "distributor.hh"
#include "logger.hh"
#include "arguments.hh"
#include "packethandler.hh"
#include "statbag.hh"
#include "resolver.hh"
#include "communicator.hh"
#include "dnsproxy.hh"
#include "version.hh"
#include "auth-main.hh"
#include "trusted-notification-proxy.hh"
#include "gss_context.hh"
#include "gettime.hh"
#include "protozero.hh"

#if 0
#undef DLOG
#define DLOG(x) x
#endif

AtomicCounter PacketHandler::s_count;
NetmaskGroup PacketHandler::s_allowNotifyFrom;
set<string> PacketHandler::s_forwardNotify;
bool PacketHandler::s_SVCAutohints{false};
bool PacketHandler::s_NAPTRprocessing{false};

extern string g_programname;

// See https://www.rfc-editor.org/rfc/rfc8078.txt and https://www.rfc-editor.org/errata/eid5049 for details
const std::shared_ptr<CDNSKEYRecordContent> PacketHandler::s_deleteCDNSKEYContent = std::make_shared<CDNSKEYRecordContent>("0 3 0 AA==");
const std::shared_ptr<CDSRecordContent> PacketHandler::s_deleteCDSContent = std::make_shared<CDSRecordContent>("0 0 0 00");

// Return whether a record of type rectype is a valid answer to a query for
// querytype.
static bool
mayUseRecord(const uint16_t rectype, const QType& querytype)
{
  // Never allow ENT.
  if (rectype == QType::ENT) {
    return false;
  }
  // Always allow CNAME, even when not querying for it.
  if (rectype == QType::CNAME) {
    return true;
  }
  // Allow a record of the request type.
  if (rectype == querytype.getCode()) {
    return true;
  }
  // Allow all records but RRSIG in answer to ANY queries.
  if (querytype.getCode() == QType::ANY) {
    return rectype != QType::RRSIG;
  }
  return false;
}

PacketHandler::PacketHandler(Logr::log_t slog) :
  d_slog(slog), B(g_programname), d_dk(slog, &B)
{
  ++s_count;
  d_doDNAME = ::arg().mustDo("dname-processing");
  d_doExpandALIAS = ::arg().mustDo("expand-alias");
  d_doResolveAcrossZones = ::arg().mustDo("resolve-across-zones");
  d_logDNSDetails = ::arg().mustDo("log-dns-details");

  string fname = ::arg()["lua-prequery-script"];
  if (fname.empty()) {
    d_pdl = nullptr;
  }
  else {
    d_pdl = std::make_unique<AuthLua4>(::arg()["lua-global-include-dir"]);
    d_pdl->loadFile(fname);
  }
}

PacketHandler::~PacketHandler()
{
  --s_count;
  DLOG(SLOG(g_log << Logger::Error << "PacketHandler destructor called - " << s_count << " left" << endl,
            d_slog->info(Logr::Error, "PacketHandler destructor called", "instances left", Logging::Loggable(s_count))));
}

/**
 * This adds CDNSKEY records to the answer packet. Returns true if one was added.
 *
 * @param pkt        Pointer to the DNSPacket containing the original question
 * @param reply      Pointer to the DNSPacket where the records should be inserted into
 * @param soa        SOAData of the zone from which CDNSKEY contents are taken
 * @return           bool that shows if any records were added
 **/
bool PacketHandler::addCDNSKEY(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, SOAData& soa)
{
  string publishCDNSKEY;
  d_dk.getPublishCDNSKEY(soa.zonename, publishCDNSKEY);
  if (publishCDNSKEY.empty()) {
    return false;
  }

  DNSZoneRecord dzr;
  dzr.dr.d_type = QType::CDNSKEY;
  dzr.dr.d_ttl = soa.minimum;
  dzr.dr.d_name = pkt.qdomain;
  dzr.domain_id = soa.domain_id;
  dzr.auth = true;

  if (publishCDNSKEY == "0") { // delete DS via CDNSKEY
    dzr.dr.setContent(s_deleteCDNSKEYContent);
    reply->addRecord(std::move(dzr));
    return true;
  }

  bool haveOne = false;
  for (const auto& value : d_dk.getEntryPoints(soa.zonename)) {
    if (!value.second.published) {
      continue;
    }
    dzr.dr.setContent(std::make_shared<DNSKEYRecordContent>(value.first.getDNSKEY()));
    reply->addRecord(DNSZoneRecord(dzr));
    haveOne = true;
  }

  if (::arg().mustDo("direct-dnskey")) {
    B.lookup(QType(QType::CDNSKEY), soa.qname(), soa.domain_id, &pkt);

    while (B.get(dzr)) {
      dzr.dr.d_ttl = soa.minimum;
      dzr.dr.d_name = pkt.qdomain;
      reply->addRecord(std::move(dzr));
      haveOne = true;
    }
  }
  return haveOne;
}

/**
 * This adds DNSKEY records to the answer packet. Returns true if one was added.
 *
 * @param pkt        Pointer to the DNSPacket containing the original question
 * @param reply      Pointer to the DNSPacket where the records should be inserted into
 * @return           bool that shows if any records were added
 **/
bool PacketHandler::addDNSKEY(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply)
{
  bool haveOne = false;

  for (const auto& value : d_dk.getKeys(reply->qdomainzone)) {
    if (!value.second.published) {
      continue;
    }
    DNSZoneRecord dzr;
    dzr.dr.d_type = QType::DNSKEY;
    dzr.dr.d_ttl = d_sd.minimum;
    dzr.dr.d_name = pkt.qdomain;
    dzr.dr.setContent(std::make_shared<DNSKEYRecordContent>(value.first.getDNSKEY()));
    dzr.auth = true;
    dzr.domain_id = d_sd.domain_id;
    reply->addRecord(std::move(dzr));
    haveOne = true;
  }

  if (::arg().mustDo("direct-dnskey")) {
    B.lookup(QType(QType::DNSKEY), pkt.qdomain, d_sd.domain_id, &pkt);

    DNSZoneRecord dzr;
    while (B.get(dzr)) {
      dzr.dr.d_ttl = d_sd.minimum;
      reply->addRecord(std::move(dzr));
      haveOne = true;
    }
  }

  return haveOne;
}

/**
 * This adds CDS records to the answer packet reply.
 *
 * @param pkt   Pointer to the DNSPacket containing the original question.
 * @param reply Pointer to the DNSPacket where the records should be inserted into.
 *              used to determine record TTL.
 * @param soa   SOAData of the zone from which CDS contents are taken.
 * @return      bool that shows if any records were added.
 **/
bool PacketHandler::addCDS(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, SOAData& soa)
{
  string publishCDS;
  d_dk.getPublishCDS(soa.zonename, publishCDS);
  if (publishCDS.empty()) {
    return false;
  }

  vector<string> digestAlgos;
  stringtok(digestAlgos, publishCDS, ", ");

  DNSZoneRecord dzr;
  dzr.dr.d_type = QType::CDS;
  dzr.dr.d_ttl = soa.minimum;
  dzr.dr.d_name = pkt.qdomain;
  dzr.domain_id = soa.domain_id;
  dzr.auth = true;

  if (std::find(digestAlgos.begin(), digestAlgos.end(), "0") != digestAlgos.end()) { // delete DS via CDS
    dzr.dr.setContent(s_deleteCDSContent);
    reply->addRecord(std::move(dzr));
    return true;
  }

  bool haveOne = false;

  for (const auto& value : d_dk.getEntryPoints(soa.zonename)) {
    if (!value.second.published) {
      continue;
    }
    for (auto const& digestAlgo : digestAlgos) {
      dzr.dr.setContent(std::make_shared<DSRecordContent>(makeDSFromDNSKey(d_slog, soa.qname(), value.first.getDNSKEY(), pdns::checked_stoi<uint8_t>(digestAlgo))));
      reply->addRecord(DNSZoneRecord(dzr));
      haveOne = true;
    }
  }

  if (::arg().mustDo("direct-dnskey")) {
    B.lookup(QType(QType::CDS), soa.qname(), soa.domain_id, &pkt);

    while (B.get(dzr)) {
      dzr.dr.d_ttl = soa.minimum;
      dzr.dr.d_name = pkt.qdomain;
      reply->addRecord(std::move(dzr));
      haveOne = true;
    }
  }

  return haveOne;
}

/** This adds NSEC3PARAM records. Returns true if one was added */
bool PacketHandler::addNSEC3PARAM(const DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply)
{
  DNSZoneRecord dzr;

  NSEC3PARAMRecordContent ns3prc;
  if (d_dk.getNSEC3PARAM(reply->qdomainzone, &ns3prc)) {
    dzr.dr.d_type = QType::NSEC3PARAM;
    dzr.dr.d_ttl = d_sd.minimum;
    dzr.dr.d_name = pkt.qdomain;
    ns3prc.d_flags = 0; // the NSEC3PARAM 'flag' is defined to always be zero in RFC5155.
    dzr.dr.setContent(std::make_shared<NSEC3PARAMRecordContent>(ns3prc));
    dzr.auth = true;
    dzr.domain_id = d_sd.domain_id;
    reply->addRecord(std::move(dzr));
    return true;
  }
  return false;
}

// This is our chaos class requests handler. Return 1 if content was added, 0 if it wasn't
// NOLINTNEXTLINE(readability-convert-member-functions-to-static): can't make it static as it is used through member method pointer in doQuestion()
int PacketHandler::doChaosRequest(const DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, DNSName& target) const
{
  DNSZoneRecord dzr;

  if (pkt.qtype.getCode() == QType::TXT) {
    static const DNSName versionbind("version.bind.");
    static const DNSName versionpdns("version.pdns.");
    static const DNSName idserver("id.server.");
    if (target == versionbind || target == versionpdns) {
      // modes: full, powerdns only, anonymous or custom
      const static string mode = ::arg()["version-string"];
      string content;
      if (mode == "full") {
        content = fullVersionString();
      }
      else if (mode == "powerdns") {
        content = "Served by PowerDNS - https://www.powerdns.com/";
      }
      else if (mode == "anonymous") {
        reply->setRcode(RCode::ServFail);
        return 0;
      }
      else {
        content = mode;
      }
      dzr.dr.setContent(DNSRecordContent::make(QType::TXT, 1, "\"" + content + "\""));
    }
    else if (target == idserver) {
      // modes: disabled, hostname or custom
      const static string serverid = ::arg()["server-id"];

      if (serverid == "disabled") {
        reply->setRcode(RCode::Refused);
        return 0;
      }
      string tid = serverid;
      if (!tid.empty() && tid[0] != '"') { // see #6010 however
        tid = "\"" + tid + "\"";
      }
      dzr.dr.setContent(DNSRecordContent::make(QType::TXT, 1, tid));
    }
    else {
      reply->setRcode(RCode::Refused);
      return 0;
    }

    dzr.dr.d_ttl = 5;
    dzr.dr.d_name = target;
    dzr.dr.d_type = QType::TXT;
    dzr.dr.d_class = QClass::CHAOS;
    // NOTE dzr.domain_id == UnknownDomainID
    reply->addRecord(std::move(dzr));
    return 1;
  }

  reply->setRcode(RCode::NotImp);
  return 0;
}

vector<DNSZoneRecord> PacketHandler::getBestReferralNS(DNSPacket& pkt, const DNSName& target)
{
  vector<DNSZoneRecord> ret;
  DNSZoneRecord dzr;
  DNSName subdomain(target);
  do {
    if (subdomain == d_sd.qname()) { // stop at SOA
      break;
    }
    B.lookup(QType(QType::NS), subdomain, d_sd.domain_id, &pkt);
    while (B.get(dzr)) {
      ret.push_back(dzr); // this used to exclude auth NS records for some reason
    }
    if (!ret.empty()) {
      return ret;
    }
  } while (subdomain.chopOff()); // 'www.powerdns.org' -> 'powerdns.org' -> 'org' -> ''
  return ret;
}

void PacketHandler::getBestDNAMESynth(DNSPacket& pkt, DNSName& target, vector<DNSZoneRecord>& ret)
{
  ret.clear();
  DNSZoneRecord dzr;
  DNSName prefix;
  DNSName subdomain(target);
  do {
    DLOG(SLOG(g_log << "Attempting DNAME lookup for " << subdomain << ", d_sd.qname()=" << d_sd.qname() << endl,
              d_slog->info(Logr::Debug, "Attempting DNAME lookup", "subdomain", Logging::Loggable(subdomain), "name", Logging::Loggable(d_sd.qname()))));

    B.lookup(QType(QType::DNAME), subdomain, d_sd.domain_id, &pkt);
    while (B.get(dzr)) {
      ret.push_back(dzr); // put in the original
      dzr.dr.d_type = QType::CNAME;
      dzr.dr.d_name = prefix + dzr.dr.d_name;
      dzr.dr.setContent(std::make_shared<CNAMERecordContent>(CNAMERecordContent(prefix + getRR<DNAMERecordContent>(dzr.dr)->getTarget())));
      dzr.auth = false; // don't sign CNAME
      target = getRR<CNAMERecordContent>(dzr.dr)->getTarget();
      ret.push_back(dzr);
    }
    if (!ret.empty()) {
      return;
    }
    if (subdomain.hasLabels()) {
      prefix.appendRawLabel(subdomain.getRawLabel(0)); // XXX DNSName pain this feels wrong
    }
    if (subdomain == d_sd.qname()) { // stop at SOA
      break;
    }

  } while (subdomain.chopOff()); // 'www.powerdns.org' -> 'powerdns.org' -> 'org' -> ''
}

// Return best matching wildcard or next closer name
bool PacketHandler::getBestWildcard(DNSPacket& pkt, const DNSName& target, DNSName& wildcard, vector<DNSZoneRecord>* ret)
{
  ret->clear();
  DNSZoneRecord dzr;
  DNSName subdomain(target);
  bool haveSomething = false;
  bool haveCNAME = false;

#ifdef HAVE_LUA_RECORDS
  bool doLua = doLuaRecords();
#endif

  wildcard = subdomain;
  while (subdomain.chopOff() && !haveSomething) {
    if (subdomain.empty()) {
      B.lookup(QType(QType::ANY), g_wildcarddnsname, d_sd.domain_id, &pkt);
    }
    else {
      B.lookup(QType(QType::ANY), g_wildcarddnsname + subdomain, d_sd.domain_id, &pkt);
    }
    while (B.get(dzr)) {
      if (haveCNAME) {
        // No need to look any further
        B.lookupEnd();
        break;
      }
#ifdef HAVE_LUA_RECORDS
      if (dzr.dr.d_type == QType::LUA && !isPresigned()) {
        if (!doLua) {
          DLOG(SLOG(g_log << "Have a wildcard Lua match, but not doing Lua record for this zone" << endl,
                    d_slog->info(Logr::Debug, "Have a wildcard Lua match, but not doing Lua record for this zone")));
          continue;
        }

        DLOG(SLOG(g_log << "Have a wildcard Lua match" << endl,
                  d_slog->info(Logr::Debug, "Have a wildcard Lua match")));

        auto rec = getRR<LUARecordContent>(dzr.dr);
        if (!rec) {
          continue;
        }
        if (mayUseRecord(rec->d_type, pkt.qtype)) {
          //    noCache=true;
          DLOG(SLOG(g_log << "Executing Lua: '" << rec->getCode() << "'" << endl,
                    d_slog->info(Logr::Debug, "Executing Lua", "code", Logging::Loggable(rec->getCode()))));
          try {
            auto recvec = luaSynth(d_slog, rec->getCode(), target, dzr, d_sd.qname(), pkt, rec->d_type, s_LUA);
            for (const auto& result : recvec) {
              dzr.dr.d_type = rec->d_type; // might be CNAME
              dzr.dr.setContent(result);
              dzr.scopeMask = pkt.getRealRemote().getBits(); // this makes sure answer is a specific as your question
              if (dzr.dr.d_type == QType::CNAME) {
                haveCNAME = true;
                *ret = {dzr};
                B.lookupEnd();
                break;
              }
              ret->push_back(dzr);
            }
          }
          catch (std::exception& e) {
            B.lookupEnd(); // don't leave DB handle in bad state

            throw;
          }
        }
      }
      else
#endif
        if (mayUseRecord(dzr.dr.d_type, pkt.qtype)) {
        if (dzr.dr.d_type == QType::CNAME) {
          haveCNAME = true;
          ret->clear();
        }
        ret->push_back(dzr);
      }

      // NOLINTNEXTLINE(readability-misleading-indentation): go home, clang-tidy, you're drunk
      wildcard = g_wildcarddnsname + subdomain;
      haveSomething = true;
    }

    if (subdomain == d_sd.qname() || haveSomething) { // stop at SOA or result
      break;
    }

    B.lookup(QType(QType::ANY), subdomain, d_sd.domain_id, &pkt);
    if (B.get(dzr)) {
      DLOG(SLOG(g_log << "No wildcard match, ancestor exists" << endl,
                d_slog->info(Logr::Debug, "No wildcard match, ancestor exists")));
      B.lookupEnd();
      break;
    }
    wildcard = subdomain;
  }

  return haveSomething;
}

DNSName PacketHandler::doAdditionalServiceProcessing(const DNSName& firstTarget, const uint16_t& qtype, std::unique_ptr<DNSPacket>& /* reply */, vector<DNSZoneRecord>& extraRecords)
{
  DNSName ret = firstTarget;
  size_t ctr = 5; // Max 5 SVCB Aliasforms per query
  bool done = false;
  while (!done && ctr > 0) {
    DNSZoneRecord dzr;
    done = true;

    if (!ret.isPartOf(d_sd.qname())) {
      continue;
    }

    B.lookup(QType(qtype), ret, d_sd.domain_id);
    while (B.get(dzr)) {
      dzr.dr.d_place = DNSResourceRecord::ADDITIONAL;
      switch (qtype) {
      case QType::SVCB: /* fall-through */
      case QType::HTTPS: {
        auto rrc = getRR<SVCBBaseRecordContent>(dzr.dr);
        extraRecords.push_back(std::move(dzr));
        ret = rrc->getTarget().isRoot() ? ret : rrc->getTarget();
        if (rrc->getPriority() == 0) {
          done = false;
        }
        break;
      }
      default:
        B.lookupEnd(); // don't leave DB handle in bad state

        throw PDNSException("Unknown type (" + QType(qtype).toString() + ") for additional service processing");
      }
    }
    ctr--;
  }
  return ret;
}

void PacketHandler::doAdditionalProcessing(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply)
{
  DNSName content;
  std::unordered_set<DNSName> lookup;
  vector<DNSZoneRecord> extraRecords;
  const auto& rrs = reply->getRRS();

  lookup.reserve(rrs.size());
  for (const auto& rec : rrs) {
    if (rec.dr.d_place != DNSResourceRecord::ADDITIONAL) {
      content.clear();
      switch (rec.dr.d_type) {
      case QType::NS:
        content = getRR<NSRecordContent>(rec.dr)->getNS();
        break;
      case QType::MX:
        content = getRR<MXRecordContent>(rec.dr)->d_mxname;
        break;
      case QType::SRV:
        content = getRR<SRVRecordContent>(rec.dr)->d_target;
        break;
      case QType::SVCB: /* fall-through */
      case QType::HTTPS: {
        auto rrc = getRR<SVCBBaseRecordContent>(rec.dr);
        content = rrc->getTarget();
        if (content.isRoot()) {
          content = rec.dr.d_name;
        }
        if (rrc->getPriority() == 0) {
          content = doAdditionalServiceProcessing(content, rec.dr.d_type, reply, extraRecords);
        }
        break;
      }
      case QType::NAPTR:
        if (s_NAPTRprocessing) {
          doAdditionalNAPTRProcessing(pkt, rec, lookup, extraRecords);
        }
        continue;
      default:
        continue;
      }
      if (!content.empty() && content.isPartOf(d_sd.qname())) {
        lookup.emplace(content);
      }
    }
  }

  for (auto& rec : extraRecords) {
    reply->addRecord(std::move(rec));
  }
  extraRecords.clear();
  // TODO should we have a setting to do this?
  for (auto& rec : reply->getServiceRecords()) {
    // Process auto hints
    auto rrc = getRR<SVCBBaseRecordContent>(rec->dr);
    DNSName target = rrc->getTarget().isRoot() ? rec->dr.d_name : rrc->getTarget();

    if (auto newRRC = applyHints(rrc, target, QType::A, SvcParam::ipv4hint); newRRC) {
      rrc = newRRC;
      rec->dr.setContent(std::move(newRRC));
    }
    if (auto newRRC = applyHints(rrc, target, QType::AAAA, SvcParam::ipv6hint); newRRC) {
      rrc = newRRC;
      rec->dr.setContent(std::move(newRRC));
    }
  }

  for (const auto& name : lookup) {
    DNSZoneRecord dzr;
    B.lookup(QType(QType::ANY), name, d_sd.domain_id, &pkt);
    while (B.get(dzr)) {
      if (dzr.dr.d_type == QType::A || dzr.dr.d_type == QType::AAAA) {
        dzr.dr.d_place = DNSResourceRecord::ADDITIONAL;
        reply->addRecord(std::move(dzr));
      }
    }
  }
}

void PacketHandler::doAdditionalNAPTRProcessing(DNSPacket& pkt, const DNSZoneRecord& dzr, std::unordered_set<DNSName>& lookup, vector<DNSZoneRecord>& extraRecords)
{
  DNSName content;
  auto naptrContent = getRR<NAPTRRecordContent>(dzr.dr);
  auto flags = naptrContent->getFlags();
  toLowerInPlace(flags);

  if (flags.find('a') != string::npos) {
    content = naptrContent->getReplacement();
    DLOG(SLOG(g_log << Logger::Debug << "adding NAPTR replacement 'a'=" << content << endl,
              d_slog->info(Logr::Debug, "adding NAPTR replacement", "a", Logging::Loggable(content))));
    if (content.isPartOf(d_sd.qname())) {
      lookup.emplace(content);
    }
  }
  else if (flags.find('s') != string::npos) {
    content = naptrContent->getReplacement();
    DLOG(SLOG(g_log << Logger::Debug << "adding NAPTR replacement 's'=" << content << endl,
              d_slog->info(Logr::Debug, "adding NAPTR replacement", "s", Logging::Loggable(content))));
    DNSZoneRecord srvrec;
    B.lookup(QType(QType::SRV), content, d_sd.domain_id, &pkt);
    while (B.get(srvrec)) {
      content = getRR<SRVRecordContent>(srvrec.dr)->d_target;
      if (content.isPartOf(d_sd.qname())) {
        lookup.emplace(content);
      }
      srvrec.dr.d_place = DNSResourceRecord::ADDITIONAL;
      extraRecords.emplace_back(std::move(srvrec));
    }
  }
}

vector<ComboAddress> PacketHandler::getIPAddressFor(const DNSName& target, const uint16_t qtype)
{
  vector<ComboAddress> ret;
  if (qtype != QType::A && qtype != QType::AAAA) {
    return ret;
  }
  B.lookup(qtype, target, d_sd.domain_id);
  DNSZoneRecord dzr;
  while (B.get(dzr)) {
    if (qtype == QType::AAAA) {
      auto aaaarrc = getRR<AAAARecordContent>(dzr.dr);
      ret.push_back(aaaarrc->getCA());
    }
    else if (qtype == QType::A) {
      auto arrc = getRR<ARecordContent>(dzr.dr);
      ret.push_back(arrc->getCA());
    }
  }
  return ret;
}

std::shared_ptr<SVCBBaseRecordContent> PacketHandler::applyHints(const std::shared_ptr<const SVCBBaseRecordContent>& rrc, const DNSName& target, uint16_t qtype, SvcParam::SvcParamKey hint)
{
  std::shared_ptr<SVCBBaseRecordContent> newRRC;

  if (rrc->hasParam(hint) && rrc->autoHint(hint)) {
    newRRC = rrc->clone();
    if (!newRRC) {
      return newRRC;
    }
    if (s_SVCAutohints) {
      auto hints = getIPAddressFor(target, qtype);
      if (hints.empty()) {
        newRRC->removeParam(hint);
      }
      else {
        newRRC->setHints(hint, hints);
      }
    }
    else {
      newRRC->removeParam(hint);
    }
  }
  return newRRC;
}

// Common part to NSEC and NSEC3 to compute the QType bitmap in the NSEC
// or NSEC3 response, part 1.
void PacketHandler::computeNSECbitmap1(NSECBitmap& bitmap)
{
  bitmap.set(QType::SOA); // 1dfd8ad SOA can live outside the records table
  if (!isPresigned()) {
    auto keyset = d_dk.getKeys(d_sd.zonename);
    for (const auto& value : keyset) {
      if (value.second.published) {
        bitmap.set(QType::DNSKEY);
        string publishCDNSKEY;
        d_dk.getPublishCDNSKEY(d_sd.zonename, publishCDNSKEY);
        if (!publishCDNSKEY.empty()) {
          bitmap.set(QType::CDNSKEY);
        }
        string publishCDS;
        d_dk.getPublishCDS(d_sd.zonename, publishCDS);
        if (!publishCDS.empty()) {
          bitmap.set(QType::CDS);
        }
        break;
      }
    }
  }
}

// Common part to NSEC and NSEC3 to compute the QType bitmap in the NSEC
// or NSEC3 response, part 2.
void PacketHandler::computeNSECbitmap2(NSECBitmap& bitmap, const DNSName& name)
{
  DNSZoneRecord rec;
#ifdef HAVE_LUA_RECORDS
  bool first{true};
  bool doLua{false};
#endif

  B.lookup(QType(QType::ANY), name, d_sd.domain_id);
  while (B.get(rec)) {
#ifdef HAVE_LUA_RECORDS
    if (rec.dr.d_type == QType::LUA && first && !isPresigned()) {
      first = false;
      doLua = doLuaRecords();
    }

    if (rec.dr.d_type == QType::LUA && doLua) {
      bitmap.set(getRR<LUARecordContent>(rec.dr)->d_type);
      continue;
    }
#endif

    if (d_doExpandALIAS && rec.dr.d_type == QType::ALIAS) {
      // Set the A and AAAA in the NSEC bitmap so aggressive NSEC
      // does not falsely deny the type for this name.
      // This does NOT add the ALIAS to the bitmap, as that record cannot
      // be requested.
      if (!isPresigned()) {
        bitmap.set(QType::A);
        bitmap.set(QType::AAAA);
      }
    }
    else if ((rec.dr.d_type == QType::DNSKEY || rec.dr.d_type == QType::CDS || rec.dr.d_type == QType::CDNSKEY) && !isPresigned() && !::arg().mustDo("direct-dnskey")) {
      continue;
    }
    else if (rec.dr.d_type == QType::NS || (rec.dr.d_type != QType::ENT && rec.auth)) { // skip empty non-terminals
      bitmap.set(rec.dr.d_type);
    }
  }
}

void PacketHandler::emitNSEC(std::unique_ptr<DNSPacket>& reply, const DNSName& name, const DNSName& next, int mode)
{
  NSECBitmap bitmap;
  if (d_sd.qname() == name) {
    computeNSECbitmap1(bitmap);
  }
  computeNSECbitmap2(bitmap, name);

  NSECRecordContent nrc;
  nrc.d_next = next;
  nrc.set(bitmap);
  nrc.set(QType::NSEC);
  nrc.set(QType::RRSIG);

  DNSZoneRecord rec;
  rec.dr.d_name = name;
  rec.dr.d_ttl = d_sd.getNegativeTTL();
  rec.dr.d_type = QType::NSEC;
  rec.dr.setContent(std::make_shared<NSECRecordContent>(std::move(nrc)));
  rec.dr.d_place = (mode == 5) ? DNSResourceRecord::ANSWER : DNSResourceRecord::AUTHORITY;
  rec.auth = true;
  // A proper value is required for the sake of addRRSigs() later.
  rec.domain_id = d_sd.domain_id;

  reply->addRecord(std::move(rec));
}

void PacketHandler::emitNSEC3(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const NSEC3PARAMRecordContent& ns3prc, const DNSName& name, const string& namehash, const string& nexthash, int mode)
{
  NSECBitmap bitmap;

  if (!name.empty()) {
    if (d_sd.qname() == name) {
      bitmap.set(QType::NSEC3PARAM);
      computeNSECbitmap1(bitmap);
      bitmap.set(QType::SOA); // 1dfd8ad SOA can live outside the records table
    }
    else if (mode == 6) {
      if (pkt.qtype.getCode() != QType::CDS) {
        bitmap.set(QType::CDS);
      }
      if (pkt.qtype.getCode() != QType::CDNSKEY) {
        bitmap.set(QType::CDNSKEY);
      }
    }
    computeNSECbitmap2(bitmap, name);
  }

  NSEC3RecordContent n3rc;
  n3rc.d_algorithm = ns3prc.d_algorithm;
  n3rc.d_flags = ns3prc.d_flags;
  n3rc.d_iterations = ns3prc.d_iterations;
  n3rc.d_salt = ns3prc.d_salt;
  n3rc.d_nexthash = nexthash;

  n3rc.set(bitmap);
  const auto numberOfTypesSet = n3rc.numberOfTypesSet();
  if (numberOfTypesSet != 0 && !(numberOfTypesSet == 1 && n3rc.isSet(QType::NS))) {
    n3rc.set(QType::RRSIG);
  }

  DNSZoneRecord rec;
  rec.dr.d_name = DNSName(toBase32Hex(namehash)) + d_sd.qname();
  rec.dr.d_ttl = d_sd.getNegativeTTL();
  rec.dr.d_type = QType::NSEC3;
  rec.dr.setContent(std::make_shared<NSEC3RecordContent>(std::move(n3rc)));
  rec.dr.d_place = (mode == 5) ? DNSResourceRecord::ANSWER : DNSResourceRecord::AUTHORITY;
  rec.auth = true;
  // A proper value is required for the sake of addRRSigs() later.
  rec.domain_id = d_sd.domain_id;

  reply->addRecord(std::move(rec));
}

/*
   mode 0 = No Data Responses, QTYPE is not DS
   mode 1 = No Data Responses, QTYPE is DS
   mode 2 = Wildcard No Data Responses
   mode 3 = Wildcard Answer Responses
   mode 4 = Name Error Responses
   mode 5 = Direct NSEC request
   mode 6 = Authenticated DNSSEC bootstrapping (RFC 9615)
*/
void PacketHandler::addNSECX(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const DNSName& target, const DNSName& wildcard, int mode)
{
  NSEC3PARAMRecordContent ns3rc;
  bool narrow = false;
  if (d_dk.getNSEC3PARAM(d_sd.zonename, &ns3rc, &narrow)) {
    if (mode != 5) { // no direct NSEC3 queries, rfc5155 7.2.8
      addNSEC3(pkt, reply, target, wildcard, ns3rc, narrow, mode);
    }
  }
  else {
    addNSEC(pkt, reply, target, wildcard, mode);
  }
}

bool PacketHandler::getNSEC3Hashes(bool narrow, const std::string& hashed, bool decrement, DNSName& unhashed, std::string& before, std::string& after, int mode) const
{
  bool ret{false};
  if (narrow) { // nsec3-narrow
    ret = true;
    before = hashed;
    if (decrement) {
      decrementHash(before);
      unhashed.clear();
    }
    after = hashed;
    incrementHash(after);
  }
  else {
    DNSName hashedName = DNSName(toBase32Hex(hashed));
    DNSName beforeName;
    DNSName afterName;
    if (!decrement && mode >= 2) {
      beforeName = hashedName;
    }
    ret = d_sd.db->getBeforeAndAfterNamesAbsolute(d_sd.domain_id, hashedName, unhashed, beforeName, afterName);
    before = fromBase32Hex(beforeName.toString());
    after = fromBase32Hex(afterName.toString());
  }
  return ret;
}

void PacketHandler::addNSEC3(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const DNSName& target, const DNSName& wildcard, const NSEC3PARAMRecordContent& nsec3param, bool narrow, int mode)
{
  DLOG(SLOG(g_log << "addNSEC3() mode=" << mode << " auth=" << d_sd.qname() << " target=" << target << " wildcard=" << wildcard << endl,
            d_slog->info(Logr::Debug, "addNSEC3()", "mode", Logging::Loggable(mode), "auth", Logging::Loggable(d_sd.qname()), "target", Logging::Loggable(target), "wildcard", Logging::Loggable(wildcard))));

  if (d_sd.db == nullptr) {
    if (!B.getSOAUncached(d_sd.zonename, d_sd)) {
      DLOG(SLOG(g_log << "Could not get SOA for domain" << endl,
                d_slog->info(Logr::Debug, "Could not get SOA for domain")));
      return;
    }
  }

  if (!d_sd.db->doesDNSSEC() && !narrow) {
    // We are in a configuration where the zone is primarily served by a
    // non-DNSSEC-capable backend, but DNSSEC keys have been added to the
    // zone in a second, DNSSEC-capable backend, which caused d_dnssec to
    // be set to true. While it would be nice to support such a zone
    // configuration, we don't. Log a warning and skip DNSSEC processing.
    SLOG(g_log << Logger::Notice << "Backend for zone '" << d_sd.qname() << "' does not support DNSSEC operation, not adding NSEC3 hashes" << endl,
         d_slog->info(Logr::Notice, "Backend does not support DNSSEC operation, not adding NSEC3 hashes", "zone", Logging::Loggable(d_sd.qname())));
    return;
  }

  bool doNextcloser = false;
  string before;
  string after;
  string hashed;
  DNSName unhashed;
  DNSName closest;

  if (mode == 2 || mode == 3 || mode == 4) {
    closest = wildcard;
    closest.chopOff();
  }
  else {
    closest = target;
  }

  // add matching NSEC3 RR
  if (mode != 3) {
    unhashed = (mode == 0 || mode == 1 || mode == 5) ? target : closest;
    hashed = hashQNameWithSalt(nsec3param, unhashed);
    DLOG(SLOG(g_log << "1 hash: " << toBase32Hex(hashed) << " " << unhashed << endl,
              d_slog->info(Logr::Debug, "1 hash", "hash", Logging::Loggable(toBase32Hex(hashed)), "unhashed", Logging::Loggable(unhashed))));

    getNSEC3Hashes(narrow, hashed, false, unhashed, before, after, mode);

    if (((mode == 0 && nsec3param.d_flags != 0) || mode == 1) && (hashed != before)) {
      DLOG(SLOG(g_log << "No matching NSEC3, do closest (provable) encloser" << endl,
                d_slog->info(Logr::Debug, "No matching NSEC3, do closest (provable) encloser")));

      bool doBreak = false;
      DNSZoneRecord dzr;
      while (closest.chopOff() && (closest != d_sd.qname())) { // stop at SOA
        B.lookup(QType(QType::ANY), closest, d_sd.domain_id, &pkt);
        while (B.get(dzr)) {
          if (dzr.auth) {
            B.lookupEnd();
            doBreak = true;
            break;
          }
        }
        if (doBreak) {
          break;
        }
      }
      doNextcloser = true;
      unhashed = closest;
      hashed = hashQNameWithSalt(nsec3param, unhashed);
      DLOG(SLOG(g_log << "1 hash: " << toBase32Hex(hashed) << " " << unhashed << endl,
                d_slog->info(Logr::Debug, "1 hash", "hash", Logging::Loggable(toBase32Hex(hashed)), "unhashed", Logging::Loggable(unhashed))));

      getNSEC3Hashes(narrow, hashed, false, unhashed, before, after);
    }

    if (!after.empty()) {
      DLOG(SLOG(g_log << "Done calling for matching, hashed: '" << toBase32Hex(hashed) << "' before='" << toBase32Hex(before) << "', after='" << toBase32Hex(after) << "'" << endl,
                d_slog->info(Logr::Debug, "Done calling for matching", "hash", Logging::Loggable(toBase32Hex(hashed)), "before", Logging::Loggable(toBase32Hex(before)), "after", Logging::Loggable(toBase32Hex(after)))));
      emitNSEC3(pkt, reply, nsec3param, unhashed, before, after, mode);
    }
  }

  // add covering NSEC3 RR
  if ((mode >= 2 && mode <= 4) || doNextcloser) {
    DNSName next(target);
    do {
      unhashed = next;
    } while (next.chopOff() && !(next == closest));

    hashed = hashQNameWithSalt(nsec3param, unhashed);
    DLOG(SLOG(g_log << "2 hash: " << toBase32Hex(hashed) << " " << unhashed << endl,
              d_slog->info(Logr::Debug, "2 hash", "hash", Logging::Loggable(toBase32Hex(hashed)), "unhashed", Logging::Loggable(unhashed))));

    getNSEC3Hashes(narrow, hashed, true, unhashed, before, after);
    DLOG(SLOG(g_log << "Done calling for covering, hashed: '" << toBase32Hex(hashed) << "' before='" << toBase32Hex(before) << "', after='" << toBase32Hex(after) << "'" << endl,
              d_slog->info(Logr::Debug, "Done calling for covering", "hash", Logging::Loggable(toBase32Hex(hashed)), "before", Logging::Loggable(toBase32Hex(before)), "after", Logging::Loggable(toBase32Hex(after)))));
    emitNSEC3(pkt, reply, nsec3param, unhashed, before, after, mode);
  }

  // wildcard denial
  if (mode == 2 || mode == 4) {
    unhashed = g_wildcarddnsname + closest;

    hashed = hashQNameWithSalt(nsec3param, unhashed);
    DLOG(SLOG(g_log << "3 hash: " << toBase32Hex(hashed) << " " << unhashed << endl,
              d_slog->info(Logr::Debug, "3 hash", "hashed", Logging::Loggable(toBase32Hex(hashed)), "unhashed", Logging::Loggable(unhashed))));

    getNSEC3Hashes(narrow, hashed, (mode != 2), unhashed, before, after);
    DLOG(SLOG(g_log << "Done calling for '*', hashed: '" << toBase32Hex(hashed) << "' before='" << toBase32Hex(before) << "', after='" << toBase32Hex(after) << "'" << endl,
              d_slog->info(Logr::Debug, "Done calling for '*'", "hash", Logging::Loggable(toBase32Hex(hashed)), "before", Logging::Loggable(toBase32Hex(before)), "after", Logging::Loggable(toBase32Hex(after)))));
    emitNSEC3(pkt, reply, nsec3param, unhashed, before, after, mode);
  }
}

void PacketHandler::addNSEC(DNSPacket& /* pkt */, std::unique_ptr<DNSPacket>& reply, const DNSName& target, const DNSName& wildcard, int mode)
{
  DLOG(SLOG(g_log << "addNSEC() mode=" << mode << " auth=" << d_sd.qname() << " target=" << target << " wildcard=" << wildcard << endl,
            d_slog->info(Logr::Debug, "addNSEC()", "mode", Logging::Loggable(mode), "auth", Logging::Loggable(d_sd.qname()), "target", Logging::Loggable(target), "wildcard", Logging::Loggable(wildcard))));

  if (d_sd.db == nullptr) {
    if (!B.getSOAUncached(d_sd.zonename, d_sd)) {
      DLOG(SLOG(g_log << "Could not get SOA for domain" << endl,
                d_slog->info(Logr::Debug, "Could not get SOA for domain")));
    }
    if (d_sd.db == nullptr) {
      // This return statement used to be part of the if() statement above,
      // for getSOAUncached(), if successful, will have taken care of making
      // sure d_sd.db is a valid pointer, but static analyzers are not aware
      // of this and will complain about a possible nullptr dereference below.
      return;
    }
  }

  if (!d_sd.db->doesDNSSEC()) {
    // We are in a configuration where the zone is primarily served by a
    // non-DNSSEC-capable backend, but DNSSEC keys have been added to the
    // zone in a second, DNSSEC-capable backend, which caused d_dnssec to
    // be set to true. While it would be nice to support such a zone
    // configuration, we don't. Log a warning and skip DNSSEC processing.
    SLOG(g_log << Logger::Notice << "Backend for zone '" << d_sd.qname() << "' does not support DNSSEC operation, not adding NSEC records" << endl,
         d_slog->info(Logr::Notice, "Backend does not support DNSSEC operation, not adding NSEC records", "zone", Logging::Loggable(d_sd.qname())));
    return;
  }

  DNSName before;
  DNSName after;
  d_sd.db->getBeforeAndAfterNames(d_sd.domain_id, d_sd.zonename, target, before, after);
  if (mode != 5 || before == target) {
    emitNSEC(reply, before, after, mode);
  }

  if (mode == 2 || mode == 4) {
    // wildcard NO-DATA or wildcard denial
    before.clear();
    DNSName closest(wildcard);
    if (mode == 4) {
      closest.chopOff();
      closest.prependRawLabel("*");
    }
    d_sd.db->getBeforeAndAfterNames(d_sd.domain_id, d_sd.zonename, closest, before, after);
    emitNSEC(reply, before, after, mode);
  }
}

/* Semantics:

- only one backend owns the SOA of a zone
- only one AXFR per zone at a time - double startTransaction should fail
- backends implement transaction semantics

How BindBackend implements this:
   startTransaction makes a file
   feedRecord sends everything to that file
   commitTransaction moves that file atomically over the regular file, and triggers a reload
   abortTransaction removes the file

How SQL backends implement this:
   startTransaction starts a sql transaction, which also deletes all records if requested
   feedRecord is an insert statement
   commitTransaction commits the transaction
   abortTransaction aborts it

*/

int PacketHandler::tryAutoPrimary(const DNSPacket& pkt)
{
  if (pkt.d_tcp) {
    // Do it right now if the client is TCP (rarely happens)
    return tryAutoPrimarySynchronous(pkt, pkt.getTSIGKeyname());
  }
  // Queue it if the client is on UDP; the communicator will invoke
  // tryAutoPrimarySynchronous later.
  Communicator.addTryAutoPrimaryRequest(pkt);
  return RCode::NoError;
}

int PacketHandler::tryAutoPrimarySynchronous(const DNSPacket& pkt, const DNSName& tsigkeyname)
{
  ComboAddress remote = pkt.getInnerRemote();
  if (pkt.hasEDNSSubnet() && pdns::isAddressTrustedNotificationProxy(remote)) {
    remote = pkt.getRealRemote().getNetwork();
  }
  else {
    remote = pkt.getInnerRemote();
  }
  remote.setPort(53);

  Resolver::res_t nsset;
  try {
    Resolver resolver(d_slog);
    uint32_t theirserial{0};
    resolver.getSoaSerial(remote, pkt.qdomain, &theirserial);
    resolver.resolve(remote, pkt.qdomain, QType::NS, &nsset);
  }
  catch (ResolverException& re) {
    SLOG(g_log << Logger::Error << "Error resolving SOA or NS for " << pkt.qdomain << " at: " << remote << ": " << re.reason << endl,
         d_slog->error(Logr::Error, re.reason, "Error resolving SOA or NS", "domain", Logging::Loggable(pkt.qdomain), "remote", Logging::Loggable(remote)));
    return RCode::ServFail;
  }

  // check if the returned records are NS records
  bool haveNS = false;
  for (const auto& nsrec : nsset) {
    if (nsrec.qtype == QType::NS) {
      haveNS = true;
    }
  }

  if (!haveNS) {
    SLOG(g_log << Logger::Error << "While checking for autoprimary, did not find NS for " << pkt.qdomain << " at: " << remote << endl,
         d_slog->info(Logr::Error, "While checking for autoprimary, did not find NS", "domain", Logging::Loggable(pkt.qdomain), "remote", Logging::Loggable(remote)));
    return RCode::ServFail;
  }

  string nameserver;
  string account;
  DNSBackend* backend{nullptr};

  if (!::arg().mustDo("allow-unsigned-autoprimary") && tsigkeyname.empty()) {
    SLOG(g_log << Logger::Error << "Received unsigned NOTIFY for " << pkt.qdomain << " from potential autoprimary " << remote << ". Refusing." << endl,
         d_slog->info(Logr::Error, "Received unsigned NOTIFY", "domain", Logging::Loggable(pkt.qdomain), "potential autoprimary", Logging::Loggable(remote)));
    return RCode::Refused;
  }

  ZoneName zonename(pkt.qdomain);
  if (!B.autoPrimaryBackend(remote.toString(), zonename, nsset, &nameserver, &account, &backend)) {
    if (g_slogStructured) {
      std::ostringstream oss;
      bool first{false};
      for (const auto& drr : nsset) {
        if (drr.qtype == QType::NS) {
          if (first) {
            oss << ",";
            first = false;
          }
          oss << drr.content;
        }
      }
      d_slog->info(Logr::Error, "Unable to find backend willing to host domain", "domain", Logging::Loggable(pkt.qdomain), "potential autoprimary", Logging::Loggable(remote), "remote nameservers", Logging::Loggable(oss.str()));
    }
    else {
      g_log << Logger::Error << "Unable to find backend willing to host " << pkt.qdomain << " for potential autoprimary " << remote << ". Remote nameservers: " << endl;
      for (const auto& nsrec : nsset) {
        if (nsrec.qtype == QType::NS) {
          g_log << Logger::Error << nsrec.content << endl;
        }
      }
    }
    return RCode::Refused;
  }
  try {
    DomainInfo info;
    if (!backend->createSecondaryDomain(remote.toString(), zonename, nameserver, account, info, false)) {
      SLOG(g_log << Logger::Error << "Failed to create " << zonename << " for potential autoprimary " << remote << endl,
           d_slog->info(Logr::Error, "Failed to create zone for potential autoprimary", "zone", Logging::Loggable(zonename), "potential autoprimary", Logging::Loggable(remote)));
      return RCode::ServFail;
    }
    g_zoneCache.add(zonename, info.id);
    if (!tsigkeyname.empty()) {
      vector<string> meta;
      meta.push_back(tsigkeyname.toStringNoDot());
      backend->setDomainMetadata(zonename, "AXFR-MASTER-TSIG", meta);
    }
    // Now that we have created the secondary, fetch its contents.
    info.receivedNotify = true;
    Communicator.addSecondaryCheckRequest(info, pkt.getInnerRemote());
  }
  catch (PDNSException& ae) {
    SLOG(g_log << Logger::Error << "Database error trying to create " << zonename << " for potential autoprimary " << remote << ": " << ae.reason << endl,
         d_slog->error(Logr::Error, ae.reason, "Database error trying to create zone for potential autoprimary", "zone", Logging::Loggable(zonename), "potential autoprimary", Logging::Loggable(remote)));
    return RCode::ServFail;
  }
  SLOG(g_log << Logger::Warning << "Created new secondary zone '" << zonename << "' from autoprimary " << remote << endl,
       d_slog->info(Logr::Warning, "Created new secondary zone from autoprimary", "zone", Logging::Loggable(zonename), "autoprimary", Logging::Loggable(remote)));
  return RCode::NoError;
}

int PacketHandler::processNotify(const DNSPacket& pkt)
{
  ZoneName zonename(pkt.qdomain);
  /* now what?
     was this notification from an approved address?
     was this notification approved by TSIG?
     We determine our internal SOA id (via UeberBackend)
     We determine the SOA at our (known) primary
     if primary is higher -> do stuff
  */

  SLOG(g_log << Logger::Debug << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << endl,
       d_slog->info(Logr::Debug, "Received NOTIFY", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));

  if (!::arg().mustDo("secondary") && s_forwardNotify.empty()) {
    SLOG(g_log << Logger::Warning << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " but secondary support is disabled in the configuration" << endl,
         d_slog->info(Logr::Warning, "Received NOTIFY but secondary support is currently disabled", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
    return RCode::Refused;
  }

  // Sender verification
  //
  if (!s_allowNotifyFrom.match(pkt.getInnerRemote()) || pkt.d_havetsig) {
    if (pkt.d_havetsig && !pkt.getTSIGKeyname().empty()) {
      SLOG(g_log << Logger::Notice << "Received secure NOTIFY for " << zonename << " from " << pkt.getRemoteString() << ", with TSIG key '" << pkt.getTSIGKeyname() << "'" << endl,
           d_slog->info(Logr::Notice, "Received secure NOTIFY", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString()), "tsig key", Logging::Loggable(pkt.getTSIGKeyname())));
    }
    else {
      SLOG(g_log << Logger::Warning << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " but the remote is not providing a TSIG key or in allow-notify-from (Refused)" << endl,
           d_slog->info(Logr::Warning, "Received NOTIFY but remote is either not providing a TSIG key or not listed in allow-notify-from (Refused)", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
      return RCode::Refused;
    }
  }

  if ((!::arg().mustDo("allow-unsigned-notify") && !pkt.d_havetsig) || pkt.d_havetsig) {
    if (!pkt.d_havetsig) {
      SLOG(g_log << Logger::Warning << "Received unsigned NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " while a TSIG key was required (Refused)" << endl,
           d_slog->info(Logr::Warning, "Received unsigned NOTIFY while a TSIG key was required (Refused)", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
      return RCode::Refused;
    }
    vector<string> meta;
    if (B.getDomainMetadata(zonename, "AXFR-MASTER-TSIG", meta) && !meta.empty()) {
      DNSName expected{meta[0]};
      if (pkt.getTSIGKeyname() != expected) {
        SLOG(g_log << Logger::Warning << "Received secure NOTIFY for " << zonename << " from " << pkt.getRemoteString() << ": expected TSIG key '" << expected << "', got '" << pkt.getTSIGKeyname() << "' (Refused)" << endl,
             d_slog->info(Logr::Warning, "Received secure NOTIFY with unexpected TSIG key (Refused)", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString()), "expected", Logging::Loggable(expected), "key received", Logging::Loggable(pkt.getTSIGKeyname())));
        return RCode::Refused;
      }
    }
  }

  // Domain verification
  //
  DomainInfo info;
  if (!B.getDomainInfo(zonename, info, false) || info.backend == nullptr) {
    if (::arg().mustDo("autosecondary")) {
      SLOG(g_log << Logger::Warning << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " for which we are not authoritative, trying autoprimary" << endl,
           d_slog->info(Logr::Warning, "Received NOTIFY for a zone for which we are not authoritative, trying autoprimary", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
      return tryAutoPrimary(pkt);
    }
    SLOG(g_log << Logger::Notice << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " for which we are not authoritative (Refused)" << endl,
         d_slog->info(Logr::Notice, "Received NOTIFY for a zone for which we are not authoritative (Refused)", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
    return RCode::Refused;
  }

  if (pdns::isAddressTrustedNotificationProxy(pkt.getInnerRemote())) {
    if (info.primaries.empty()) {
      SLOG(g_log << Logger::Warning << "Received NOTIFY for " << zonename << " from trusted-notification-proxy " << pkt.getRemoteString() << ", zone does not have any primaries defined (Refused)" << endl,
           d_slog->info(Logr::Warning, "Received NOTIFY from trusted-notification-proxy, but zone does not have any primaries defined (Refused)", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
      return RCode::Refused;
    }
    SLOG(g_log << Logger::Notice << "Received NOTIFY for " << zonename << " from trusted-notification-proxy " << pkt.getRemoteString() << endl,
         d_slog->info(Logr::Warning, "Received NOTIFY from trusted-notification-proxy", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
  }
  else if (::arg().mustDo("primary") && info.isPrimaryType()) {
    SLOG(g_log << Logger::Warning << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " but we are primary (Refused)" << endl,
         d_slog->info(Logr::Warning, "Received NOTIFY but we are primary (Refused)", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
    return RCode::Refused;
  }
  else if (!info.isPrimary(pkt.getInnerRemote())) {
    SLOG(g_log << Logger::Warning << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " which is not a primary (Refused)" << endl,
         d_slog->info(Logr::Warning, "Received NOTIFY but not a primary zone (Refused)", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
    return RCode::Refused;
  }

  if (!s_forwardNotify.empty()) {
    set<string> forwardNotify(s_forwardNotify);
    for (const auto& forward : forwardNotify) {
      SLOG(g_log << Logger::Notice << "Relaying notification of domain " << zonename << " from " << pkt.getRemoteString() << " to " << forward << endl,
           d_slog->info(Logr::Notice, "Relaying notification", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString()), "to", Logging::Loggable(forward)));
      Communicator.notify(zonename, forward);
    }
  }

  if (::arg().mustDo("secondary")) {
    SLOG(g_log << Logger::Notice << "Received NOTIFY for " << zonename << " from " << pkt.getRemoteString() << " - queueing check" << endl,
         d_slog->info(Logr::Notice, "Received NOTIFY, queueing check", "zone", Logging::Loggable(zonename), "from", Logging::Loggable(pkt.getRemoteString())));
    info.receivedNotify = true;
    Communicator.addSecondaryCheckRequest(info, pkt.getInnerRemote());
  }
  return RCode::NoError;
}

static bool validDNSName(const DNSName& name)
{
  if (!g_8bitDNS) {
    return !name.has8bitBytes();
  }
  return true;
}

std::unique_ptr<DNSPacket> PacketHandler::question(DNSPacket& pkt)
{
  std::unique_ptr<DNSPacket> ret{nullptr};

  if (d_pdl) {
    ret = d_pdl->prequery(pkt);
    if (ret) {
      return ret;
    }
  }

  if (pkt.d.rd) {
    static AtomicCounter& rdqueries = *S.getPointer("rd-queries");
    rdqueries++;
  }

  return doQuestion(pkt);
}

void PacketHandler::makeNXDomain(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const DNSName& target, const DNSName& wildcard)
{
  DNSZoneRecord dzr;
  dzr = makeEditedDNSZRFromSOAData(d_dk, d_sd, DNSResourceRecord::AUTHORITY, d_slog);
  dzr.dr.d_ttl = d_sd.getNegativeTTL();
  reply->addRecord(std::move(dzr));

  if (d_dnssec) {
    addNSECX(pkt, reply, target, wildcard, 4);
  }

  reply->setRcode(RCode::NXDomain);
}

void PacketHandler::makeNOError(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const DNSName& target, const DNSName& wildcard, int mode)
{
  DNSZoneRecord dzr;
  dzr = makeEditedDNSZRFromSOAData(d_dk, d_sd, DNSResourceRecord::AUTHORITY, d_slog);
  dzr.dr.d_ttl = d_sd.getNegativeTTL();
  reply->addRecord(std::move(dzr));

  if (d_dnssec) {
    addNSECX(pkt, reply, target, wildcard, mode);
  }

  S.inc("noerror-packets");
  S.ringAccount("noerror-queries", pkt.qdomain, pkt.qtype);
}

bool PacketHandler::addDSforNS(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const DNSName& dsname)
{
  //cerr<<"Trying to find a DS for '"<<dsname<<"', domain_id = "<<d_sd.domain_id<<endl;
  B.lookup(QType(QType::DS), dsname, d_sd.domain_id, &pkt);
  DNSZoneRecord dzr;
  bool gotOne = false;
  while (B.get(dzr)) {
    gotOne = true;
    dzr.dr.d_place = DNSResourceRecord::AUTHORITY;
    reply->addRecord(std::move(dzr));
  }
  return gotOne;
}

bool PacketHandler::tryReferral(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const DNSName& target, bool retargeted)
{
  vector<DNSZoneRecord> rrset = getBestReferralNS(pkt, target);
  if (rrset.empty()) {
    return false;
  }

  DNSName name = rrset.begin()->dr.d_name;
  for (auto& rec : rrset) {
    rec.dr.d_place = DNSResourceRecord::AUTHORITY;
    reply->addRecord(std::move(rec));
  }
  if (!retargeted) {
    reply->setA(false);
  }

  if (d_dnssec && !addDSforNS(pkt, reply, name)) {
    addNSECX(pkt, reply, name, DNSName(), 1);
  }

  return true;
}

void PacketHandler::completeANYRecords(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, const DNSName& target)
{
  addNSECX(pkt, reply, target, DNSName(), 5);
  if (d_sd.qname() == pkt.qdomain) {
    if (!isPresigned()) {
      addDNSKEY(pkt, reply);
      addCDNSKEY(pkt, reply, d_sd);
      addCDS(pkt, reply, d_sd);
    }
    addNSEC3PARAM(pkt, reply);
  }
}

bool PacketHandler::tryAuthSignal(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, DNSName& target)
{
  DLOG(SLOG(g_log << Logger::Warning << "Let's try authenticated DNSSEC bootstrapping (RFC 9615) ..." << endl,
            d_slog->info(Logr::Warning, "Let's try authenticated DNSSEC bootstrapping (RFC 9615) ...")));
  if (!d_sd.zonename.operator const DNSName&().hasLabels() || !pdns_iequals(d_sd.zonename.operator const DNSName&().getRawLabel(0), "_signal") || !d_dk.isSignalingZone(d_sd.zonename)) {
    return false;
  }

  // Check that we're doing online signing in narrow mode (as we don't know next owner names)
  if (!isSecuredZone() || isPresigned()) {
    SLOG(g_log << Logger::Warning << "Signaling zone '" << d_sd.zonename << "' must be secured (but not presigned!); synthesis disabled (" << target << "/" << pkt.qtype << " from " << pkt.getRemoteString() << ")" << endl,
         d_slog->info(Logr::Warning, "Signaling zone must be secured (but not presigned!); synthesis disabled", "zone", Logging::Loggable(d_sd.zonename), "target", Logging::Loggable(pkt.qtype), "from", Logging::Loggable(pkt.getRemoteString())));
    return false;
  }
  bool narrow{false};
  if (!d_dk.getNSEC3PARAM(d_sd.zonename, nullptr, &narrow) || !narrow) {
    SLOG(g_log << Logger::Warning << "Signaling zone '" << d_sd.zonename << "' must use NSEC3 narrow; synthesis disabled (" << target << "/" << pkt.qtype << ")"
               << " from " << pkt.getRemoteString() << ")" << endl,
         d_slog->info(Logr::Warning, "Signaling zone must use NSEC3 narrow; synthesis disabled", "zone", Logging::Loggable(d_sd.zonename), "target", Logging::Loggable(pkt.qtype), "from", Logging::Loggable(pkt.getRemoteString())));
    return false;
  }

  // Check for prefix mismatch
  if (!target.hasLabels() || !pdns_iequals(target.getRawLabel(0), "_dsboot")) {
    makeNOError(pkt, reply, target, DNSName(), 0); // could be ENT
    return true;
  }

  // Check for qtype match
  if (pkt.qtype.getCode() != QType::CDS && pkt.qtype.getCode() != QType::CDNSKEY) {
    // We don't know at this point whether CDS/CDNSKEY exist, so let's add both to DoE type map
    makeNOError(pkt, reply, target, DNSName(), 6);
    return true;
  }

  // Extract target zone name and fetch zone
  SOAData zone_sd;
  ZoneName zone = ZoneName(target.makeRelative(d_sd.zonename));
  zone.chopOff();
  // Zone must exist, but need not be secured (could be using front-sign setup)
  if (!B.getAuth(zone, pkt.qtype, &zone_sd, true, &pkt) || zone_sd.zonename != zone) {
    return false; // Bootstrap target zone unknown, NXDOMAIN at _dsboot is OK
  }

  // Insert synthetic response
  bool haveOne = false;
  bool autoPublish = !d_dk.isPresigned(zone);
  std::string val;
  if (pkt.qtype.getCode() == QType::CDS) {
    d_dk.getPublishCDS(zone, val);
    autoPublish &= !val.empty();
    if (autoPublish) {
      haveOne = addCDS(pkt, reply, zone_sd);
    }
  }
  else if (pkt.qtype.getCode() == QType::CDNSKEY) {
    d_dk.getPublishCDNSKEY(zone, val);
    autoPublish &= !val.empty();
    if (autoPublish) {
      haveOne = addCDNSKEY(pkt, reply, zone_sd);
    }
  }
  if (!autoPublish) {
    DNSZoneRecord rec;
    B.lookup(pkt.qtype.getCode(), DNSName(zone), zone_sd.domain_id, &pkt);
    while (B.get(rec)) {
      rec.dr.d_name = pkt.qdomain;
      reply->addRecord(std::move(rec));
      haveOne = true;
    }
  }
  if (!haveOne) {
    makeNOError(pkt, reply, target, DNSName(), 6); // other type might exist
  }
  return true;
}

bool PacketHandler::tryDNAME(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, DNSName& target)
{
  if (!d_doDNAME) {
    return false;
  }
  DLOG(SLOG(g_log << Logger::Warning << "Let's try DNAME.." << endl,
            d_slog->info(Logr::Warning, "Let's try DNAME...")));
  vector<DNSZoneRecord> rrset;
  try {
    getBestDNAMESynth(pkt, target, rrset);
    if (!rrset.empty()) {
      for (auto& record : rrset) {
        record.dr.d_place = DNSResourceRecord::ANSWER;
        reply->addRecord(std::move(record));
      }
      return true;
    }
  }
  catch (const std::range_error& e) {
    // Add the DNAME regardless, but throw to let the caller know we could not
    // synthesize a CNAME
    if (!rrset.empty()) {
      for (auto& record : rrset) {
        record.dr.d_place = DNSResourceRecord::ANSWER;
        reply->addRecord(std::move(record));
      }
    }
    throw e;
  }
  return false;
}
bool PacketHandler::tryWildcard(DNSPacket& pkt, std::unique_ptr<DNSPacket>& reply, DNSName& target, DNSName& wildcard, bool& retargeted, bool& nodata)
{
  retargeted = nodata = false;
  DNSName bestmatch;

  vector<DNSZoneRecord> rrset;
  if (!getBestWildcard(pkt, target, wildcard, &rrset)) {
    return false;
  }

  if (rrset.empty()) {
    DLOG(SLOG(g_log << "Wildcard matched something, but not of the correct type" << endl,
              d_slog->info(Logr::Debug, "Wildcard matched something, but not of the correct type")));
    nodata = true;
  }
  else {
    bestmatch = target;
    for (auto& rec : rrset) {
      rec.wildcardname = rec.dr.d_name;
      rec.dr.d_name = bestmatch;

      if (rec.dr.d_type == QType::CNAME) {
        retargeted = true;
        target = getRR<CNAMERecordContent>(rec.dr)->getTarget();
      }

      rec.dr.d_place = DNSResourceRecord::ANSWER;
      reply->addRecord(std::move(rec));
    }
  }
  if (d_dnssec && !nodata) {
    addNSECX(pkt, reply, bestmatch, wildcard, 3);
  }

  return true;
}

static void fillProtoZeroMessageFromDNSPacket(pdns::ProtoZero::Message& msg, DNSPacket& pkt)
{
  struct timeval now{};

  gettimeofday(&now, nullptr);
  msg.setRequest(getUniqueID(), pkt.getRemote(), pkt.getLocal(), pkt.qdomain, pkt.qtype, pkt.qclass, pkt.d.id, pkt.d_tcp ? pdns::ProtoZero::Message::TransportProtocol::TCP : pdns::ProtoZero::Message::TransportProtocol::UDP, pkt.getString().length());

  if (pkt.hasEDNS()) {
    msg.setEDNSVersion(pkt.getEDNSVersion());
  }

  msg.setTime(now.tv_sec, now.tv_usec);
  msg.setHeaderFlags(*getFlagsFromDNSHeader(&pkt.d));

  if (pkt.d.qr == 0) {
    msg.setType(pdns::ProtoZero::Message::MessageType::DNSQueryType);
  }
  else {
    msg.setType(pdns::ProtoZero::Message::MessageType::DNSResponseType);
  }
}

static inline bool mustSendProtoBuf()
{
  return !g_remote_loggers.empty();
}

static void sendProtobuf(const std::string& data)
{
  for (const auto& logger : g_remote_loggers) {
    std::ignore = logger->queueData(data);
  }
}

//! Called by the Distributor to ask a question. Returns 0 in case of an error
std::unique_ptr<DNSPacket> PacketHandler::doQuestion(DNSPacket& pkt)
{
  if (pkt.d.qr) { // QR bit from dns packet (thanks RA from N)
    if (d_logDNSDetails) {
      SLOG(g_log << Logger::Error << "Received an answer (non-query) packet from " << pkt.getRemoteString() << ", dropping" << endl,
           d_slog->info(Logr::Error, "Received an answer (non-query) packet, dropping", "from", Logging::Loggable(pkt.getRemoteString())));
    }
    S.inc("corrupt-packets");
    S.ringAccount("remotes-corrupt", pkt.getInnerRemote());
    return nullptr;
  }

  if (pkt.d.tc) { // truncated query. MOADNSParser would silently parse this packet in an incomplete way.
    if (d_logDNSDetails) {
      SLOG(g_log << Logger::Error << "Received truncated query packet from " << pkt.getRemoteString() << ", dropping" << endl,
           d_slog->info(Logr::Error, "Received truncated query packet, dropping", "from", Logging::Loggable(pkt.getRemoteString())));
    }
    S.inc("corrupt-packets");
    S.ringAccount("remotes-corrupt", pkt.getInnerRemote());
    return nullptr;
  }

  bool doProtobuf = mustSendProtoBuf();

  if (doProtobuf) {
    std::string data;
    pdns::ProtoZero::Message msg{data};

    fillProtoZeroMessageFromDNSPacket(msg, pkt);
    sendProtobuf(data);
  }

  auto resp = doQuestionInner(pkt);

  if (resp && doProtobuf) {
    std::string data;
    pdns::ProtoZero::Message msg{data};

    fillProtoZeroMessageFromDNSPacket(msg, *resp);
    sendProtobuf(data);
  }

  return resp;
}

std::unique_ptr<DNSPacket> PacketHandler::doQuestionInner(DNSPacket& pkt)
{
  bool noCache = false;

  if (pkt.hasEDNS()) {
    if (pkt.getEDNSVersion() > 0) {
      auto resp = pkt.replyPacket();
      // PacketWriter::addOpt will take care of setting this correctly in the packet
      resp->setEDNSRcode(ERCode::BADVERS);
      return resp;
    }
    if (pkt.hasEDNSCookie()) {
      if (!pkt.hasWellFormedEDNSCookie()) {
        auto resp = pkt.replyPacket();
        resp->setRcode(RCode::FormErr);
        return resp;
      }
      if (!pkt.hasValidEDNSCookie() && !pkt.d_tcp) {
        auto resp = pkt.replyPacket();
        resp->setEDNSRcode(ERCode::BADCOOKIE);
        return resp;
      }
    }
  }

  if (pkt.d_havetsig) {
    DNSName tsigkeyname;
    string secret;
    TSIGRecordContent trc;
    if (!checkForCorrectTSIG(pkt, &tsigkeyname, &secret, &trc)) {
      auto resp = pkt.replyPacket(); // generate an empty reply packet
      if (d_logDNSDetails) {
        SLOG(g_log << Logger::Error << "Received a TSIG signed message with a non-validating key" << endl,
             d_slog->info(Logr::Error, "Received a TSIG-signed message with a non-validating key"));
      }
      // RFC3007 describes that a non-secure message should be sending Refused for DNS Updates
      if (pkt.d.opcode == Opcode::Update) {
        resp->setRcode(RCode::Refused);
      }
      else {
        resp->setRcode(RCode::NotAuth);
      }
      return resp;
    }
    getTSIGHashEnum(trc.d_algoName, pkt.d_tsig_algo);
#ifdef ENABLE_GSS_TSIG
    if (g_doGssTSIG && pkt.d_tsig_algo == TSIG_GSS) {
      GssContext gssctx(tsigkeyname);
      if (!gssctx.getPeerPrincipal(pkt.d_peer_principal)) {
        SLOG(g_log << Logger::Warning << "Failed to extract peer principal from GSS context with keyname '" << tsigkeyname << "'" << endl,
             d_slog->info(Logr::Warning, "Failed to extract peer principal from GSS context", "key", Logging::Loggable(tsigkeyname)));
      }
    }
#endif
    pkt.setTSIGDetails(trc, tsigkeyname, secret, trc.d_mac); // this will get copied by replyPacket()
    noCache = true;
  }

  if (pkt.qtype == QType::TKEY) {
    auto resp = pkt.replyPacket(); // generate an empty reply packet, possibly with TSIG details inside
    this->tkeyHandler(pkt, resp);
    return resp;
  }

  try {

    // XXX FIXME do this in DNSPacket::parse ?

    if (!validDNSName(pkt.qdomain)) {
      if (d_logDNSDetails) {
        SLOG(g_log << Logger::Error << "Received a malformed qdomain from " << pkt.getRemoteString() << ", '" << pkt.qdomain << "': sending servfail" << endl,
             d_slog->info(Logr::Error, "Received a malformed qdomain; sending servfail", "qdomain", Logging::Loggable(pkt.qdomain), "from", Logging::Loggable(pkt.getRemoteString())));
      }
      S.inc("corrupt-packets");
      S.ringAccount("remotes-corrupt", pkt.getInnerRemote());
      S.inc("servfail-packets");
      auto resp = pkt.replyPacket(); // generate an empty reply packet
      resp->setRcode(RCode::ServFail);
      return resp;
    }

    using opcodeHandler = std::unique_ptr<DNSPacket> (PacketHandler::*)(DNSPacket&, bool);
    const static std::array<opcodeHandler, 16> opcodeHandlers = {
      &PacketHandler::opcodeQuery,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotify,
      &PacketHandler::opcodeUpdate,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,

      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented,
      &PacketHandler::opcodeNotImplemented};

    return (this->*(opcodeHandlers.at(pkt.d.opcode)))(pkt, noCache);
  }
  catch (const DBException& e) {
    SLOG(g_log << Logger::Error << "Backend reported condition which prevented lookup (" + e.reason + ") sending out servfail" << endl,
         d_slog->error(Logr::Error, e.reason, "Backend reported condition which prevented lookup; sending servfail"));
    auto resp = pkt.replyPacket(); // generate an empty reply packet
    resp->setRcode(RCode::ServFail);
    S.inc("servfail-packets");
    S.ringAccount("servfail-queries", pkt.qdomain, pkt.qtype);
    return resp;
  }
  catch (const PDNSException& e) {
    SLOG(g_log << Logger::Error << "Backend reported permanent error which prevented lookup (" + e.reason + "), aborting" << endl,
         d_slog->error(Logr::Error, e.reason, "Backend reported permanent error which prevented lookup; aborting"));
    throw; // we WANT to die at this point
  }
  catch (const std::exception& e) {
    SLOG(g_log << Logger::Error << "Exception building answer packet for " << pkt.qdomain << "/" << pkt.qtype.toString() << " (" << e.what() << ") sending out servfail" << endl,
         d_slog->error(Logr::Error, e.what(), "Exception building answer packet; sending servfail", "query", Logging::Loggable(pkt.qdomain), "type", Logging::Loggable(pkt.qtype)));
    auto resp = pkt.replyPacket(); // generate an empty reply packet
    resp->setRcode(RCode::ServFail);
    S.inc("servfail-packets");
    S.ringAccount("servfail-queries", pkt.qdomain, pkt.qtype);
    return resp;
  }
}

bool PacketHandler::opcodeQueryInner(DNSPacket& pkt, queryState& state)
{
  state.reply = pkt.replyPacket(); // generate an empty reply packet, possibly with TSIG details inside

#if 0
  SLOG(g_log<<Logger::Warning<<"Query for '"<<pkt.qdomain<<"' "<<pkt.qtype.toString()<<" from "<<pkt.getRemoteString()<< " (tcp="<<pkt.d_tcp<<")"<<endl,
       d_slog->info(Logr::Warning, "Query", "domain", Logging::Loggable(pkt.qdomain), "type", Logging::Loggable(pkt.qtype), "from", Logging::Loggable(pkt.getRemoteString()), "tcp", Logging::Loggable(pkt.d_tcp)));
#endif

  if (pkt.qtype.getCode() == QType::IXFR) {
    state.reply->setRcode(RCode::Refused);
    return false;
  }

  state.target = pkt.qdomain;

  // catch chaos qclass requests
  if (pkt.qclass == QClass::CHAOS) {
    return doChaosRequest(pkt, state.reply, state.target) != 0;
  }

  // we only know about qclass IN (and ANY), send Refused for everything else.
  if (pkt.qclass != QClass::IN && pkt.qclass != QClass::ANY) {
    state.reply->setRcode(RCode::Refused);
    return false;
  }

  // send TC for udp ANY query if any-to-tcp is enabled.
  if (pkt.qtype.getCode() == QType::ANY && !pkt.d_tcp && g_anyToTcp) {
    state.reply->d.tc = 1;
    state.reply->commitD();
    return false;
  }

  // for qclass ANY the response should never be authoritative unless the response covers all classes.
  if (pkt.qclass == QClass::ANY) {
    state.reply->setA(false);
  }

  int retargetcount{0};
  while (true) {
    state.retargeted = false;
    bool result = opcodeQueryInner2(pkt, state, retargetcount != 0);
    if (!state.retargeted) {
      return result;
    }
    retargetcount++;
    if (retargetcount > 10) {
      SLOG(g_log << Logger::Warning << "Abort CNAME chain resolution after " << --retargetcount << " redirects, sending out servfail. Initial query: '" << pkt.qdomain << "'" << endl,
           d_slog->info(Logr::Warning, "Aborting CNAME chain resolution; sending servfail", "query", Logging::Loggable(pkt.qdomain), "redirects", Logging::Loggable(--retargetcount)));
      state.reply = pkt.replyPacket();
      state.reply->setRcode(RCode::ServFail);
      return false;
    }
  }
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity): TODO continue splitting this into smaller pieces
bool PacketHandler::opcodeQueryInner2(DNSPacket& pkt, queryState& state, bool retargeted)
{
  DNSZoneRecord zrr;

  if (retargeted && !d_doResolveAcrossZones && !state.target.isPartOf(state.reply->qdomainzone)) {
    // We are following a retarget outside the initial zone (and do not need to check getAuth to know this). Config asked us not to do that.
    // This is a performance optimization, the generic case is checked after getAuth below.
    return true;
  }

  // Reset possibly dangling data associated to d_sd.
  d_doLua.reset();
  d_ispresigned.reset();
  d_issecuredzone.reset();

  if (!B.getAuth(ZoneName(state.target), pkt.qtype, &d_sd, true, &pkt)) {
    DLOG(SLOG(g_log << Logger::Error << "We have no authority over zone '" << state.target << "'" << endl,
              d_slog->info(Logr::Error, "We have no authority over zone", "zone", Logging::Loggable(state.target))));
    if (!retargeted) {
      state.reply->setA(false); // drop AA if we never had a SOA in the first place
      state.reply->setRcode(RCode::Refused); // send REFUSED - but only on empty 'no idea'
    }
    return true;
  }
  DLOG(SLOG(g_log << Logger::Error << "We have authority, zone='" << d_sd.qname() << "', id=" << d_sd.domain_id << ", zonename=" << d_sd.zonename << endl,
            d_slog->info(Logr::Error, "We have authority", "zone", Logging::Loggable(d_sd.qname()), "domain id", Logging::Loggable(d_sd.domain_id), "zonename", Logging::Loggable(d_sd.zonename))));

  if (!retargeted) {
    state.reply->qdomainzone = d_sd.zonename;
  }
  else if (!d_doResolveAcrossZones && state.reply->qdomainzone.operator const DNSName&() != d_sd.qname()) {
    // We are following a retarget outside the initial zone. Config asked us not to do that.
    return true;
  }

  state.authSet.insert(d_sd.zonename);
  d_dnssec = (pkt.d_dnssecOk && isSecuredZone());
  state.doSigs |= d_dnssec;

  if (d_sd.qname() == pkt.qdomain) {
    if (!isPresigned()) {
      switch (pkt.qtype.getCode()) {
      case QType::DNSKEY:
        if (addDNSKEY(pkt, state.reply)) {
          return true;
        }
        break;
      case QType::CDNSKEY:
        if (addCDNSKEY(pkt, state.reply, d_sd)) {
          return true;
        }
        break;
      case QType::CDS:
        if (addCDS(pkt, state.reply, d_sd)) {
          return true;
        }
        break;
      }
    }
    if (pkt.qtype.getCode() == QType::NSEC3PARAM) {
      if (addNSEC3PARAM(pkt, state.reply)) {
        return true;
      }
    }
  }

  if (pkt.qtype.getCode() == QType::SOA && d_sd.qname() == pkt.qdomain) {
    zrr = makeEditedDNSZRFromSOAData(d_dk, d_sd, DNSResourceRecord::ANSWER, d_slog);
    state.reply->addRecord(std::move(zrr));
    return true;
  }

  // this TRUMPS a cname!
  if (d_dnssec && pkt.qtype.getCode() == QType::NSEC && !d_dk.getNSEC3PARAM(d_sd.zonename, nullptr)) {
    addNSEC(pkt, state.reply, state.target, DNSName(), 5);
    if (!state.reply->isEmpty()) {
      return true;
    }
  }

  // this TRUMPS a cname!
  if (pkt.qtype.getCode() == QType::RRSIG) {
    SLOG(g_log << Logger::Info << "Direct RRSIG query for " << state.target << " from " << pkt.getRemoteString() << endl,
         d_slog->info(Logr::Info, "Direct RRSIG query", "query", Logging::Loggable(state.target), "from", Logging::Loggable(pkt.getRemoteString())));
    state.reply->setRcode(RCode::Refused);
    return true;
  }

  DLOG(SLOG(g_log << "Checking for referrals first, unless this is a DS query" << endl,
            d_slog->info(Logr::Debug, "Checking for referrals first, unless this is a DS query")));
  if (pkt.qtype.getCode() != QType::DS && tryReferral(pkt, state.reply, state.target, retargeted)) {
    return true;
  }

  DLOG(SLOG(g_log << "Got no referrals, trying ANY" << endl,
            d_slog->info(Logr::Debug, "Got no referrals, trying ANY")));

#ifdef HAVE_LUA_RECORDS
  bool doLua = doLuaRecords();
#endif

  // see what we get..
  B.lookup(QType(QType::ANY), state.target, d_sd.domain_id, &pkt);
  vector<DNSZoneRecord> rrset;
  DNSName haveAlias;
  uint8_t aliasScopeMask = 0;
  bool weDone{false};
  bool weRedirected{false};
  bool weHaveUnauth{false};

  while (B.get(zrr)) {
#ifdef HAVE_LUA_RECORDS
    if (zrr.dr.d_type == QType::LUA && !isPresigned()) {
      if (!doLua) {
        continue;
      }
      auto rec = getRR<LUARecordContent>(zrr.dr);
      if (!rec) {
        continue;
      }
      if (mayUseRecord(rec->d_type, pkt.qtype)) {
        state.noCache = true;
        try {
          auto recvec = luaSynth(d_slog, rec->getCode(), state.target, zrr, d_sd.qname(), pkt, rec->d_type, s_LUA);
          if (!recvec.empty()) {
            for (const auto& r_it : recvec) {
              zrr.dr.d_type = rec->d_type; // might be CNAME
              zrr.dr.setContent(r_it);
              zrr.scopeMask = pkt.getRealRemote().getBits(); // this makes sure answer is a specific as your question
              rrset.push_back(zrr);
            }
            if (rec->d_type == QType::CNAME && (pkt.qtype.getCode() != QType::ANY && pkt.qtype.getCode() != QType::CNAME)) {
              weRedirected = true;
            }
            else {
              weDone = true;
            }
          }
        }
        catch (std::exception& e) {
          B.lookupEnd(); // don't leave DB handle in bad state

          state.reply = pkt.replyPacket();
          state.reply->setRcode(RCode::ServFail);
          return false;
        }
      }
    }
#endif
    //cerr<<"got content: ["<<zrr.content<<"]"<<endl;
    if (!d_dnssec && pkt.qtype.getCode() == QType::ANY && (zrr.dr.d_type == QType::DNSKEY || zrr.dr.d_type == QType::NSEC3PARAM)) {
      continue; // Don't send dnssec info.
    }
    if (zrr.dr.d_type == QType::RRSIG) { // RRSIGS are added later any way.
      continue; // TODO: this actually means addRRSig should check if the RRSig is already there
    }

    // cerr<<"Auth: "<<zrr.auth<<", "<<(zrr.dr.d_type == pkt.qtype)<<", "<<zrr.dr.d_type.toString()<<endl;
    if ((pkt.qtype.getCode() == QType::ANY || zrr.dr.d_type == pkt.qtype.getCode()) && zrr.auth) {
      weDone = true;
    }
    // the line below fakes 'unauth NS' for delegations for non-DNSSEC backends.
    if ((zrr.dr.d_type == pkt.qtype.getCode() && !zrr.auth) || (zrr.dr.d_type == QType::NS && (!zrr.auth || !(d_sd.qname() == zrr.dr.d_name)))) {
      weHaveUnauth = true;
    }

    if (zrr.dr.d_type == QType::CNAME && (pkt.qtype.getCode() != QType::ANY && pkt.qtype.getCode() != QType::CNAME)) {
      weRedirected = true;
    }

    if (DP && zrr.dr.d_type == QType::ALIAS && (pkt.qtype.getCode() == QType::A || pkt.qtype.getCode() == QType::AAAA || pkt.qtype.getCode() == QType::ANY) && !isPresigned()) {
      if (!d_doExpandALIAS) {
        SLOG(g_log << Logger::Info << "ALIAS record found for " << state.target << ", but ALIAS expansion is disabled." << endl,
             d_slog->info(Logr::Info, "ALIAS record found, but ALIAS expansion is disabled", "query", Logging::Loggable(state.target)));
        continue;
      }
      // DNSProxy::completePacket(), in its current state, can only process one
      // alias if !state.reply->d_tcp, so ignore any further ALIAS results (but
      // warn about them)
      if (haveAlias.empty()) {
        haveAlias = getRR<ALIASRecordContent>(zrr.dr)->getContent();
        aliasScopeMask = zrr.scopeMask;
      }
      else {
        g_log << Logger::Warning << "extra ALIAS record for " << state.target << ", contents " << getRR<ALIASRecordContent>(zrr.dr)->getContent() << " ignored." << endl;
      }
    }

    // Filter out all SOA's and add them in later
    if (zrr.dr.d_type == QType::SOA) {
      continue;
    }

    rrset.push_back(zrr);
  }

  /* Add in SOA if required */
  if (state.target == d_sd.qname()) {
    zrr = makeEditedDNSZRFromSOAData(d_dk, d_sd, DNSResourceRecord::ANSWER, d_slog);
    rrset.push_back(std::move(zrr));
  }

  DLOG(SLOG(g_log << "After first ANY query for '" << state.target << "', id=" << d_sd.domain_id << ": weDone=" << weDone << ", weHaveUnauth=" << weHaveUnauth << ", weRedirected=" << weRedirected << ", haveAlias='" << haveAlias << "'" << endl,
            d_slog->info(Logr::Debug, "After first ANY query", "query", Logging::Loggable(state.target), "id", Logging::Loggable(d_sd.domain_id), "weDone", Logging::Loggable(weDone), "weHaveUnauth", Logging::Loggable(weHaveUnauth), "weRedirected", Logging::Loggable(weRedirected), "haveAlias", Logging::Loggable(haveAlias))));
  if (pkt.qtype.getCode() == QType::DS && weHaveUnauth && !weDone && !weRedirected) {
    DLOG(SLOG(g_log << "Q for DS of a name for which we do have NS, but for which we don't have DS; need to provide an AUTH answer that shows we don't" << endl,
              d_slog->info(Logr::Debug, "Query for DS of a name for which we do have NS, but don't have any DS; need to provide an AUTH answer that shows this")));
    makeNOError(pkt, state.reply, state.target, DNSName(), 1);
    return true;
  }

  if (!haveAlias.empty() && (!weDone || pkt.qtype.getCode() == QType::ANY)) {
    DLOG(SLOG(g_log << Logger::Warning << "Found nothing that matched for '" << state.target << "', but did get alias to '" << haveAlias << "', referring" << endl,
              d_slog->info(Logr::Warning, "Found nothing that matched, but got alias, referring", "query", Logging::Loggable(state.target), "alias", Logging::Loggable(haveAlias))));
    DP->completePacket(state.reply, haveAlias, state.target, aliasScopeMask);
    state.reply = nullptr;
    return false;
  }

  // referral for DS query
  if (pkt.qtype.getCode() == QType::DS) {
    DLOG(SLOG(g_log << "Qtype is DS" << endl,
              d_slog->info(Logr::Debug, "QType is DS")));
    bool doReferral = true;
    if (d_dk.doesDNSSEC()) {
      for (auto& loopRR : rrset) {
        // In a dnssec capable backend auth=true means, there is no delegation at
        // or above this qname in this zone (for DS queries). Without a delegation,
        // at or above this level, it is pointless to search for referrals.
        if (loopRR.auth) {
          doReferral = false;
          break;
        }
      }
    }
    else {
      for (auto& loopRR : rrset) {
        // In a non dnssec capable backend auth is always true, so our only option
        // is, always look for referrals. Unless there is a direct match for DS.
        if (loopRR.dr.d_type == QType::DS) {
          doReferral = false;
          break;
        }
      }
    }
    if (doReferral) {
      DLOG(SLOG(g_log << "DS query found no direct result, trying referral now" << endl,
                d_slog->info(Logr::Debug, "DS query found no direct result, trying referral now")));
      if (tryReferral(pkt, state.reply, state.target, retargeted)) {
        DLOG(SLOG(g_log << "Got referral for DS query" << endl,
                  d_slog->info(Logr::Debug, "Got referral for DS query")));
        return true;
      }
    }
  }

  if (rrset.empty()) {
    DLOG(SLOG(g_log << Logger::Warning << "Found nothing in the by-name ANY, but let's try wildcards.." << endl,
              d_slog->info(Logr::Warning, "Found nothing in the by-name ANY, trying wildcards")));
    bool wereRetargeted{false};
    bool nodata{false};
    DNSName wildcard;
    if (tryWildcard(pkt, state.reply, state.target, wildcard, wereRetargeted, nodata)) {
      if (wereRetargeted) {
        if (!retargeted) {
          state.reply->qdomainwild = std::move(wildcard);
        }
        state.retargeted = true;
        return true;
      }
      if (nodata) {
        makeNOError(pkt, state.reply, state.target, wildcard, 2);
      }

      return true;
    }
    try {
      if (tryDNAME(pkt, state.reply, state.target)) {
        state.retargeted = true;
        return true;
      }
    }
    catch (const std::range_error& e) {
      // We couldn't make a CNAME.....
      state.reply->setRcode(RCode::YXDomain);
      return true;
    }
    if (tryAuthSignal(pkt, state.reply, state.target)) {
      return true;
    }

    if (!(((pkt.qtype.getCode() == QType::CNAME) || (pkt.qtype.getCode() == QType::ANY)) && retargeted)) {
      makeNXDomain(pkt, state.reply, state.target, wildcard);
    }

    return true;
  }

  if (weRedirected) {
    for (auto& loopRR : rrset) {
      if (loopRR.dr.d_type == QType::CNAME) {
        state.reply->addRecord(DNSZoneRecord(loopRR));
        state.target = getRR<CNAMERecordContent>(loopRR.dr)->getTarget();
        state.retargeted = true;
        return true;
      }
    }
  }
  else if (weDone) {
    bool haveRecords = false;
    bool presigned = isPresigned();
    for (const auto& loopRR : rrset) {
      if (loopRR.dr.d_type == QType::ENT) {
        continue;
      }
      if (loopRR.dr.d_type == QType::ALIAS && d_doExpandALIAS && !presigned) {
        continue;
      }
#ifdef HAVE_LUA_RECORDS
      if (loopRR.dr.d_type == QType::LUA && !presigned) {
        continue;
      }
#endif
      if ((pkt.qtype.getCode() == QType::ANY || loopRR.dr.d_type == pkt.qtype.getCode()) && loopRR.auth) {
        state.reply->addRecord(DNSZoneRecord(loopRR));
        haveRecords = true;
      }
    }

    if (haveRecords) {
      if (d_dnssec && pkt.qtype.getCode() == QType::ANY) {
        completeANYRecords(pkt, state.reply, state.target);
      }
    }
    else {
      makeNOError(pkt, state.reply, state.target, DNSName(), 0);
    }

    return true;
  }
  else if (weHaveUnauth) {
    DLOG(SLOG(g_log << "Have unauth data, so need to hunt for best NS records" << endl,
              d_slog->info(Logr::Debug, "Have unauth data, searching for best NS record")));
    if (tryReferral(pkt, state.reply, state.target, retargeted)) {
      return true;
    }
    // check whether this could be fixed easily
#if 0
    if (*(rrset.back().dr.d_name.getStorage().rbegin()) == '.') {
      SLOG(g_log<<Logger::Error<<"Should not get here ("<<pkt.qdomain<<"|"<<pkt.qtype.toString()<<"): you have a trailing dot, this could be the problem (or run 'pdnsutil zone rectify " <<d_sd.qname()<<"')"<<endl,
           d_slog->error(Logr::Error, "Should not get here, also unexpected trailing dot in rrset, consider running 'pdnsutil zone rectify' on the zone", "query", Logging::Loggable(pkt.qdomain), "type", Logging::Loggable(pkt.qtype), "zone", Logging::Loggable(d_sd.qname())));
    } else {
      SLOG(g_log<<Logger::Error<<"Should not get here ("<<pkt.qdomain<<"|"<<pkt.qtype.toString()<<"): please run 'pdnsutil zone rectify "<<d_sd.qname()<<"'"<<endl,
           d_slog->error(Logr::Error, "Should not get here, consider running 'pdnsutil zone rectify' on the zone", "query", Logging::Loggable(pkt.qdomain), "type", Logging::Loggable(pkt.qtype), "zone", Logging::Loggable(d_sd.qname())));

    }
#endif
  }
  else {
    DLOG(SLOG(g_log << "Have some data, but not the right data" << endl,
              d_slog->info(Logr::Debug, "Have some data, but not the right data")));
    makeNOError(pkt, state.reply, state.target, DNSName(), 0);
  }
  return true;
}

std::unique_ptr<DNSPacket> PacketHandler::opcodeQuery(DNSPacket& pkt, bool noCache)
{
  queryState state;
  state.noCache = noCache;

  if (opcodeQueryInner(pkt, state)) {
    doAdditionalProcessing(pkt, state.reply);

    // now that all processing is done, span and view may have been set, so we copy them
    state.reply->d_span = pkt.d_span;
    state.reply->d_view = pkt.d_view;

    for (const auto& loopRR : state.reply->getRRS()) {
      if (loopRR.scopeMask != 0) {
        state.noCache = true;
        break;
      }
    }
    if (state.doSigs) {
      addRRSigs(d_dk, B, state.authSet, state.reply->getRRS(), &pkt);
    }

    if (PC.enabled() && !state.noCache && pkt.couldBeCached()) {
      PC.insert(pkt, *state.reply, state.reply->getMinTTL(), pkt.d_view); // in the packet cache
    }
  }

  return std::move(state.reply);
}

std::unique_ptr<DNSPacket> PacketHandler::opcodeNotify(DNSPacket& pkt, bool /* noCache */)
{
  S.inc("incoming-notifications");
  int res = processNotify(pkt);
  if (res >= 0) {
    auto resp = pkt.replyPacket(); // generate an empty reply packet
    resp->setRcode(res);
    resp->setOpcode(Opcode::Notify);
    return resp;
  }
  return nullptr;
}

std::unique_ptr<DNSPacket> PacketHandler::opcodeUpdate(DNSPacket& pkt, bool /* noCache */)
{
  if (g_views) {
    // Make this variant-aware without performing the complete UeberBackend::getAuth work
    g_zoneCache.setZoneVariant(pkt);
  }
  else {
    pkt.qdomainzone = ZoneName(pkt.qdomain);
  }

  S.inc("dnsupdate-queries");
  int res = processUpdate(pkt);
  if (res == RCode::Refused) {
    S.inc("dnsupdate-refused");
  }
  else if (res != RCode::ServFail) {
    S.inc("dnsupdate-answers");
  }
  auto resp = pkt.replyPacket(); // generate an empty reply packet
  resp->setRcode(res);
  resp->setOpcode(Opcode::Update);
  return resp;
}

// NOLINTNEXTLINE(readability-convert-member-functions-to-static): can't make it static as it is used through member method pointer in doQuestion()
std::unique_ptr<DNSPacket> PacketHandler::opcodeNotImplemented(DNSPacket& pkt, bool /* noCache */)
{
  SLOG(g_log << Logger::Error << "Received an unknown opcode " << pkt.d.opcode << " from " << pkt.getRemoteString() << " for " << pkt.qdomain << endl,
       d_slog->info(Logr::Error, "Received an unknown opcode", "opcode", Logging::Loggable(pkt.d.opcode), "from", Logging::Loggable(pkt.getRemoteString()), "query", Logging::Loggable(pkt.qdomain)));

  auto resp = pkt.replyPacket(); // generate an empty reply packet
  resp->setRcode(RCode::NotImp);
  return resp;
}

bool PacketHandler::checkForCorrectTSIG(const DNSPacket& packet, DNSName* tsigkeyname, string* secret, TSIGRecordContent* tsigContent)
{
  uint16_t tsigPos{0};

  if (!packet.getTSIGDetails(tsigContent, tsigkeyname, &tsigPos)) {
    return false;
  }

  TSIGTriplet tsigTriplet;
  tsigTriplet.name = *tsigkeyname;
  tsigTriplet.algo = tsigContent->d_algoName;
  if (tsigTriplet.algo == g_hmacmd5dnsname_long) {
    tsigTriplet.algo = g_hmacmd5dnsname;
  }

  if (tsigTriplet.algo != g_gsstsigdnsname) {
    string secret64;
    if (!B.getTSIGKey(*tsigkeyname, tsigTriplet.algo, secret64)) {
      SLOG(g_log << Logger::Error << "Packet for domain '" << packet.qdomain << "' denied: can't find TSIG key with name '" << *tsigkeyname << "' and algorithm '" << tsigTriplet.algo << "'" << endl,
           d_slog->info(Logr::Error, "Packet denied: can't find TSIG key with given name and algorithm", "query", Logging::Loggable(packet.qdomain), "key", Logging::Loggable(*tsigkeyname), "algorithm", Logging::Loggable(tsigTriplet.algo)));
      return false;
    }
    B64Decode(secret64, *secret);
    tsigTriplet.secret = *secret;
  }

  try {
    return packet.validateTSIG(tsigTriplet, *tsigContent, "", tsigContent->d_mac, false);
  }
  catch (const std::runtime_error& err) {
    SLOG(g_log << Logger::Error << "Packet for '" << packet.qdomain << "' denied: " << err.what() << endl,
         d_slog->error(Logr::Error, err.what(), "Packet denied", "query", Logging::Loggable(packet.qdomain)));
    return false;
  }
}

bool PacketHandler::doLuaRecords()
{
#ifdef HAVE_LUA_RECORDS
  if (g_doLuaRecord) {
    return true;
  }
  if (!d_doLua) {
    d_doLua = d_dk.isMetadataOne(d_sd.zonename, "ENABLE-LUA-RECORDS", true);
  }
  return *d_doLua;
#endif
  return false;
}

bool PacketHandler::isPresigned()
{
  if (!d_ispresigned) {
    d_ispresigned = d_dk.isPresigned(d_sd.zonename);
  }
  return *d_ispresigned;
}

bool PacketHandler::isSecuredZone()
{
  if (!d_issecuredzone) {
    d_issecuredzone = d_dk.isSecuredZone(d_sd.zonename);
  }
  return *d_issecuredzone;
}
