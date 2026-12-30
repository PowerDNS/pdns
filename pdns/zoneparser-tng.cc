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

#include "config.h"

#include "dnsparser.hh"
#include "misc.hh"
#include "dns.hh"
#include "zoneparser-tng.hh"
#include <deque>
#include <boost/algorithm/string.hpp>
#include <system_error>
#include <sys/stat.h>
#include <fcntl.h>

const static string g_INstr("IN");

ZoneParserTNG::ZoneParserTNG(const string& fname, ZoneName zname, string reldir, bool upgradeContent) :
  d_reldir(std::move(reldir)), d_zonename(std::move(zname)), d_defaultttl(3600), d_templatecounter(0), d_templatestop(0), d_templatestep(0), d_havespecificttl(false), d_fromfile(true), d_upgradeContent(upgradeContent)
{
  stackFile(fname);
}

ZoneParserTNG::ZoneParserTNG(const vector<string>& zonedata, ZoneName zname, bool upgradeContent) :
  d_zonename(std::move(zname)), d_zonedata(zonedata), d_defaultttl(3600), d_templatecounter(0), d_templatestop(0), d_templatestep(0), d_havespecificttl(false), d_fromfile(false), d_upgradeContent(upgradeContent)
{
  d_zonedataline = d_zonedata.begin();
}

void ZoneParserTNG::stackFile(const std::string& fname)
{
  if (d_filestates.size() >= d_maxIncludes) {
    std::error_code errorCode(0, std::generic_category());
    throw std::system_error(errorCode, "Include limit reached");
  }
  int fileDesc = open(fname.c_str(), O_RDONLY, 0);
  if (fileDesc == -1) {
    int err = errno;
    std::error_code errorCode(err, std::generic_category());
    throw std::system_error(errorCode, "Unable to open file '" + fname + "': " + stringerror(err));
  }

  struct stat stat = {};
  if (fstat(fileDesc, &stat) == -1) {
    int err = errno;
    close(fileDesc);
    std::error_code errorCode(err, std::generic_category());
    throw std::system_error(errorCode, "Unable to stat file '" + fname + "': " + stringerror(err));
  }
  if (!S_ISREG(stat.st_mode)) {
    close(fileDesc);
    std::error_code errroCode(0, std::generic_category());
    throw std::system_error(errroCode, "File '" + fname + "': not a regular file");
  }
  FILE* filePtr = fdopen(fileDesc, "r");
  if (filePtr == nullptr) {
    int err = errno;
    close(fileDesc);
    std::error_code errorCode(err, std::generic_category());
    throw std::system_error(errorCode, "Unable to open file '" + fname + "': " + stringerror(err));
  }

  filestate state(filePtr, fname, d_zonename);
  d_filestates.push(state);
  d_fromfile = true;
  d_fileset.emplace_back(fname, stat.st_ctime);
}

ZoneParserTNG::~ZoneParserTNG()
{
  while (!d_filestates.empty()) {
    fclose(d_filestates.top().d_fp); // NOLINT(cppcoreguidelines-owning-memory)
    d_filestates.pop();
  }
}

static string makeString(const string& line, const pair<string::size_type, string::size_type>& range)
{
  return {&line.at(range.first), range.second - range.first};
}

static bool isTimeSpec(const string& nextpart)
{
  if (nextpart.empty()) {
    return false;
  }

  for (auto iter = nextpart.begin(); iter != nextpart.end(); ++iter) {
    auto current = static_cast<unsigned char>(*iter);
    if (isdigit(current) != 0) {
      continue;
    }

    if (iter + 1 != nextpart.end()) {
      return false;
    }

    char character = static_cast<char>(tolower(current));
    return (character == 's' || character == 'm' || character == 'h' || character == 'd' || character == 'w' || character == 'y');
  }
  return true;
}

unsigned int ZoneParserTNG::makeTTLFromZone(const string& str)
{
  if (str.empty()) {
    return 0;
  }
  unsigned int val = 0;
  try {
    pdns::checked_stoi_into(val, str);
  }
  catch (const std::logic_error&) {
    throw PDNSException("Unable to parse time specification '" + str + "' " + getLineOfFile());
  }

  auto character = dns_tolower(str[str.length() - 1]);
  if (isdigit(character) == 0) {
    switch (character) {
    case 's':
      break;
    case 'm':
      val *= 60; // minutes, not months!
      break;
    case 'h':
      val *= 3600;
      break;
    case 'd':
      val *= 3600 * 24;
      break;
    case 'w':
      val *= 3600 * 24 * 7;
      break;
    case 'y': // ? :-)
      val *= 3600 * 24 * 365;
      break;

    default:
      throw PDNSException("Unable to parse time specification '" + str + "' " + getLineOfFile());
    }
  }
  return val;
}

bool ZoneParserTNG::getTemplateLine()
{
  if (d_templateparts.empty() || d_templateCounterWrapped || d_templatecounter > d_templatestop) {
    // no template, or done with
    return false;
  }

  string retline;
  for (auto iter = d_templateparts.begin(); iter != d_templateparts.end(); ++iter) {
    if (iter != d_templateparts.begin()) {
      retline += " ";
    }

    string part = makeString(d_templateline, *iter);

    /* a part can contain a 'naked' $, an escaped $ (\$), or ${offset,width,radix}, with width defaulting to 0,
       and radix being 'd', 'o', 'x' or 'X', defaulting to 'd' (so ${offset} is valid).

       The width is zero-padded, so if the counter is at 1, the offset is 15, width is 3, and the radix is 'x',
       output will be '010', from the input of ${15,3,x}
    */

    string outpart;
    outpart.reserve(part.size() + 5);
    bool inescape = false;

    for (string::size_type pos = 0; pos < part.size(); ++pos) {
      char character = part[pos];
      if (inescape) {
        outpart.append(1, character);
        inescape = false;
        continue;
      }

      if (part[pos] == '\\') {
        inescape = true;
        continue;
      }
      if (character == '$') {
        if (pos + 1 == part.size() || part[pos + 1] != '{') { // a trailing $, or not followed by {
          outpart.append(std::to_string(d_templatecounter));
          continue;
        }

        // need to deal with { case

        pos += 2;
        string::size_type startPos = pos;
        for (; pos < part.size() && part[pos] != '}'; ++pos) {
          ;
        }
        if (pos == part.size()) { // partial spec
          break;
        }
        // we are on the '}'

        string spec(&part.at(startPos), &part.at(pos));
        int offset = 0;
        int width = 0;
        char radix = 'd';
        // parse format specifier
        int extracted = sscanf(spec.c_str(), "%d,%d,%c", &offset, &width, &radix);
        if (extracted < 1) {
          throw PDNSException("Unable to parse offset, width and radix for $GENERATE's lhs from '" + spec + "' " + getLineOfFile());
        }
        if (width < 0) {
          throw PDNSException("Invalid width (" + std::to_string(width) + ") for $GENERATE's lhs from '" + spec + "' " + getLineOfFile());
        }

        std::array<char, 80> tmp{};

        /* a width larger than the output buffer does not make any sense */
        width = std::min(width, static_cast<int>(sizeof(tmp)));

        switch (radix) {
        case 'o':
          snprintf(tmp.data(), tmp.size(), "%0*o", width, d_templatecounter + offset);
          break;
        case 'x':
          snprintf(tmp.data(), tmp.size(), "%0*x", width, d_templatecounter + offset);
          break;
        case 'X':
          snprintf(tmp.data(), tmp.size(), "%0*X", width, d_templatecounter + offset);
          break;
        case 'd':
        default:
          snprintf(tmp.data(), tmp.size(), "%0*d", width, d_templatecounter + offset);
          break;
        }
        outpart += tmp.data();
      }
      else {
        outpart.append(1, character);
      }
    }
    retline += outpart;
  }

  if ((d_templatestop - d_templatecounter) < d_templatestep) {
    d_templateCounterWrapped = true;
  }
  else {
    d_templatecounter += d_templatestep;
  }

  d_line = std::move(retline);
  return true;
}

static void chopComment(string& line)
{
  if (line.find(';') == string::npos) {
    return;
  }
  string::size_type pos = 0;
  auto len = line.length();
  bool inQuote = false;
  for (; pos < len; ++pos) {
    if (line[pos] == '\\') {
      pos++;
    }
    else if (line[pos] == '"') {
      inQuote = !inQuote;
    }
    else if (line[pos] == ';' && !inQuote) {
      break;
    }
  }
  if (pos != len) {
    line.resize(pos);
  }
}

static bool findAndElide(string& line, char character)
{
  string::size_type pos{};
  string::size_type len = line.length();
  bool inQuote = false;
  for (pos = 0; pos < len; ++pos) {
    if (line[pos] == '\\') {
      pos++;
    }
    else if (line[pos] == '"') {
      inQuote = !inQuote;
    }
    else if (line[pos] == character && !inQuote) {
      break;
    }
  }
  if (pos != len) {
    line.erase(pos, 1);
    return true;
  }
  return false;
}

ZoneName ZoneParserTNG::getZoneName()
{
  return d_zonename;
}

string ZoneParserTNG::getLineOfFile()
{
  if (!d_zonedata.empty()) {
    return "on line " + std::to_string(std::distance(d_zonedata.begin(), d_zonedataline)) + " of given string";
  }
  if (d_filestates.empty()) {
    return "";
  }
  return "on line " + std::to_string(d_filestates.top().d_lineno) + " of file '" + d_filestates.top().d_filename + "'";
}

pair<string, int> ZoneParserTNG::getLineNumAndFile()
{
  if (d_filestates.empty()) {
    return {"", 0};
  }
  return {d_filestates.top().d_filename, d_filestates.top().d_lineno};
}

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
bool ZoneParserTNG::get(DNSResourceRecord& dnsrr, std::string* comment)
{
  for (;;) {
    if (!getTemplateLine() && !getLine()) {
      return false;
    }
    boost::trim_right_if(d_line, boost::is_any_of(" \t\r\n\x1a"));
    if (comment != nullptr) {
      comment->clear();
    }
    if (comment != nullptr && d_line.find(';') != string::npos) {
      *comment = d_line.substr(d_line.find(';'));
    }
    d_parts.clear();
    vstringtok(d_parts, d_line);

    if (d_parts.empty()) {
      continue;
    }
    if (d_parts[0].first != d_parts[0].second && d_line[d_parts[0].first] == ';') { // line consisting of nothing but comments
      continue;
    }
    if (d_line[0] == '$') {
      string command = makeString(d_line, d_parts[0]);
      if (pdns_iequals(command, "$TTL") && d_parts.size() > 1) {
        d_defaultttl = makeTTLFromZone(trim_right_copy_if(makeString(d_line, d_parts[1]), boost::is_any_of(";")));
        d_havespecificttl = true;
      }
      else if (pdns_iequals(command, "$INCLUDE") && d_parts.size() > 1 && d_fromfile) {
        string fname = unquotify(makeString(d_line, d_parts[1]));
        // Find the first semicolon and remove everything after it, including the semicolon
        if (auto semicolon_pos = fname.find(';'); semicolon_pos != string::npos) {
          fname.resize(semicolon_pos);
        }
        if (!fname.empty() && fname[0] != '/' && !d_reldir.empty()) {
          const auto tmp{fname};
          fname = d_reldir;
          fname.append("/");
          fname.append(tmp);
        }
        stackFile(fname);
      }
      else if (pdns_iequals(command, "$ORIGIN") && d_parts.size() > 1) {
        d_zonename = ZoneName(makeString(d_line, d_parts[1]));
      }
      else if (pdns_iequals(command, "$GENERATE") && d_parts.size() > 2) {
        if (!d_generateEnabled) {
          throw exception("$GENERATE is not allowed in this zone");
        }
        // $GENERATE 1-127 $ CNAME $.0
        // The range part can be one of two forms: start-stop or start-stop/step. If the first
        // form is used, then step is set to 1. start, stop and step must be positive
        // integers between 0 and (2^31)-1. start must not be larger than stop.
        // http://www.zytrax.com/books/dns/ch8/generate.html
        string range = makeString(d_line, d_parts.at(1));

        auto splitOnOnlyOneSeparator = [range](const std::string& input, std::vector<std::string>& output, char separator) {
          output.clear();

          auto pos = input.find(separator);
          if (pos == string::npos) {
            output.emplace_back(input);
            return;
          }
          if (pos == (input.size() - 1)) {
            /* ends on a separator!? */
            throw std::runtime_error("Invalid range from $GENERATE parameters '" + range + "'");
          }
          auto next = input.find(separator, pos + 1);
          if (next != string::npos) {
            /* more than one separator */
            throw std::runtime_error("Invalid range from $GENERATE parameters '" + range + "'");
          }
          output.emplace_back(input.substr(0, pos));
          output.emplace_back(input.substr(pos + 1));
        };

        std::vector<std::string> fields;
        splitOnOnlyOneSeparator(range, fields, '-');
        if (fields.size() != 2) {
          throw std::runtime_error("Invalid range from $GENERATE parameters '" + range + "'");
        }

        auto parseValue = [](const std::string& parameters, const std::string& name, const std::string& str, uint32_t& value) {
          try {
            auto got = std::stoul(str);
            if (got > std::numeric_limits<uint32_t>::max()) {
              // NOLINTNEXTLINE(performance-inefficient-string-concatenation)
              throw std::runtime_error("Invalid " + name + " value in $GENERATE parameters '" + parameters + "'");
            }
            value = static_cast<uint32_t>(got);
          }
          catch (const std::exception& e) {
            // NOLINTNEXTLINE(performance-inefficient-string-concatenation)
            throw std::runtime_error("Invalid " + name + " value in $GENERATE parameters '" + parameters + "': " + e.what());
          }
        };

        parseValue(range, "start", fields.at(0), d_templatecounter);

        /* now the remaining part(s) */
        range = std::move(fields.at(1));
        splitOnOnlyOneSeparator(range, fields, '/');

        if (fields.size() > 2) {
          throw std::runtime_error("Invalid range from $GENERATE parameters '" + range + "'");
        }

        parseValue(range, "stop", fields.at(0), d_templatestop);

        if (fields.size() == 2) {
          parseValue(range, "step", fields.at(1), d_templatestep);
        }
        else {
          d_templatestep = 1;
        }

        if (d_templatestep < 1 || d_templatestop < d_templatecounter) {
          throw std::runtime_error("Invalid $GENERATE parameters");
        }
        if (d_maxGenerateSteps != 0) {
          size_t numberOfSteps = (d_templatestop - d_templatecounter) / d_templatestep;
          if (numberOfSteps > d_maxGenerateSteps) {
            throw std::runtime_error("The number of $GENERATE steps (" + std::to_string(numberOfSteps) + ") is too high, the maximum is set to " + std::to_string(d_maxGenerateSteps));
          }
        }

        d_templateline = d_line;
        d_parts.pop_front();
        d_parts.pop_front();

        d_templateparts = d_parts;
        d_templateCounterWrapped = false;

        continue;
      }
      else {
        throw exception("Can't parse zone line '" + d_line + "' " + getLineOfFile());
      }
      continue;
    }

    bool prevqname = false;
    string qname = makeString(d_line, d_parts[0]); // Don't use DNSName here!
    if (dns_isspace(d_line[0])) {
      dnsrr.qname = d_prevqname;
      prevqname = true;
    }
    else {
      dnsrr.qname = DNSName(qname);
      d_parts.pop_front();
      if (qname.empty() || qname[0] == ';') {
        continue;
      }
    }

    if (qname == "@") {
      dnsrr.qname = DNSName(d_zonename);
    }
    else if (!prevqname && !isCanonical(qname)) {
      dnsrr.qname += DNSName(d_zonename);
    }
    d_prevqname = dnsrr.qname;

    if (d_parts.empty()) {
      throw exception("Line with too little parts " + getLineOfFile());
    }
    break;
  }
  string nextpart;

  dnsrr.ttl = d_defaultttl;
  bool haveTTL{false};
  bool haveQTYPE{false};
  string qtypeString;
  pair<string::size_type, string::size_type> range;

  while (!d_parts.empty()) {
    range = d_parts.front();
    d_parts.pop_front();
    nextpart = makeString(d_line, range);
    if (nextpart.empty()) {
      break;
    }
    if (nextpart.find(';') != string::npos) {
      break;
    }

    // cout<<"Next part: '"<<nextpart<<"'"<<endl;

    if (pdns_iequals(nextpart, g_INstr)) {
      // cout<<"Ignoring 'IN'\n";
      continue;
    }
    if (!haveTTL && !haveQTYPE && isTimeSpec(nextpart)) {
      dnsrr.ttl = makeTTLFromZone(nextpart);
      if (!d_havespecificttl) {
        d_defaultttl = dnsrr.ttl;
      }
      haveTTL = true;
      // cout<<"ttl is probably: "<<rr.ttl<<endl;
      continue;
    }
    if (haveQTYPE) {
      break;
    }
    try {
      dnsrr.qtype = DNSRecordContent::TypeToNumber(nextpart);
      // cout<<"Got qtype ("<<rr.qtype.getCode()<<")\n";
      qtypeString = nextpart;
      haveQTYPE = true;
      continue;
    }
    catch (...) {
      throw runtime_error("Parsing zone content " + getLineOfFile() + ": '" + nextpart + "' doesn't look like a qtype, stopping loop");
    }
  }
  if (!haveQTYPE) {
    throw exception("Malformed line " + getLineOfFile() + ": '" + d_line + "'");
  }

  //  rr.content=d_line.substr(range.first);
  dnsrr.content.assign(d_line, range.first, string::npos);
  chopComment(dnsrr.content);
  trim_if(dnsrr.content, boost::is_any_of(" \r\n\t\x1a"));

  if (dnsrr.content.size() == 1 && dnsrr.content[0] == '@') {
    dnsrr.content = DNSName(d_zonename).toString();
  }
  if (findAndElide(dnsrr.content, '(')) { // have found a ( and elided it
    if (!findAndElide(dnsrr.content, ')')) {
      while (getLine()) {
        boost::trim_right(d_line);
        chopComment(d_line);
        boost::trim(d_line);

        bool ended = findAndElide(d_line, ')');
        dnsrr.content += " " + d_line;
        if (ended) {
          break;
        }
      }
    }
  }
  boost::trim_if(dnsrr.content, boost::is_any_of(" \r\n\t\x1a"));

  if (DNSRecordContent::isUnknownType(qtypeString)) {
    if (!d_upgradeContent) {
      // If the record has been read as TYPE##, then rr.content should be of
      // the form \# len hex bytes, and it doesn't make any sense to perform
      // further changes to it.
      return true;
    }
    dnsrr.content = DNSRecordContent::upgradeContent(dnsrr.qname, dnsrr.qtype, dnsrr.content);
  }

  vector<string> recparts;
  switch (dnsrr.qtype.getCode()) {
  case QType::MX:
    stringtok(recparts, dnsrr.content);
    if (recparts.size() == 2) {
      if (recparts[1] != ".") {
        try {
          recparts[1] = toCanonic(d_zonename, recparts[1]).toStringRootDot();
        }
        catch (std::exception& e) {
          throw PDNSException("Error in record '" + dnsrr.qname.toLogString() + " " + dnsrr.qtype.toString() + "': " + e.what());
        }
      }
      dnsrr.content = recparts[0] + " " + recparts[1];
    }
    break;

  case QType::RP:
    stringtok(recparts, dnsrr.content);
    if (recparts.size() == 2) {
      recparts[0] = toCanonic(d_zonename, recparts[0]).toStringRootDot();
      recparts[1] = toCanonic(d_zonename, recparts[1]).toStringRootDot();
      dnsrr.content = recparts[0] + " " + recparts[1];
    }
    break;

  case QType::SRV:
    stringtok(recparts, dnsrr.content);
    if (recparts.size() == 4) {
      if (recparts[3] != ".") {
        try {
          recparts[3] = toCanonic(d_zonename, recparts[3]).toStringRootDot();
        }
        catch (std::exception& e) {
          throw PDNSException("Error in record '" + dnsrr.qname.toLogString() + " " + dnsrr.qtype.toString() + "': " + e.what());
        }
      }
      dnsrr.content = recparts[0] + " " + recparts[1] + " " + recparts[2] + " " + recparts[3];
    }
    break;

#if !defined(RECURSOR)
  case QType::ALIAS:
#endif
  case QType::NS:
  case QType::CNAME:
  case QType::DNAME:
  case QType::PTR:
    try {
      dnsrr.content = toCanonic(d_zonename, dnsrr.content).toStringRootDot();
    }
    catch (std::exception& e) {
      throw PDNSException("Error in record '" + dnsrr.qname.toLogString() + " " + dnsrr.qtype.toString() + "': " + e.what());
    }
    break;
  case QType::AFSDB:
    stringtok(recparts, dnsrr.content);
    if (recparts.size() == 2) {
      try {
        recparts[1] = toCanonic(d_zonename, recparts[1]).toStringRootDot();
      }
      catch (std::exception& e) {
        throw PDNSException("Error in record '" + dnsrr.qname.toLogString() + " " + dnsrr.qtype.toString() + "': " + e.what());
      }
    }
    else {
      throw PDNSException("AFSDB record for " + dnsrr.qname.toLogString() + " invalid");
    }
    dnsrr.content.clear();
    for (string::size_type parts = 0; parts < recparts.size(); ++parts) {
      if (parts != 0) {
        dnsrr.content.append(1, ' ');
      }

      dnsrr.content += recparts[parts];
    }
    break;
  case QType::SOA:
    stringtok(recparts, dnsrr.content);
    if (recparts.size() > 7) {
      throw PDNSException("SOA record contents for " + dnsrr.qname.toLogString() + " contains too many parts");
    }
    if (recparts.size() > 1) {
      try {
        recparts[0] = toCanonic(d_zonename, recparts[0]).toStringRootDot();
        recparts[1] = toCanonic(d_zonename, recparts[1]).toStringRootDot();
      }
      catch (std::exception& e) {
        throw PDNSException("Error in record '" + dnsrr.qname.toLogString() + " " + dnsrr.qtype.toString() + "': " + e.what());
      }
    }
    dnsrr.content.clear();
    for (string::size_type parts = 0; parts < recparts.size(); ++parts) {
      if (parts != 0) {
        dnsrr.content.append(1, ' ');
      }

      if (parts > 1) {
        dnsrr.content += std::to_string(makeTTLFromZone(recparts[parts]));
      }
      else {
        dnsrr.content += recparts[parts];
      }
    }
    break;
  default:
    break;
  }
  return true;
}

bool ZoneParserTNG::getLine()
{
  if (!d_zonedata.empty()) {
    if (d_zonedataline != d_zonedata.end()) {
      d_line = *d_zonedataline;
      ++d_zonedataline;
      return true;
    }
    return false;
  }
  while (!d_filestates.empty()) {
    if (stringfgets(d_filestates.top().d_fp, d_line)) {
      d_filestates.top().d_lineno++;
      return true;
    }
    fclose(d_filestates.top().d_fp); // NOLINT(cppcoreguidelines-owning-memory)
    d_filestates.pop();
    if (!d_filestates.empty()) {
      d_zonename = d_filestates.top().d_origin;
    }
  }
  return false;
}
