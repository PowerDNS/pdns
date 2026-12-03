import os
import subprocess
from typing import ClassVar

import dns.dnssec
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.util
import dns.rrset
from authtests import AuthTest
from clientsubnetoption import ClientSubnetOption


class TestLuaDNSSEC(AuthTest):
    _config_template = """
launch={backend}
enable-lua-records=yes
edns-subnet-from=127.0.0.0/8
"""

    _zone = """
@       60 IN SOA       {soa}
@       60 IN NS        ns1.example.net.
@       60 IN A         192.0.2.1
@       60 IN LUA AAAA  ";return {{}}"
static  60 IN A         192.0.2.2
dual    60 IN LUA AAAA  ";return {{'2001:db8::1'}}"
nocname 60 IN A         192.0.2.5
nocname 60 IN LUA CNAME ";return {{}}"
scoped  60 IN A         192.0.2.4
scoped  60 IN LUA AAAA  ";if netmask({{'192.0.2.0/24'}}) then return {{}} end return {{'2001:db8::2'}}"
*       60 IN A         192.0.2.3
*       60 IN LUA AAAA  ";return {{}}"
"""
    _zones: ClassVar[dict[str, str]] = {"nsec.example": _zone, "nsec3.example": _zone}
    _zone_keys: ClassVar[dict[str, str]] = dict.fromkeys(_zones, AuthTest._zone_keys["example.org"])

    @classmethod
    def generateAllAuthConfig(cls, confdir):
        super().generateAllAuthConfig(confdir)
        pdnsutil = [os.environ["PDNSUTIL"], f"--config-dir={confdir}", "zone"]
        zone = cls.maybeAddVariant("nsec3.example")
        subprocess.check_call(pdnsutil + ["set-nsec3", zone, "1 0 0 -"])
        if cls._backend != "bind":
            subprocess.check_call(pdnsutil + ["rectify", zone])

    def _query(self, name, rdtype="AAAA", options=()):
        response = self.sendUDPQuery(dns.message.make_query(name, rdtype, want_dnssec=True, options=options))
        self.assertRcodeEqual(response, dns.rcode.NOERROR)
        return response

    def _getDenialProof(self, response, owner, zone):
        self.assertAnswerEmpty(response)
        if zone == "nsec3.example":
            digest = dns.dnssec.nsec3_hash(owner, b"", 0, "SHA1")
            proof_name = dns.name.from_text(f"{digest}.{zone}.")
            rdtype = dns.rdatatype.NSEC3
        else:
            proof_name = dns.name.from_text(owner)
            rdtype = dns.rdatatype.NSEC
        proof = response.find_rrset(response.authority, proof_name, dns.rdataclass.IN, rdtype)
        response.find_rrset(response.authority, proof_name, dns.rdataclass.IN, dns.rdatatype.RRSIG, rdtype)
        return proof

    def _checkDenial(self, name, owner, zone, ttl):
        response = self._query(name)
        proof = self._getDenialProof(response, owner, zone)
        record_types = dns.rdtypes.util.Bitmap(proof[0].windows).to_text().split()
        self.assertIn("A", record_types)
        self.assertNotIn("AAAA", record_types)
        self.assertEqual(proof.ttl, ttl)
        soa = response.find_rrset(response.authority, dns.name.from_text(zone), dns.rdataclass.IN, dns.rdatatype.SOA)
        self.assertEqual(soa.ttl, ttl)

    def testEmptyLuaResult(self):
        for zone in self._zones:
            for name, owner in ((f"{zone}.", f"{zone}."), (f"wildcard.{zone}.", f"*.{zone}.")):
                with self.subTest(name=name):
                    self._checkDenial(name, owner, zone, 0)

    def testStaticDenial(self):
        for zone in self._zones:
            with self.subTest(zone=zone):
                self._checkDenial(f"static.{zone}.", f"static.{zone}.", zone, 60)

    def testPositiveLuaResult(self):
        for zone in self._zones:
            with self.subTest(zone=zone):
                name = f"dual.{zone}."
                response = self._query(name)
                expected = dns.rrset.from_text(name, 60, "IN", "AAAA", "2001:db8::1")
                self.assertRRsetInAnswer(response, expected)
                self.assertMatchingRRSIGInAnswer(response, expected)

    def testLuaDenialUsesClientScope(self):
        name = "scoped.nsec.example."
        empty_subnet = ClientSubnetOption("192.0.2.0", 24)
        response = self._query(name, options=[empty_subnet])
        proof = self._getDenialProof(response, name, "nsec.example")
        self.assertEqual(proof.ttl, 0)
        # The LMDB harness puts both clients in the same /0 view.
        scope = 0 if self._backend == "lmdb" else 24
        self.assertEqual(response.options, (ClientSubnetOption("192.0.2.0", 24, scope),))

        response = self._query(name, options=[ClientSubnetOption("198.51.100.0", 24)])
        self.assertRRsetInAnswer(response, dns.rrset.from_text(name, 60, "IN", "AAAA", "2001:db8::2"))

    def testUnqueriedLuaTypeStillAppearsInDenial(self):
        for zone in self._zones:
            with self.subTest(zone=zone):
                name = f"dual.{zone}."
                response = self._query(name, "TXT")
                proof = self._getDenialProof(response, name, zone)
                record_types = dns.rdtypes.util.Bitmap(proof[0].windows).to_text().split()
                self.assertIn("AAAA", record_types)
                self.assertNotIn("TXT", record_types)
                self.assertEqual(proof.ttl, 60)

    def testEmptyLuaCNAMEIsAbsentFromDenial(self):
        for zone in self._zones:
            with self.subTest(zone=zone):
                name = f"nocname.{zone}."
                proof = self._getDenialProof(self._query(name), name, zone)
                record_types = dns.rdtypes.util.Bitmap(proof[0].windows).to_text().split()
                self.assertIn("A", record_types)
                self.assertNotIn("CNAME", record_types)
                self.assertNotIn("AAAA", record_types)
