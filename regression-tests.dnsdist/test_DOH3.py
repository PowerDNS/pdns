#!/usr/bin/env python
import base64
import time

import dns

from dnsdisttests import DNSDistTest
from dnsdisttests import pickAvailablePort
from quictests import (
    QUICTests,
    QUICACLTests,
    QUICGetLocalAddressOnAnyBindTests,
    QUICXFRTests,
    QUICTooLargeTests,
    QUICPassToBackendFailure,
)
from doh3client import doh3_concurrent_queries


class DOH3Common(object):
    def getQUICConnection(self):
        return self.getDOQConnection(self._doqServerPort, self._caCert)

    def sendQUICQuery(self, query, response=None, useQueue=True, connection=None, passExceptions=False, rawQuery=False):
        return self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            response=response,
            caFile=self._caCert,
            useQueue=useQueue,
            serverName=self._serverName,
            connection=connection,
            passExceptions=passExceptions,
            rawQuery=rawQuery,
        )

    @staticmethod
    def getExpectedErrorCode():
        # RFC 9114 section 8.1: H3_REQUEST_CANCELLED
        return 0x10C


class TestDOH3(DOH3Common, QUICTests, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d"}

    addAction("drop.doq.tests.powerdns.com.", DropAction())
    addAction("refused.doq.tests.powerdns.com.", RCodeAction(DNSRCode.REFUSED))
    addAction("spoof.doq.tests.powerdns.com.", SpoofAction("1.2.3.4"))
    addAction(HTTPHeaderRule("X-PowerDNS", "^[a]{5}$"), SpoofAction("2.3.4.5", {ttl=3600}))
    addAction(HTTPPathRule("/PowerDNS"), SpoofAction("3.4.5.6"))
    addAction(HTTPPathRegexRule("^/PowerDNS-[0-9]"), SpoofAction("6.7.8.9"))
    addAction("http-status-action.doh3.tests.powerdns.com.", HTTPStatusAction(200, "Plaintext answer", "text/plain"))
    addAction("http-status-action-redirect.doh3.tests.powerdns.com.", HTTPStatusAction(307, "https://doh.powerdns.org"))
    addAction("no-backend.doq.tests.powerdns.com.", PoolAction('this-pool-has-no-backend'))
    addResponseAction("drop-response.doq.tests.powerdns.com.", DropResponseAction())

    function dohHandler(dq)
      if dq:getHTTPScheme() == 'https' and dq:getHTTPHost() == '%s:%d' and dq:getHTTPPath() == '/' and dq:getHTTPQueryString() == '' then
        local foundct = false
        for key,value in pairs(dq:getHTTPHeaders()) do
          if key == 'content-type' and value == 'application/dns-message' then
            foundct = true
            break
          end
        end
        if foundct then
          dq:setHTTPResponse(200, 'It works!', 'text/plain')
          local header = dq:getHeader()
          header:setQR(true)
          dq:setHeader(header)
          return DNSAction.HeaderModify
        end
      end
      return DNSAction.None
    end
    addAction("http-lua.doh3.tests.powerdns.com.", LuaAction(dohHandler))

    addDOH3Local("127.0.0.1:%d", "%s", "%s", {keyLogFile='/tmp/keys'})
    """
    _config_params = ["_testServerPort", "_serverName", "_doqServerPort", "_doqServerPort", "_serverCert", "_serverKey"]
    _verboseMode = True

    def testHeaderRule(self):
        """
        DOH3: HeaderRule
        """
        name = "header-rule.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        query.id = 0
        query.flags &= ~dns.flags.RD
        expectedResponse = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "2.3.4.5")
        expectedResponse.answer.append(rrset)

        # this header should match
        (rawResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query=query,
            response=None,
            useQueue=False,
            caFile=self._caCert,
            customHeaders={"x-powerdnS": "aaaaa"},
            rawResponse=True,
        )
        receivedResponse = dns.message.from_wire(rawResponse)
        self.assertEqual(receivedResponse, expectedResponse)
        self.assertIn(b"cache-control", receivedHeaders)
        self.assertEqual(receivedHeaders[b"cache-control"], b"max-age=3600")

        expectedQuery = dns.message.make_query(name, "A", "IN", use_edns=True, payload=4096)
        expectedQuery.flags &= ~dns.flags.RD
        expectedQuery.id = 0
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
        response.answer.append(rrset)

        # this content of the header should NOT match
        (receivedQuery, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            response=response,
            caFile=self._caCert,
            customHeaders={"x-powerdnS": "bbbbb"},
        )
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)
        self.checkQueryNoEDNS(expectedQuery, receivedQuery)
        self.assertEqual(response, receivedResponse)

    def testHTTPPath(self):
        """
        DOH3: HTTPPath
        """
        name = "http-path.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        query.id = 0
        query.flags &= ~dns.flags.RD
        expectedResponse = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "3.4.5.6")
        expectedResponse.answer.append(rrset)

        # this path should match
        (_, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL + "PowerDNS",
            caFile=self._caCert,
            query=query,
            response=None,
            useQueue=False,
        )
        self.assertEqual(receivedResponse, expectedResponse)

        expectedQuery = dns.message.make_query(name, "A", "IN")
        expectedQuery.id = 0
        expectedQuery.flags &= ~dns.flags.RD
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
        response.answer.append(rrset)

        # this path should NOT match
        (receivedQuery, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort, self._dohBaseURL + "PowerDNS2", query, response=response, caFile=self._caCert
        )
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)
        self.checkQueryNoEDNS(expectedQuery, receivedQuery)
        self.assertEqual(response, receivedResponse)

    def testHTTPPathRegex(self):
        """
        DOH3: HTTPPathRegex
        """
        name = "http-path-regex.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        query.id = 0
        query.flags &= ~dns.flags.RD
        expectedResponse = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "6.7.8.9")
        expectedResponse.answer.append(rrset)

        # this path should match
        (_, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL + "PowerDNS-999",
            caFile=self._caCert,
            query=query,
            response=None,
            useQueue=False,
        )
        self.assertEqual(receivedResponse, expectedResponse)

        expectedQuery = dns.message.make_query(name, "A", "IN")
        expectedQuery.id = 0
        expectedQuery.flags &= ~dns.flags.RD
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
        response.answer.append(rrset)

        # this path should NOT match
        (receivedQuery, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort, self._dohBaseURL + "PowerDNS2", query, response=response, caFile=self._caCert
        )
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)
        self.checkQueryNoEDNS(expectedQuery, receivedQuery)
        self.assertEqual(response, receivedResponse)

    def testHTTPStatusAction200(self):
        """
        DOH3: HTTPStatusAction 200 OK
        """
        name = "http-status-action.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        query.id = 0

        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            caFile=self._caCert,
            useQueue=False,
            post=True,
            rawResponse=True,
        )
        self.assertTrue(receivedResponse)
        self.assertEqual(receivedResponse, b"Plaintext answer")
        self.assertIn(b":status", receivedHeaders)
        self.assertEqual(receivedHeaders[b":status"], b"200")
        self.assertIn(b"content-type", receivedHeaders)
        self.assertEqual(receivedHeaders[b"content-type"], b"text/plain")

    def testHTTPStatusAction307(self):
        """
        DOH3: HTTPStatusAction 307
        """
        name = "http-status-action-redirect.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        query.id = 0

        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            caFile=self._caCert,
            useQueue=False,
            post=True,
            rawResponse=True,
        )
        self.assertTrue(receivedResponse)
        self.assertIn(b":status", receivedHeaders)
        self.assertEqual(receivedHeaders[b":status"], b"307")
        self.assertIn(b"location", receivedHeaders)
        self.assertEqual(receivedHeaders[b"location"], b"https://doh.powerdns.org")

    def testHTTPLuaBindings(self):
        """
        DOH3: Lua HTTP bindings
        """
        name = "http-lua.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        query.id = 0

        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            caFile=self._caCert,
            useQueue=False,
            post=True,
            rawResponse=True,
        )
        self.assertTrue(receivedResponse)
        self.assertEqual(receivedResponse, b"It works!")
        self.assertIn(b":status", receivedHeaders)
        self.assertEqual(receivedHeaders[b":status"], b"200")
        self.assertIn(b"content-type", receivedHeaders)
        self.assertEqual(receivedHeaders[b"content-type"], b"text/plain")


class TestDOH3Yaml(DOH3Common, QUICTests, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = ""
    _config_params = []
    _yaml_config_template = """---
backends:
  - address: "127.0.0.1:%d"
    protocol: "Do53"
binds:
  - listen_address: "127.0.0.1:%d"
    reuseport: true
    protocol: "DoH3"
    tls:
      certificates:
        - certificate: "%s"
          key: "%s"
    doh:
      custom_response_headers:
        - key: "Access-Control-Allow-Origin"
          value: "*"
query_rules:
  - name: "Drop"
    selector:
      type: "QName"
      qname: "drop.doq.tests.powerdns.com."
    action:
      type: "Drop"
  - name: "Refused"
    selector:
      type: "QName"
      qname: "refused.doq.tests.powerdns.com."
    action:
      type: "RCode"
      rcode: "Refused"
  - name: "Spoof"
    selector:
      type: "QName"
      qname: "spoof.doq.tests.powerdns.com."
    action:
      type: "Spoof"
      ips:
        - "1.2.3.4"
      vars:
        ttl: 3600
  - name: "No backend"
    selector:
      type: "QName"
      qname: "no-backend.doq.tests.powerdns.com."
    action:
      type: "Pool"
      pool_name: "this-pool-has-no-backend"
response_rules:
  - name: "Drop"
    selector:
      type: "QName"
      qname: "drop-response.doq.tests.powerdns.com."
    action:
      type: "Drop"
    """
    _yaml_config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]

    def testDOH3CustomResponseHeaders(self):
        """
        DOH3: Custom response headers from the YAML configuration
        """
        name = "spoof.doq.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        expectedResponse = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        expectedResponse.answer.append(rrset)
        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            caFile=self._caCert,
            serverName=self._serverName,
            rawResponse=True,
        )
        self.assertTrue(receivedResponse)
        receivedResponse = dns.message.from_wire(receivedResponse)
        self.assertEqual(receivedResponse, expectedResponse)
        self.assertEqual(receivedHeaders[b":status"], b"200")
        self.assertEqual(receivedHeaders.get(b"access-control-allow-origin"), b"*")
        self.assertIn(b"cache-control", receivedHeaders)
        self.assertEqual(receivedHeaders[b"cache-control"], b"max-age=3600")


class TestDOH3ACL(DOH3Common, QUICACLTests, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d"}

    setACL("192.0.2.1/32")
    addDOH3Local("127.0.0.1:%d", "%s", "%s", {keyLogFile='/tmp/keys'})
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]
    _verboseMode = True


class TestDOH3Specifics(DOH3Common, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d"}

    addDOH3Local("127.0.0.1:%d", "%s", "%s", {keyLogFile='/tmp/keys'})
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]
    _verboseMode = True

    def testDOH3Post(self):
        """
        QUIC: Simple POST query
        """
        name = "simple.post.doq.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        query.id = 0
        expectedQuery = dns.message.make_query(name, "A", "IN", use_edns=True, payload=4096)
        expectedQuery.id = 0
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
        response.answer.append(rrset)
        (receivedQuery, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            response=response,
            caFile=self._caCert,
            serverName=self._serverName,
            post=True,
        )
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)
        self.assertEqual(receivedResponse, response)


class TestDOH3GetLocalAddressOnAnyBind(DOH3Common, QUICGetLocalAddressOnAnyBindTests, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    function answerBasedOnLocalAddress(dq)
      local dest = tostring(dq.localaddr)
      local i, j = string.find(dest, "[0-9.]+")
      local addr = string.sub(dest, i, j)
      local dashAddr = string.gsub(addr, "[.]", "-")
      return DNSAction.Spoof, "address-was-"..dashAddr..".local-address-any.advanced.tests.powerdns.com."
    end
    addAction("local-address-any.quic.tests.powerdns.com.", LuaAction(answerBasedOnLocalAddress))
    newServer{address="127.0.0.1:%d"}
    addDOH3Local("0.0.0.0:%d", "%s", "%s")
    addDOH3Local("[::]:%d", "%s", "%s")
    """
    _config_params = [
        "_testServerPort",
        "_doqServerPort",
        "_serverCert",
        "_serverKey",
        "_doqServerPort",
        "_serverCert",
        "_serverKey",
    ]
    _acl = ["127.0.0.1/32", "::1/128"]
    _skipListeningOnCL = True


class TestDOH3XFR(DOH3Common, QUICXFRTests, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d", tcpOnly=true}

    addDOH3Local("127.0.0.1:%d", "%s", "%s")
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]
    _verboseMode = True


class TestDOH3CustomResponse(DOH3Common, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d"}

    addDOH3Local("127.0.0.1:%d", "%s", "%s", {keyLogFile='/tmp/keys'})

    doh3 = getDOH3Frontend(0)
    doh3:setResponsesMap({ newDOHResponseMapEntry("^/rfc$", 307,
                                                  "https://www.rfc-editor.org/info/rfc8484"),
                           newDOHResponseMapEntry("^/coffee$", 418, "C0FFEE", {["FoO"]="bar"}),
                           newDOHResponseMapEntry("^/page$", 200, "<html></html>", {["Content-Type"]="text/html"})
                          })
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]
    _verboseMode = True

    def testDOH3CustomResponse(self):
        """
        DOH3: Custom response when matching responses map
        """
        name = "simple.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            f"{self._dohBaseURL}rfc",
            query,
            rawResponse=True,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertTrue(receivedResponse)
        self.assertIn(b":status", receivedHeaders)
        self.assertEqual(receivedHeaders[b":status"], b"307")
        self.assertIn(b"location", receivedHeaders)
        self.assertEqual(receivedHeaders[b"location"], b"https://www.rfc-editor.org/info/rfc8484")

    def testDOH3CustomResponseHeaders(self):
        """
        DOH3: Custom response with the headers of the matching responses map entry
        """
        name = "simple.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            f"{self._dohBaseURL}coffee",
            query,
            rawResponse=True,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertTrue(receivedResponse)
        self.assertEqual(receivedHeaders[b":status"], b"418")
        self.assertEqual(receivedHeaders.get(b"foo"), b"bar")

    def testDOH3CustomResponseHeadersContentType(self):
        """
        DOH3: Content type set by the headers of the matching responses map entry
        """
        name = "simple.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            f"{self._dohBaseURL}page",
            query,
            rawResponse=True,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertEqual(receivedResponse, b"<html></html>")
        self.assertEqual(receivedHeaders[b":status"], b"200")
        self.assertEqual(receivedHeaders.get(b"content-type"), b"text/html")

    def testDOH3Passthrough(self):
        """
        DOH3: Passthrough when not matching responses map
        """
        name = "simple.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        query.id = 0
        expectedQuery = dns.message.make_query(name, "A", "IN", use_edns=True, payload=4096)
        expectedQuery.id = 0
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
        response.answer.append(rrset)

        (receivedQuery, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            response=response,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)
        self.assertEqual(receivedResponse, response)


class TestDOH3CustomResponseHeaders(DOH3Common, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d"}

    addDOH3Local("127.0.0.1:%d", "%s", "%s", {customResponseHeaders={["access-control-allow-origin"]="*", ["UPPERCASE"]="VaLuE"}})

    doh3 = getDOH3Frontend(0)
    doh3:setResponsesMap({ newDOHResponseMapEntry("^/rfc$", 307, "https://www.rfc-editor.org/info/rfc8484"),
                           newDOHResponseMapEntry("^/coffee$", 418, "C0FFEE", {["FoO"]="bar"})
                          })
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]
    _verboseMode = True

    def testDOH3Answer(self):
        """
        DOH3: Custom response headers on an answer from the backend
        """
        name = "answer.custom-headers.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
        response.answer.append(rrset)
        (receivedResponse, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            response=response,
            rawResponse=True,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertTrue(self._fromResponderQueue.get(True, 2.0))
        self.assertTrue(receivedResponse)
        self.assertEqual(receivedHeaders[b":status"], b"200")
        self.assertEqual(receivedHeaders.get(b"access-control-allow-origin"), b"*")
        self.assertEqual(receivedHeaders.get(b"uppercase"), b"VaLuE")

    def testDOH3HTTPErrors(self):
        """
        DOH3: Custom response headers on errors found in the HEADERS and in the DATA frames
        """
        name = "errors.custom-headers.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        tooManyHeaders = {str(idx): str(idx) for idx in range(257)}
        (_, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            response=None,
            useQueue=False,
            caFile=self._caCert,
            serverName=self._serverName,
            customHeaders=tooManyHeaders,
            rawResponse=True,
        )
        self.assertEqual(receivedHeaders[b":status"], b"400")
        self.assertEqual(receivedHeaders.get(b"access-control-allow-origin"), b"*")
        self.assertEqual(receivedHeaders.get(b"uppercase"), b"VaLuE")

        (_, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            b"\x00\x01",
            caFile=self._caCert,
            serverName=self._serverName,
            rawQuery=True,
        )
        self.assertEqual(receivedHeaders[b":status"], b"400")
        self.assertEqual(receivedHeaders.get(b"access-control-allow-origin"), b"*")
        self.assertEqual(receivedHeaders.get(b"uppercase"), b"VaLuE")

    def testDOH3ResponsesMap(self):
        """
        DOH3: Responses map entries use their own headers if they have some, the frontend ones otherwise
        """
        name = "responses-map.custom-headers.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        (_, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            f"{self._dohBaseURL}rfc",
            query,
            rawResponse=True,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertEqual(receivedHeaders[b":status"], b"307")
        self.assertEqual(receivedHeaders.get(b"access-control-allow-origin"), b"*")
        self.assertEqual(receivedHeaders.get(b"uppercase"), b"VaLuE")

        (_, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            f"{self._dohBaseURL}coffee",
            query,
            rawResponse=True,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertEqual(receivedHeaders[b":status"], b"418")
        self.assertEqual(receivedHeaders.get(b"foo"), b"bar")
        self.assertNotIn(b"access-control-allow-origin", receivedHeaders)
        self.assertNotIn(b"uppercase", receivedHeaders)


class TestDOH3ResponsesMapRuntimeUpdate(DOH3Common, DNSDistTest):
    _consoleKey = DNSDistTest.generateConsoleKey()
    _consoleKeyB64 = base64.b64encode(_consoleKey).decode("ascii")
    _consolePort = pickAvailablePort()
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    setKey("%s")
    controlSocket("127.0.0.1:%d")

    newServer{address="127.0.0.1:%d"}

    addDOH3Local("127.0.0.1:%d", "%s", "%s")
    getDOH3Frontend(0):setResponsesMap({newDOHResponseMapEntry("^/coffee$", 307, "https://coffee.example/")})

    -- the maintenance thread does no socket I/O, so TSan builds see an
    -- unsynchronized update there racing with the queries
    replaceMap = false
    function maintenance()
      if replaceMap then
        getDOH3Frontend(0):setResponsesMap({newDOHResponseMapEntry("^/tea$", 307, "https://tea.example/")})
      end
    end
    """
    _config_params = [
        "_consoleKeyB64",
        "_consolePort",
        "_testServerPort",
        "_doqServerPort",
        "_serverCert",
        "_serverKey",
    ]

    def getMapResponse(self, path):
        query = dns.message.make_query("responses-map.doh3.tests.powerdns.com.", "A", "IN")
        (_, receivedHeaders) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL + path,
            query,
            rawResponse=True,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        return (receivedHeaders[b":status"], receivedHeaders.get(b"location"))

    def checkPassthrough(self, path):
        name = "responses-map.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        query.id = 0
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "127.0.0.1")
        response.answer.append(rrset)

        (receivedQuery, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL + path,
            query,
            response=response,
            caFile=self._caCert,
            serverName=self._serverName,
        )
        self.assertTrue(receivedQuery)
        self.assertEqual(response, receivedResponse)

    def testDOH3ResponsesMapRuntimeUpdate(self):
        """
        DOH3: Responses map replaced at runtime
        """
        self.assertEqual(self.getMapResponse("coffee"), (b"307", b"https://coffee.example/"))
        self.checkPassthrough("tea")

        self.sendConsoleCommand("replaceMap = true")
        # maintenance() runs once per second
        for _ in range(30):
            if self.getMapResponse("tea")[0] == b"307":
                break
            time.sleep(0.1)

        self.assertEqual(self.getMapResponse("tea"), (b"307", b"https://tea.example/"))
        self.checkPassthrough("coffee")


class TestDOH3TooLarge(DOH3Common, QUICTooLargeTests, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d", tcpOnly=true}

    addDOH3Local("127.0.0.1:%d", "%s", "%s")
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]


class TestDOH3TooManyHeadersLarge(DOH3Common, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d", tcpOnly=true}

    addDOH3Local("127.0.0.1:%d", "%s", "%s")
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]
    _verboseMode = True

    def testTooManyHeaders(self):
        """
        QUIC: Too many headers
        """
        name = "too-many-headers.doq.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")

        customHeaders = {}
        for idx in range(257):
            customHeaders[str(idx)] = str(idx)

        (_, receivedResponse) = self.sendDOH3Query(
            self._doqServerPort,
            self._dohBaseURL,
            query,
            response=None,
            caFile=self._caCert,
            useQueue=False,
            timeout=1.0,
            customHeaders=customHeaders,
            rawResponse=True,
        )
        self.assertEqual(receivedResponse, {b":status": b"400", b"content-length": b"31"})


class TestDOH3DelayedFin(DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doh3ServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doh3ServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d"}
    addDOH3Local("127.0.0.1:%d", "%s", "%s")
    addAction(AllRule(), SpoofAction("192.0.2.1"))
    """
    _config_params = ["_testServerPort", "_doh3ServerPort", "_serverCert", "_serverKey"]

    def testPost(self):
        name = "post.delayed.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        query.id = 0
        query.flags &= ~dns.flags.RD
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "192.0.2.1")
        response.answer.append(rrset)
        (_, receivedResponse) = self.sendDOH3Query(
            self._doh3ServerPort,
            self._dohBaseURL,
            query,
            response=None,
            useQueue=False,
            caFile=self._caCert,
            serverName=self._serverName,
            post=True,
            delayedFin=True,
        )
        self.assertTrue(receivedResponse)
        self.assertEqual(receivedResponse, response)

    def testGet(self):
        name = "get.delayed.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        query.id = 0
        query.flags &= ~dns.flags.RD
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.A, "192.0.2.1")
        response.answer.append(rrset)
        (_, receivedResponse) = self.sendDOH3Query(
            self._doh3ServerPort,
            self._dohBaseURL,
            query,
            response=None,
            useQueue=False,
            caFile=self._caCert,
            serverName=self._serverName,
            post=False,
            delayedFin=True,
        )
        self.assertTrue(receivedResponse)
        self.assertEqual(receivedResponse, response)


class TestDOH3PassToBackendFailure(DOH3Common, QUICPassToBackendFailure, DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doqServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doqServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d", tcpOnly=true}
    addDOH3Local("127.0.0.1:%d", "%s", "%s")
    -- no worker, to simulate a failure
    setMaxTCPClientThreads(0)
    """
    _config_params = ["_testServerPort", "_doqServerPort", "_serverCert", "_serverKey"]


class TestDOH3ConcurrentQueries(DNSDistTest):
    _serverKey = "server.key"
    _serverCert = "server.chain"
    _serverName = "tls.tests.dnsdist.org"
    _caCert = "ca.pem"
    _doh3ServerPort = pickAvailablePort()
    _dohBaseURL = "https://%s:%d/" % (_serverName, _doh3ServerPort)
    _config_template = """
    newServer{address="127.0.0.1:%d"}
    addDOH3Local("127.0.0.1:%d", "%s", "%s")
    -- an answer of about 1 kB: 4 TXT records of 255 bytes
    local records = {}
    for i = 1, 4 do
      records[i] = "\\255" .. string.rep("A", 255)
    end
    addAction(QNameRule("concurrent-queries.doh3.tests.powerdns.com."), SpoofRawAction(records))
    """
    _config_params = ["_testServerPort", "_doh3ServerPort", "_serverCert", "_serverKey"]

    def testConcurrentQueries(self):
        name = "concurrent-queries.doh3.tests.powerdns.com."
        query = dns.message.make_query(name, "TXT", "IN", use_edns=False)
        query.id = 0
        query.flags &= ~dns.flags.RD
        expectedResponse = dns.message.make_response(query)
        for _ in range(4):
            content = ""
            if len(content) > 0:
                content = content + " "
            content = content + "A" * 255
            rrset = dns.rrset.from_text(name, 3600, dns.rdataclass.IN, dns.rdatatype.TXT, content)
            expectedResponse.answer.append(rrset)
        nb_queries = 32
        (statuses, responses, resets) = doh3_concurrent_queries(
            query,
            self._dnsDistListeningAddr,
            self._dohBaseURL,
            nb_queries,
            port=self._doh3ServerPort,
            verify=self._caCert,
            server_hostname=self._serverName,
        )
        self.assertEqual(resets, [])
        self.assertEqual(statuses, [b"200"] * nb_queries)
        for response in responses:
            self.assertEqual(dns.message.from_wire(response), expectedResponse)
