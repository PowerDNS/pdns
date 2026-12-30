#!/usr/bin/env python

import dns
from doqclient import StreamResetError

class QUICTests(object):

    def testQUICSimple(self):
        """
        QUIC: Simple query
        """
        name = 'simple.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN', use_edns=False)
        query.id = 0
        expectedQuery = dns.message.make_query(name, 'A', 'IN', use_edns=True, payload=4096)
        expectedQuery.id = 0
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name,
                                    3600,
                                    dns.rdataclass.IN,
                                    dns.rdatatype.A,
                                    '127.0.0.1')
        response.answer.append(rrset)
        (receivedQuery, receivedResponse) = self.sendQUICQuery(query, response=response)
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)
        self.assertEqual(receivedResponse, response)

    def testQUICMultipleStreams(self):
        """
        QUIC: Test multiple queries using the same connection
        """
        name = 'simple.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN', use_edns=False)
        query.id = 0
        expectedQuery = dns.message.make_query(name, 'A', 'IN', use_edns=True, payload=4096)
        expectedQuery.id = 0
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name,
                                    3600,
                                    dns.rdataclass.IN,
                                    dns.rdatatype.A,
                                    '127.0.0.1')
        response.answer.append(rrset)

        connection = self.getQUICConnection()

        (receivedQuery, receivedResponse) = self.sendQUICQuery(query, response=response, connection=connection)
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)

        (receivedQuery, receivedResponse) = self.sendQUICQuery(query, response=response, connection=connection)
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)

    def testDropped(self):
        """
        QUIC: Dropped query
        """
        name = 'drop.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN')
        try:
            (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False, passExceptions=True)
            self.fail()
        except StreamResetError as e:
            self.assertEqual(e.error, self.getExpectedErrorCode())

    def testDroppedResponse(self):
        """
        QUIC: Dropped query response
        """
        name = "drop-response.doq.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        backendResponse = dns.message.make_response(query)
        backendResponse.set_rcode(dns.rcode.REFUSED)
        try:
            (_, _) = self.sendQUICQuery(query, response=backendResponse, passExceptions=True)
            self.fail()
        except StreamResetError as e:
            self.assertEqual(e.error, self.getExpectedErrorCode())

    def testRefused(self):
        """
        QUIC: Refused
        """
        name = 'refused.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN')
        query.id = 0
        query.flags &= ~dns.flags.RD
        expectedResponse = dns.message.make_response(query)
        expectedResponse.set_rcode(dns.rcode.REFUSED)

        (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False)
        self.assertEqual(receivedResponse, expectedResponse)

    def testSpoof(self):
        """
        QUIC: Spoofed
        """
        name = 'spoof.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN')
        query.id = 0
        query.flags &= ~dns.flags.RD
        expectedResponse = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name,
                                    3600,
                                    dns.rdataclass.IN,
                                    dns.rdatatype.A,
                                    '1.2.3.4')
        expectedResponse.answer.append(rrset)

        (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False)
        self.assertEqual(receivedResponse, expectedResponse)

    def testQUICNoBackend(self):
        """
        QUIC: No backend
        """
        name = 'no-backend.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN', use_edns=False)
        try:
            (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False, passExceptions=True)
            self.fail()
        except StreamResetError as e:
            self.assertEqual(e.error, self.getExpectedErrorCode())

    def testQUICVeryLargeAnswer(self):
        """
        QUIC: Very large answer
        """
        name = "very-large-answer.quic.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN", use_edns=False)
        query.id = 0
        expectedQuery = dns.message.make_query(name, "A", "IN", use_edns=True, payload=4096)
        expectedQuery.id = 0
        response = dns.message.make_response(query)
        for i in range(226):
            rrset = dns.rrset.from_text(str(i) + name, 3600, dns.rdataclass.IN, dns.rdatatype.TXT, str(i) + "A" * 252)
            response.answer.append(rrset)

        (receivedQuery, receivedResponse) = self.sendQUICQuery(query, response=response)
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = expectedQuery.id
        self.assertEqual(expectedQuery, receivedQuery)
        self.assertEqual(receivedResponse, response)


class QUICACLTests(object):

    def testDropped(self):
        """
        QUIC: Dropped query because of ACL
        """
        name = 'acl.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN')
        dropped = False
        try:
            (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False, passExceptions=True)
            self.fail()
        except StreamResetError as e:
            self.assertEqual(e.error, self.getExpectedErrorCode())
            dropped = True
        self.assertTrue(dropped)

class QUICWithCacheTests(object):
    def testCached(self):
        """
        QUIC Cache: Served from cache
        """
        numberOfQueries = 10
        name = 'cached.quic.tests.powerdns.com.'
        query = dns.message.make_query(name, 'AAAA', 'IN')
        query.id = 0
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name,
                                    3600,
                                    dns.rdataclass.IN,
                                    dns.rdatatype.AAAA,
                                    '::1')
        response.answer.append(rrset)

        # first query to fill the cache
        (receivedQuery, receivedResponse) = self.sendQUICQuery(query, response=response)
        self.assertTrue(receivedQuery)
        self.assertTrue(receivedResponse)
        receivedQuery.id = query.id
        self.assertEqual(query, receivedQuery)
        self.assertEqual(receivedResponse, response)

        for _ in range(numberOfQueries):
            (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False)
            self.assertEqual(receivedResponse, response)

        total = 0
        for key in self._responsesCounter:
            total += self._responsesCounter[key]

        self.assertEqual(total, 1)

class QUICGetLocalAddressOnAnyBindTests(object):

    def testGetLocalAddressOnAnyBind(self):
        """
        QUIC: Return CNAME containing the local address for an ANY bind
        """
        name = 'local-address-any.quic.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN')
        # dnsdist set RA = RD for spoofed responses
        query.flags &= ~dns.flags.RD

        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(name,
                                    60,
                                    dns.rdataclass.IN,
                                    dns.rdatatype.CNAME,
                                    'address-was-127-0-0-1.local-address-any.advanced.tests.powerdns.com.')
        response.answer.append(rrset)

        (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False)
        self.assertEqual(receivedResponse, response)

class QUICXFRTests(object):

    def testXFR(self):
        """
        QUIC: XFR
        """
        name = 'xfr.doq.tests.powerdns.com.'
        for xfrType in [dns.rdatatype.AXFR, dns.rdatatype.IXFR]:
            query = dns.message.make_query(name, xfrType, 'IN')
            expectedResponse = dns.message.make_response(query)
            expectedResponse.set_rcode(dns.rcode.NOTIMP)

            (_, receivedResponse) = self.sendQUICQuery(query, response=None, useQueue=False)
            self.assertEqual(receivedResponse, expectedResponse)

class QUICTooLargeTests(object):

    def testTooLarge(self):
        """
        QUIC: Too large
        """
        name = 'too-large.doq.tests.powerdns.com.'
        query = dns.message.make_query(name, 'A', 'IN')

        raw = query.to_wire()
        padding = b'A'* (65536 - len(raw))
        raw = raw + padding

        (_, receivedResponse) = self.sendQUICQuery(raw, response=None, useQueue=False, rawQuery=True)
        # None over DoQ
        if receivedResponse is not None:
            self.assertEqual(receivedResponse, {b':status': b'400', b'content-length': b'24'})


class QUICPassToBackendFailure(object):
    def testFailureIsHandled(self):
        """
        QUIC: Pass to backend failure
        """
        name = "pass-to-backend.quic.tests.powerdns.com."
        query = dns.message.make_query(name, "A", "IN")
        query.id = 0

        # do it twice, to check that the process is still running after the first one, just in case
        for _ in range(2):
            try:
                self.sendQUICQuery(query, response=None, useQueue=False, passExceptions=True)
                self.fail()
            except StreamResetError:
                pass
            except TimeoutError:
                self.fail()
