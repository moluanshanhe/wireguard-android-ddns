/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import org.junit.After;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class DirectDnsResolverTest {

    @After
    public void restoreDefaults() {
        DirectDnsResolver.setDnsServers(DirectDnsResolver.parseDnsServersOrDefault(null));
        DirectDnsResolver.setPreferIpv6(false);
    }

    @Test
    public void resolve_a_record_with_cname_chain() throws Exception {
        final InetAddress expected = InetAddress.getByAddress(new byte[]{(byte) 203, 0, 113, 10});
        try (final MockUdpDnsServer server = new MockUdpDnsServer((qType, count) -> {
            final byte[] cnameRdata = encodeName("origin.ddns.example.com");
            return Arrays.asList(
                    new Answer(5, 3600, cnameRdata),
                    new Answer(DirectDnsResolver.TYPE_A, 3600, expected.getAddress())
            );
        })) {
            final List<DirectDnsResolver.DnsServer> servers =
                    Collections.singletonList(new DirectDnsResolver.DnsServer(InetAddress.getByName("127.0.0.1"), server.getPort()));
            final InetAddress resolved = DirectDnsResolver.resolve("home.example.com", servers, false);
            assertEquals(expected, resolved);
        }
    }

    @Test
    public void resolve_dual_stack_falls_back_to_aaaa_when_no_a_records() throws Exception {
        final InetAddress expectedV6 = InetAddress.getByName("240e:123:456::1");
        try (final MockUdpDnsServer server = new MockUdpDnsServer((qType, count) -> {
            if (qType == DirectDnsResolver.TYPE_A)
                return Collections.emptyList();
            if (qType == DirectDnsResolver.TYPE_AAAA)
                return Collections.singletonList(new Answer(DirectDnsResolver.TYPE_AAAA, 60, expectedV6.getAddress()));
            return Collections.emptyList();
        })) {
            final List<DirectDnsResolver.DnsServer> servers =
                    Collections.singletonList(new DirectDnsResolver.DnsServer(InetAddress.getByName("127.0.0.1"), server.getPort()));
            final InetAddress resolved = DirectDnsResolver.resolve("ipv6-only.example.com", servers, false);
            assertEquals(expectedV6, resolved);
        }
    }

    @Test
    public void resolve_prefer_ipv6_picks_aaaa_even_when_a_exists() throws Exception {
        final InetAddress v4 = InetAddress.getByAddress(new byte[]{(byte) 198, 51, 100, 10});
        final InetAddress v6 = InetAddress.getByName("240e:888::1");
        try (final MockUdpDnsServer server = new MockUdpDnsServer((qType, count) -> {
            if (qType == DirectDnsResolver.TYPE_AAAA)
                return Collections.singletonList(new Answer(DirectDnsResolver.TYPE_AAAA, 60, v6.getAddress()));
            return Collections.singletonList(new Answer(DirectDnsResolver.TYPE_A, 60, v4.getAddress()));
        })) {
            final List<DirectDnsResolver.DnsServer> servers =
                    Collections.singletonList(new DirectDnsResolver.DnsServer(InetAddress.getByName("127.0.0.1"), server.getPort()));
            final InetAddress resolved = DirectDnsResolver.resolve("dualstack.example.com", servers, true);
            assertEquals(v6, resolved);
        }
    }

    @Test
    public void endpoint_resolution_is_never_cached() throws Exception {
        final InetAddress ip1 = InetAddress.getByAddress(new byte[]{(byte) 198, 51, 100, 1});
        final InetAddress ip2 = InetAddress.getByAddress(new byte[]{(byte) 198, 51, 100, 2});
        final InetAddress ip3 = InetAddress.getByAddress(new byte[]{(byte) 198, 51, 100, 3});
        final InetAddress ip4 = InetAddress.getByAddress(new byte[]{(byte) 198, 51, 100, 4});
        final InetAddress[] sequence = {ip1, ip2, ip3, ip4};

        try (final MockUdpDnsServer server = new MockUdpDnsServer((qType, count) -> {
            final InetAddress nextIp = sequence[Math.min(count - 1, sequence.length - 1)];
            return Collections.singletonList(new Answer(DirectDnsResolver.TYPE_A, 3600, nextIp.getAddress()));
        })) {
            DirectDnsResolver.setDnsServers(Collections.singletonList(
                    new DirectDnsResolver.DnsServer(InetAddress.getByName("127.0.0.1"), server.getPort())
            ));
            final InetEndpoint endpoint = InetEndpoint.parse("ddns.example.com:51820");
            assertFalse(endpoint.isResolved());
            assertEquals("198.51.100.1:51820", endpoint.resolveFresh().orElseThrow().toString());
            assertEquals("198.51.100.2:51820", endpoint.resolveFresh().orElseThrow().toString());
            assertEquals("198.51.100.3:51820", endpoint.getResolved().orElseThrow().toString());
            assertEquals("198.51.100.4:51820", endpoint.getResolved().orElseThrow().toString());
        }
    }

    @Test
    public void resolve_fails_over_on_servfail() throws Exception {
        final InetAddress expected = InetAddress.getByAddress(new byte[]{(byte) 203, 0, 113, 77});
        try (final MockUdpDnsServer primary = new MockUdpDnsServer(2, (qType, count) -> Collections.emptyList());
             final MockUdpDnsServer secondary = new MockUdpDnsServer(0, (qType, count) ->
                     Collections.singletonList(new Answer(DirectDnsResolver.TYPE_A, 60, expected.getAddress())))) {
            final List<DirectDnsResolver.DnsServer> servers = Arrays.asList(
                    new DirectDnsResolver.DnsServer(InetAddress.getByName("127.0.0.1"), primary.getPort()),
                    new DirectDnsResolver.DnsServer(InetAddress.getByName("127.0.0.1"), secondary.getPort())
            );
            final InetAddress resolved = DirectDnsResolver.resolve("failover.example.com", servers, false);
            assertEquals(expected, resolved);
        }
    }

    @Test
    public void resolve_falls_back_to_tcp_when_udp_truncated() throws Exception {
        final InetAddress expected = InetAddress.getByAddress(new byte[]{(byte) 203, 0, 113, 99});
        try (final MockDualTransportTruncatingDnsServer server = new MockDualTransportTruncatingDnsServer(expected)) {
            final List<DirectDnsResolver.DnsServer> servers = Collections.singletonList(
                    new DirectDnsResolver.DnsServer(InetAddress.getByName("127.0.0.1"), server.getPort())
            );
            final InetAddress resolved = DirectDnsResolver.resolve("tcp-fallback.example.com", servers, false);
            assertEquals(expected, resolved);
        }
    }

    @Test
    public void parse_dns_servers_validates_literals_and_ports() throws Exception {
        final List<DirectDnsResolver.DnsServer> servers =
                DirectDnsResolver.parseDnsServers("223.5.5.5, 119.29.29.29:5353, 2400:3200::1, [2400:3200:baba::1]:5353");
        assertEquals(4, servers.size());
        assertEquals("223.5.5.5", servers.get(0).toString());
        assertEquals("119.29.29.29:5353", servers.get(1).toString());
        assertEquals(5353, servers.get(1).getPort());
        assertEquals(InetAddress.getByName("2400:3200:baba::1"), servers.get(3).getAddress());
        assertEquals(5353, servers.get(3).getPort());
        assertEquals("[" + InetAddress.getByName("2400:3200:baba::1").getHostAddress() + "]:5353", servers.get(3).toString());
    }

    @Test(expected = ParseException.class)
    public void parse_dns_servers_rejects_domain_names() throws ParseException {
        DirectDnsResolver.parseDnsServers("dns.alidns.com");
    }

    @Test
    public void literal_endpoints_and_extract_host() throws Exception {
        final InetEndpoint v4 = InetEndpoint.parse("192.0.2.1:51820");
        assertTrue(v4.isResolved());
        assertEquals(v4, v4.resolveFresh().orElseThrow());

        final InetEndpoint v6 = InetEndpoint.parse("[2001:db8::1]:51820");
        assertTrue(v6.isResolved());
        assertEquals("[2001:db8::1]:51820", v6.toString());
        assertEquals(v6, v6.resolveFresh().orElseThrow());
        assertEquals("2001:db8::1", InetEndpoint.extractHost("[2001:db8::1]:51820"));
        assertEquals("192.0.2.1", InetEndpoint.extractHost("192.0.2.1:51820"));
    }

    private interface ResponseHandler {
        List<Answer> handle(int qType, int queryCount);
    }

    private static final class Answer {
        final int type;
        final int ttl;
        final byte[] rdata;

        Answer(final int type, final int ttl, final byte[] rdata) {
            this.type = type;
            this.ttl = ttl;
            this.rdata = rdata;
        }
    }

    private static byte[] encodeName(final String domain) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (final String label : domain.split("\\.")) {
            final byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        out.write(0);
        return out.toByteArray();
    }

    private static byte[] buildDnsResponse(final byte[] query, final int queryLength, final int rcode,
                                           final boolean truncated, final List<Answer> answers) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        // Transaction ID
        out.write(query[0]);
        out.write(query[1]);
        // Flags: QR=1, RD=1, RA=1, optional TC
        final int flags = 0x8180 | (truncated ? 0x0200 : 0) | (rcode & 0x0F);
        out.write((flags >>> 8) & 0xFF);
        out.write(flags & 0xFF);
        // QDCOUNT = 1, ANCOUNT = answers.size(), NSCOUNT = 0, ARCOUNT = 0
        out.write(0);
        out.write(1);
        out.write((answers.size() >>> 8) & 0xFF);
        out.write(answers.size() & 0xFF);
        out.write(0);
        out.write(0);
        out.write(0);
        out.write(0);
        // Question section copied directly from query
        out.write(query, 12, queryLength - 12);
        // Answer records
        for (final Answer answer : answers) {
            out.write(0xC0);
            out.write(0x0C); // pointer to question QNAME
            out.write((answer.type >>> 8) & 0xFF);
            out.write(answer.type & 0xFF);
            out.write(0);
            out.write(1); // CLASS_IN
            out.write((answer.ttl >>> 24) & 0xFF);
            out.write((answer.ttl >>> 16) & 0xFF);
            out.write((answer.ttl >>> 8) & 0xFF);
            out.write(answer.ttl & 0xFF);
            out.write((answer.rdata.length >>> 8) & 0xFF);
            out.write(answer.rdata.length & 0xFF);
            out.write(answer.rdata, 0, answer.rdata.length);
        }
        return out.toByteArray();
    }

    private static int extractQueryType(final byte[] query, final int queryLength) {
        return ((query[queryLength - 4] & 0xFF) << 8) | (query[queryLength - 3] & 0xFF);
    }

    private static final class MockUdpDnsServer implements AutoCloseable {
        private final DatagramSocket socket;
        private final AtomicInteger counter = new AtomicInteger();
        private volatile boolean closed;
        private final Thread thread;

        MockUdpDnsServer(final ResponseHandler handler) throws IOException {
            this(0, handler);
        }

        MockUdpDnsServer(final int rcode, final ResponseHandler handler) throws IOException {
            socket = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
            socket.setSoTimeout(5000);
            thread = new Thread(() -> {
                final byte[] buf = new byte[2048];
                while (!closed) {
                    try {
                        final DatagramPacket packet = new DatagramPacket(buf, buf.length);
                        socket.receive(packet);
                        final int count = counter.incrementAndGet();
                        final int qType = extractQueryType(packet.getData(), packet.getLength());
                        final List<Answer> answers = handler.handle(qType, count);
                        final byte[] resp = buildDnsResponse(packet.getData(), packet.getLength(), rcode, false, answers);
                        socket.send(new DatagramPacket(resp, resp.length, packet.getAddress(), packet.getPort()));
                    } catch (final IOException ignored) {
                        if (closed)
                            break;
                    }
                }
            }, "MockUdpDnsServer");
            thread.setDaemon(true);
            thread.start();
        }

        int getPort() {
            return socket.getLocalPort();
        }

        @Override
        public void close() {
            closed = true;
            socket.close();
            thread.interrupt();
        }
    }

    private static final class MockDualTransportTruncatingDnsServer implements AutoCloseable {
        private final DatagramSocket udpSocket;
        private final ServerSocket tcpSocket;
        private volatile boolean closed;
        private final Thread udpThread;
        private final Thread tcpThread;

        MockDualTransportTruncatingDnsServer(final InetAddress answerIp) throws IOException {
            final InetAddress loopback = InetAddress.getByName("127.0.0.1");
            DatagramSocket udp = null;
            ServerSocket tcp = null;
            for (int attempt = 0; attempt < 5; ++attempt) {
                try {
                    udp = new DatagramSocket(0, loopback);
                    tcp = new ServerSocket(udp.getLocalPort(), 5, loopback);
                    break;
                } catch (final IOException e) {
                    if (udp != null)
                        udp.close();
                    if (attempt == 4)
                        throw e;
                }
            }
            udpSocket = udp;
            tcpSocket = tcp;
            udpSocket.setSoTimeout(5000);
            tcpSocket.setSoTimeout(5000);

            udpThread = new Thread(() -> {
                final byte[] buf = new byte[2048];
                while (!closed) {
                    try {
                        final DatagramPacket packet = new DatagramPacket(buf, buf.length);
                        udpSocket.receive(packet);
                        final byte[] resp = buildDnsResponse(
                                packet.getData(), packet.getLength(), 0, true, Collections.emptyList());
                        udpSocket.send(new DatagramPacket(resp, resp.length, packet.getAddress(), packet.getPort()));
                    } catch (final IOException ignored) {
                        if (closed)
                            break;
                    }
                }
            }, "MockTruncatingUdpDns");
            udpThread.setDaemon(true);
            udpThread.start();

            tcpThread = new Thread(() -> {
                while (!closed) {
                    try (final Socket client = tcpSocket.accept()) {
                        final DataInputStream in = new DataInputStream(client.getInputStream());
                        final int len = in.readUnsignedShort();
                        final byte[] query = new byte[len];
                        in.readFully(query);
                        final byte[] resp = buildDnsResponse(
                                query,
                                query.length,
                                0,
                                false,
                                Collections.singletonList(new Answer(DirectDnsResolver.TYPE_A, 60, answerIp.getAddress()))
                        );
                        final DataOutputStream out = new DataOutputStream(client.getOutputStream());
                        out.writeShort(resp.length);
                        out.write(resp);
                        out.flush();
                    } catch (final IOException ignored) {
                        if (closed)
                            break;
                    }
                }
            }, "MockTcpDns");
            tcpThread.setDaemon(true);
            tcpThread.start();
        }

        int getPort() {
            return udpSocket.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            closed = true;
            udpSocket.close();
            tcpSocket.close();
            udpThread.interrupt();
            tcpThread.interrupt();
        }
    }
}
