/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import com.wireguard.util.NonNullForAll;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.IDN;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

import androidx.annotation.Nullable;

/**
 * Direct RFC 1035 DNS resolver for domain-name peer endpoints.
 * <p>
 * Queries configured DNS servers directly over UDP/TCP without consulting Android's system
 * resolver cache and without caching results internally, so dynamic DNS (DDNS) peers always
 * resolve to their latest IP address on every connection attempt.
 */
@NonNullForAll
public final class DirectDnsResolver {
    public static final String DEFAULT_DNS_SERVERS_CSV = "223.5.5.5, 119.29.29.29";
    public static final int DEFAULT_DNS_PORT = 53;

    static final int TYPE_A = 1;
    static final int TYPE_AAAA = 28;
    private static final int CLASS_IN = 1;
    private static final int SOCKET_TIMEOUT_MS = 3000;
    private static final int MAX_UDP_PACKET_SIZE = 4096;
    private static final Pattern SPLIT_PATTERN = Pattern.compile("[,;\\s]+");
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final List<DnsServer> DEFAULT_DNS_SERVERS = createDefaultServers();
    private static volatile List<DnsServer> dnsServers = DEFAULT_DNS_SERVERS;
    private static volatile boolean preferIpv6 = false;

    private DirectDnsResolver() {
    }

    private static List<DnsServer> createDefaultServers() {
        try {
            return Collections.unmodifiableList(Arrays.asList(
                    new DnsServer(InetAddresses.parse("223.5.5.5"), DEFAULT_DNS_PORT),
                    new DnsServer(InetAddresses.parse("119.29.29.29"), DEFAULT_DNS_PORT)
            ));
        } catch (final ParseException e) {
            throw new IllegalStateException("Invalid built-in DNS server literal", e);
        }
    }

    public static List<DnsServer> getDnsServers() {
        return dnsServers;
    }

    public static void setDnsServers(final List<DnsServer> servers) {
        if (servers.isEmpty()) {
            dnsServers = DEFAULT_DNS_SERVERS;
        } else {
            dnsServers = Collections.unmodifiableList(new ArrayList<>(servers));
        }
    }

    public static String getDnsServersSummary() {
        final List<DnsServer> current = dnsServers;
        final StringBuilder sb = new StringBuilder();
        for (int i = 0; i < current.size(); ++i) {
            if (i > 0)
                sb.append(", ");
            sb.append(current.get(i));
        }
        return sb.toString();
    }

    public static boolean isPreferIpv6() {
        return preferIpv6;
    }

    public static void setPreferIpv6(final boolean preferIpv6) {
        DirectDnsResolver.preferIpv6 = preferIpv6;
    }

    public static List<DnsServer> parseDnsServers(final String spec) throws ParseException {
        final String trimmed = spec.trim();
        if (trimmed.isEmpty())
            return Collections.emptyList();
        final String[] tokens = SPLIT_PATTERN.split(trimmed);
        final List<DnsServer> parsed = new ArrayList<>(tokens.length);
        for (final String token : tokens) {
            if (token.isEmpty())
                continue;
            parsed.add(parseSingleServer(token));
        }
        return Collections.unmodifiableList(parsed);
    }

    public static List<DnsServer> parseDnsServersOrDefault(@Nullable final String spec) {
        if (spec == null || spec.trim().isEmpty())
            return DEFAULT_DNS_SERVERS;
        try {
            final List<DnsServer> parsed = parseDnsServers(spec);
            return parsed.isEmpty() ? DEFAULT_DNS_SERVERS : parsed;
        } catch (final ParseException ignored) {
            return DEFAULT_DNS_SERVERS;
        }
    }

    private static DnsServer parseSingleServer(final String token) throws ParseException {
        final String hostPart;
        int port = DEFAULT_DNS_PORT;
        if (token.startsWith("[")) {
            final int closeBracket = token.indexOf(']');
            if (closeBracket <= 1)
                throw new ParseException(DnsServer.class, token, "Invalid bracketed IPv6 address");
            hostPart = token.substring(1, closeBracket);
            if (closeBracket + 1 < token.length()) {
                if (token.charAt(closeBracket + 1) != ':')
                    throw new ParseException(DnsServer.class, token, "Expected ':' after ']'");
                port = parsePort(token.substring(closeBracket + 2), token);
            }
        } else {
            final int firstColon = token.indexOf(':');
            final int lastColon = token.lastIndexOf(':');
            if (firstColon != -1 && firstColon == lastColon) {
                hostPart = token.substring(0, firstColon);
                port = parsePort(token.substring(firstColon + 1), token);
            } else {
                hostPart = token;
            }
        }
        if (hostPart.isEmpty())
            throw new ParseException(DnsServer.class, token, "Empty DNS server address");
        final InetAddress address = InetAddresses.parse(hostPart);
        return new DnsServer(address, port);
    }

    private static int parsePort(final String portText, final String fullToken) throws ParseException {
        if (portText.isEmpty())
            throw new ParseException(DnsServer.class, fullToken, "Missing port number");
        final int port;
        try {
            port = Integer.parseInt(portText);
        } catch (final NumberFormatException e) {
            throw new ParseException(DnsServer.class, fullToken, "Invalid port number", e);
        }
        if (port < 1 || port > 65535)
            throw new ParseException(DnsServer.class, fullToken, "Port out of range (1..65535)");
        return port;
    }

    /**
     * Resolves {@code host} freshly against the currently configured built-in DNS servers.
     * Never returns cached results and never calls {@link InetAddress#getAllByName(String)}.
     */
    public static InetAddress resolve(final String host) throws UnknownHostException {
        return resolve(host, dnsServers, preferIpv6);
    }

    /**
     * Resolves {@code host} freshly against {@code servers}.
     */
    public static InetAddress resolve(final String host, final List<DnsServer> servers, final boolean preferIpv6)
            throws UnknownHostException {
        if (servers.isEmpty())
            throw new UnknownHostException("No built-in DNS servers configured for " + host);

        final int primaryType = preferIpv6 ? TYPE_AAAA : TYPE_A;
        final int fallbackType = preferIpv6 ? TYPE_A : TYPE_AAAA;
        final StringBuilder errors = new StringBuilder();

        for (final DnsServer server : servers) {
            try {
                final QueryResult primaryResult = queryServer(host, primaryType, server);
                if (!primaryResult.addresses.isEmpty())
                    return primaryResult.addresses.get(0);

                if (!primaryResult.nxdomain) {
                    final QueryResult fallbackResult = queryServer(host, fallbackType, server);
                    if (!fallbackResult.addresses.isEmpty())
                        return fallbackResult.addresses.get(0);
                    appendError(errors, server + ": no A/AAAA records");
                } else {
                    appendError(errors, server + ": NXDOMAIN");
                }
            } catch (final IOException e) {
                appendError(errors, server + ": " + e.getMessage());
            }
        }

        throw new UnknownHostException("Unable to resolve \"" + host + "\" via built-in DNS [" +
                formatServers(servers) + "] (" + errors + ')');
    }

    private static void appendError(final StringBuilder sb, final String detail) {
        if (sb.length() > 0)
            sb.append("; ");
        sb.append(detail);
    }

    private static String formatServers(final List<DnsServer> servers) {
        final StringBuilder sb = new StringBuilder();
        for (int i = 0; i < servers.size(); ++i) {
            if (i > 0)
                sb.append(", ");
            sb.append(servers.get(i));
        }
        return sb.toString();
    }

    private static QueryResult queryServer(final String host, final int recordType, final DnsServer server)
            throws IOException {
        final int txId = RANDOM.nextInt(0x10000);
        final byte[] query = buildQuery(host, recordType, txId);
        try {
            final ParsedResponse udpResponse = queryUdp(query, txId, recordType, server);
            if (!udpResponse.truncated)
                return new QueryResult(udpResponse.nxdomain, udpResponse.addresses);
        } catch (final IOException udpError) {
            try {
                final ParsedResponse tcpResponse = queryTcp(query, txId, recordType, server);
                return new QueryResult(tcpResponse.nxdomain, tcpResponse.addresses);
            } catch (final IOException tcpError) {
                throw new IOException("UDP failed (" + udpError.getMessage() + "), TCP failed (" +
                        tcpError.getMessage() + ')', tcpError);
            }
        }
        final ParsedResponse tcpResponse = queryTcp(query, txId, recordType, server);
        return new QueryResult(tcpResponse.nxdomain, tcpResponse.addresses);
    }

    private static ParsedResponse queryUdp(final byte[] query, final int expectedId, final int expectedType,
                                           final DnsServer server) throws IOException {
        try (final DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(SOCKET_TIMEOUT_MS);
            socket.connect(server.address, server.port);
            final DatagramPacket requestPacket = new DatagramPacket(query, query.length);
            socket.send(requestPacket);

            final byte[] buffer = new byte[MAX_UDP_PACKET_SIZE];
            final DatagramPacket responsePacket = new DatagramPacket(buffer, buffer.length);
            socket.receive(responsePacket);
            return parseResponse(responsePacket.getData(), responsePacket.getLength(), expectedId, expectedType);
        }
    }

    private static ParsedResponse queryTcp(final byte[] query, final int expectedId, final int expectedType,
                                           final DnsServer server) throws IOException {
        try (final Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(server.address, server.port), SOCKET_TIMEOUT_MS);
            socket.setSoTimeout(SOCKET_TIMEOUT_MS);

            final DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            out.writeShort(query.length);
            out.write(query);
            out.flush();

            final DataInputStream in = new DataInputStream(socket.getInputStream());
            final int responseLength = in.readUnsignedShort();
            if (responseLength < 12 || responseLength > 65535)
                throw new IOException("Invalid TCP DNS response length: " + responseLength);
            final byte[] response = new byte[responseLength];
            in.readFully(response);
            return parseResponse(response, response.length, expectedId, expectedType);
        }
    }

    static byte[] buildQuery(final String host, final int recordType, final int transactionId)
            throws IOException {
        String normalized = host.trim();
        while (normalized.endsWith("."))
            normalized = normalized.substring(0, normalized.length() - 1);
        if (normalized.isEmpty())
            throw new IOException("Empty hostname");

        final String asciiHost;
        try {
            asciiHost = IDN.toASCII(normalized, IDN.ALLOW_UNASSIGNED);
        } catch (final IllegalArgumentException e) {
            throw new IOException("Invalid hostname: " + host, e);
        }
        if (asciiHost.isEmpty())
            throw new IOException("Empty ASCII hostname");

        final ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        // Header: 12 bytes (ID, RD=1 flags, QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0)
        writeUint16(out, transactionId);
        writeUint16(out, 0x0100);
        writeUint16(out, 1);
        writeUint16(out, 0);
        writeUint16(out, 0);
        writeUint16(out, 0);

        final String[] labels = asciiHost.split("\\.", -1);
        int wireNameLength = 1; // trailing root zero byte
        for (final String label : labels) {
            final byte[] labelBytes = label.getBytes(StandardCharsets.UTF_8);
            if (labelBytes.length == 0 || labelBytes.length > 63)
                throw new IOException("Invalid DNS label length in hostname: " + host);
            wireNameLength += 1 + labelBytes.length;
            if (wireNameLength > 255)
                throw new IOException("DNS hostname exceeds 255 wire bytes: " + host);
            out.write(labelBytes.length);
            out.write(labelBytes, 0, labelBytes.length);
        }
        out.write(0); // Root terminator

        writeUint16(out, recordType);
        writeUint16(out, CLASS_IN);
        return out.toByteArray();
    }

    static ParsedResponse parseResponse(final byte[] data, final int length, final int expectedId,
                                        final int expectedType) throws IOException {
        if (length < 12)
            throw new IOException("DNS response shorter than 12 bytes");
        final int id = readUint16(data, 0);
        if (id != (expectedId & 0xFFFF))
            throw new IOException("DNS transaction ID mismatch: expected " + (expectedId & 0xFFFF) + ", got " + id);
        final int flags = readUint16(data, 2);
        if ((flags & 0x8000) == 0)
            throw new IOException("DNS packet is not a response");
        if ((flags & 0x0200) != 0)
            return new ParsedResponse(true, false, Collections.emptyList());

        final int rcode = flags & 0x000F;
        if (rcode == 3)
            return new ParsedResponse(false, true, Collections.emptyList());
        if (rcode != 0)
            throw new IOException("DNS server returned RCODE " + rcode);

        final int qdCount = readUint16(data, 4);
        final int anCount = readUint16(data, 6);
        int offset = 12;

        for (int i = 0; i < qdCount; ++i) {
            offset = skipName(data, length, offset);
            if (offset + 4 > length)
                throw new IOException("Truncated DNS question section");
            offset += 4; // QTYPE + QCLASS
        }

        final List<InetAddress> addresses = new ArrayList<>();
        for (int i = 0; i < anCount; ++i) {
            offset = skipName(data, length, offset);
            if (offset + 10 > length)
                throw new IOException("Truncated DNS answer header");
            final int type = readUint16(data, offset);
            final int clazz = readUint16(data, offset + 2);
            // Bytes offset+4..offset+7 contain TTL; intentionally ignored so nothing is cached.
            final int rdLength = readUint16(data, offset + 8);
            offset += 10;
            if (offset + rdLength > length)
                throw new IOException("Truncated DNS answer RDATA");
            if (clazz == CLASS_IN && type == expectedType) {
                if ((expectedType == TYPE_A && rdLength == 4) || (expectedType == TYPE_AAAA && rdLength == 16)) {
                    final byte[] addrBytes = Arrays.copyOfRange(data, offset, offset + rdLength);
                    addresses.add(InetAddress.getByAddress(addrBytes));
                }
            }
            offset += rdLength;
        }
        return new ParsedResponse(false, false, Collections.unmodifiableList(addresses));
    }

    private static int skipName(final byte[] data, final int length, final int offset) throws IOException {
        int pos = offset;
        int steps = 0;
        while (true) {
            if (pos >= length)
                throw new IOException("Truncated DNS domain name");
            final int len = data[pos] & 0xFF;
            if (len == 0)
                return pos + 1;
            if ((len & 0xC0) == 0xC0) {
                if (pos + 1 >= length)
                    throw new IOException("Truncated DNS compression pointer");
                final int target = ((len & 0x3F) << 8) | (data[pos + 1] & 0xFF);
                if (target >= length)
                    throw new IOException("Out-of-bounds DNS compression pointer");
                return pos + 2;
            }
            if ((len & 0xC0) != 0)
                throw new IOException("Invalid DNS label type");
            pos += 1 + len;
            if (pos > length)
                throw new IOException("Truncated DNS label");
            if (++steps > length)
                throw new IOException("Malformed DNS domain name");
        }
    }

    private static void writeUint16(final ByteArrayOutputStream out, final int value) {
        out.write((value >>> 8) & 0xFF);
        out.write(value & 0xFF);
    }

    private static int readUint16(final byte[] data, final int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    public static final class DnsServer {
        private final InetAddress address;
        private final int port;

        public DnsServer(final InetAddress address, final int port) {
            if (port < 1 || port > 65535)
                throw new IllegalArgumentException("DNS port out of range: " + port);
            this.address = address;
            this.port = port;
        }

        public InetAddress getAddress() {
            return address;
        }

        public int getPort() {
            return port;
        }

        @Override
        public boolean equals(@Nullable final Object obj) {
            if (!(obj instanceof DnsServer))
                return false;
            final DnsServer other = (DnsServer) obj;
            return port == other.port && address.equals(other.address);
        }

        @Override
        public int hashCode() {
            return 31 * address.hashCode() + port;
        }

        @Override
        public String toString() {
            final String host = address.getHostAddress();
            if (port == DEFAULT_DNS_PORT)
                return host;
            return host.indexOf(':') != -1 ? '[' + host + "]:" + port : host + ':' + port;
        }
    }

    private static final class QueryResult {
        final boolean nxdomain;
        final List<InetAddress> addresses;

        QueryResult(final boolean nxdomain, final List<InetAddress> addresses) {
            this.nxdomain = nxdomain;
            this.addresses = addresses;
        }
    }

    static final class ParsedResponse {
        final boolean truncated;
        final boolean nxdomain;
        final List<InetAddress> addresses;

        ParsedResponse(final boolean truncated, final boolean nxdomain, final List<InetAddress> addresses) {
            this.truncated = truncated;
            this.nxdomain = nxdomain;
            this.addresses = addresses;
        }
    }
}
