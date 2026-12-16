/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import com.wireguard.util.NonNullForAll;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Optional;
import java.util.regex.Pattern;


/**
 * An external endpoint (host and port) used to connect to a WireGuard {@link Peer}.
 * <p>
 * Instances of this class are externally immutable.
 */
@NonNullForAll
public final class InetEndpoint {
    private static final Pattern BARE_IPV6 = Pattern.compile("^[^\\[\\]]*:[^\\[\\]]*");
    private static final Pattern FORBIDDEN_CHARACTERS = Pattern.compile("[/?#]");

    private final String host;
    private final boolean isResolved;
    private final int port;

    private InetEndpoint(final String host, final boolean isResolved, final int port) {
        this.host = host;
        this.isResolved = isResolved;
        this.port = port;
    }

    public static InetEndpoint parse(final String endpoint) throws ParseException {
        if (FORBIDDEN_CHARACTERS.matcher(endpoint).find())
            throw new ParseException(InetEndpoint.class, endpoint, "Forbidden characters");
        final URI uri;
        try {
            uri = new URI("wg://" + endpoint);
        } catch (final URISyntaxException e) {
            throw new ParseException(InetEndpoint.class, endpoint, e);
        }
        if (uri.getPort() < 0 || uri.getPort() > 65535)
            throw new ParseException(InetEndpoint.class, endpoint, "Missing/invalid port number");
        final String rawHost = uri.getHost();
        if (rawHost == null || rawHost.isEmpty())
            throw new ParseException(InetEndpoint.class, endpoint, "Missing host");
        final String unbracketedHost = rawHost.startsWith("[") && rawHost.endsWith("]") && rawHost.length() > 2
                ? rawHost.substring(1, rawHost.length() - 1)
                : rawHost;
        try {
            InetAddresses.parse(unbracketedHost);
            // Parsing the host as a numeric address worked, so we don't need to do DNS lookups.
            return new InetEndpoint(unbracketedHost, true, uri.getPort());
        } catch (final ParseException ignored) {
            // Failed to parse the host as a numeric address, so it must be a DNS hostname/FQDN.
            return new InetEndpoint(unbracketedHost, false, uri.getPort());
        }
    }

    @Override
    public boolean equals(final Object obj) {
        if (!(obj instanceof InetEndpoint))
            return false;
        final InetEndpoint other = (InetEndpoint) obj;
        return host.equals(other.host) && port == other.port;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    public boolean isResolved() {
        return isResolved;
    }

    /**
     * Extracts the raw IP address or hostname from an endpoint string such as {@code 1.2.3.4:51820}
     * or {@code [2001:db8::1]:51820}.
     */
    public static String extractHost(final String endpoint) {
        final String trimmed = endpoint.trim();
        if (trimmed.startsWith("[")) {
            final int closeBracket = trimmed.indexOf(']');
            if (closeBracket > 1)
                return trimmed.substring(1, closeBracket);
        }
        final int firstColon = trimmed.indexOf(':');
        final int lastColon = trimmed.lastIndexOf(':');
        if (firstColon != -1 && firstColon == lastColon)
            return trimmed.substring(0, firstColon);
        return trimmed;
    }

    /**
     * Generate a freshly resolved {@code InetEndpoint} using {@link DirectDnsResolver} with zero
     * caching. Because this function may perform network I/O, it must not be called from the main thread.
     *
     * @return the freshly resolved endpoint, or {@link Optional#empty()}
     */
    public Optional<InetEndpoint> resolveFresh() {
        if (isResolved)
            return Optional.of(this);
        try {
            final InetAddress address = DirectDnsResolver.resolve(host);
            return Optional.of(new InetEndpoint(address.getHostAddress(), true, port));
        } catch (final UnknownHostException ignored) {
            return Optional.empty();
        }
    }

    /**
     * Generate an {@code InetEndpoint} instance with the same port and the host resolved using
     * the built-in DNS resolver to a numeric address without caching. If the host is already
     * numeric, the existing instance is returned. Because this function may perform network I/O,
     * it must not be called from the main thread.
     *
     * @return the resolved endpoint, or {@link Optional#empty()}
     */
    public Optional<InetEndpoint> getResolved() {
        return resolveFresh();
    }

    @Override
    public int hashCode() {
        return host.hashCode() ^ port;
    }

    @Override
    public String toString() {
        final boolean isBareIpv6 = isResolved && BARE_IPV6.matcher(host).matches();
        return (isBareIpv6 ? '[' + host + ']' : host) + ':' + port;
    }
}
