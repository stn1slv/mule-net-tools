package com.github.stn1slv.nettools;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.ServerSocket;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class NetworkToolsTest {

	@ParameterizedTest
	@ValueSource(strings = {"example.com", "erp.internal.example.com", "10.20.30.40", "::1", "2001:db8::1", "a-b.c"})
	void acceptsHostNamesAndAddresses(String host) {
		assertTrue(NetworkTools.isValidHost(host));
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = {"-f/etc/passwd", "+short", "-c", ".example.com", "a b", "a;b", "a\nb", "host/path"})
	void rejectsValuesThatCouldBeReadAsOptions(String host) {
		assertFalse(NetworkTools.isValidHost(host));
	}

	@Test
	void rejectsHostsLongerThanADomainName() {
		assertFalse(NetworkTools.isValidHost("a".repeat(254)));
		assertTrue(NetworkTools.isValidHost("a".repeat(253)));
	}

	@Test
	void pingRejectsOptionLikeHost() throws Exception {
		assertTrue(NetworkTools.ping("-f/etc/passwd").startsWith("Invalid host"));
	}

	@Test
	void tracerouteRejectsOptionLikeHost() throws Exception {
		assertTrue(NetworkTools.traceroute("-F").startsWith("Invalid host"));
	}

	@Test
	void resolveRejectsOptionLikeHostAndDnsServer() throws Exception {
		assertTrue(NetworkTools.resolve("-f/etc/passwd", "10.0.0.2").startsWith("Invalid host"));
		assertTrue(NetworkTools.resolve("example.com", "+tcp").startsWith("Invalid DNS server"));
	}

	@Test
	void socketAndTlsTestsRejectOptionLikeHost() throws Exception {
		assertTrue(NetworkTools.connect("-x", "443").startsWith("Invalid host"));
		assertTrue(NetworkTools.certificates("-x", "443").startsWith("Invalid host"));
		assertTrue(NetworkTools.ciphers("-x", "443").startsWith("Invalid host"));
	}

	@Test
	void hostPortBracketsIpv6ForOpenssl() {
		assertEquals("example.com:443", NetworkTools.hostPort("example.com", "443"));
		assertEquals("10.0.0.1:443", NetworkTools.hostPort("10.0.0.1", "443"));
		assertEquals("[::1]:443", NetworkTools.hostPort("::1", "443"));
		assertEquals("[2001:db8::1]:8443", NetworkTools.hostPort("2001:db8::1", "8443"));
	}

	@Test
	void resolveAcceptsNullDnsServer() throws Exception {
		assertEquals("127.0.0.1", NetworkTools.resolve("127.0.0.1", null));
	}

	@Test
	void connectReportsRefusedPortWithoutStackTrace() throws Exception {
		int port;
		try (ServerSocket server = new ServerSocket(0)) {
			port = server.getLocalPort();
		}
		String result = NetworkTools.connect("127.0.0.1", Integer.toString(port));
		assertTrue(result.startsWith("Could not connect to 127.0.0.1:" + port), result);
		assertFalse(result.contains("\tat "), result);
	}

	@Test
	void resolveReportsAnUnknownHost() throws Exception {
		assertTrue(NetworkTools.resolve("no-such-host.invalid", "").startsWith("Unknown host"));
		assertTrue(NetworkTools.connect("no-such-host.invalid", "443").startsWith("Unknown host"));
	}

	@Test
	void connectReportsEveryAttempt() throws Exception {
		try (ServerSocket server = new ServerSocket(0)) {
			String result = NetworkTools.connect("127.0.0.1", Integer.toString(server.getLocalPort()));
			assertEquals(5, result.lines().filter(line -> line.contains("connected in")).count(), result);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"https", "70000", "-1", ""})
	void connectRejectsAnInvalidPort(String port) {
		assertTrue(NetworkTools.connect("127.0.0.1", port).startsWith("Invalid port"));
	}
}
