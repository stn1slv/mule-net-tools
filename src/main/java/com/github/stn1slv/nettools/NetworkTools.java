package com.github.stn1slv.nettools;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The diagnostics behind every endpoint except /curl, which is in {@link CurlRelay}.
 * Each method returns plain text for the caller to read.
 */
public final class NetworkTools {

	// A host name or an IPv4/IPv6 address. The first character may not be '-' or '+',
	// because ping, dig and traceroute would read such a value as an option (dig treats
	// '+' as a query option, and -f makes it read a local file). None of them reliably
	// accept '--' as an end-of-options marker, so the value is validated instead.
	// Keep in sync with the Host and DnsServer types in net-tools.raml, which apply the
	// same rule at the API boundary.
	private static final Pattern HOST_PATTERN = Pattern.compile("^[A-Za-z0-9:][A-Za-z0-9._:-]{0,252}$");

	private static final int CONNECT_ATTEMPTS = 5;
	private static final int CONNECT_TIMEOUT_MILLIS = 10_000;

	// Upper bound for a whole ciphers call. The per-process timeout alone does not
	// bound it: a host that answers each probe slowly, but within the timeout, would
	// still cost that much for every one of several hundred ciphers.
	private static final long CIPHER_TEST_BUDGET_SECONDS = 300;

	private NetworkTools() {
	}

	/** Sends four ICMP echo requests. */
	public static String ping(String host) throws IOException {
		return isValidHost(host) ? Command.run("ping", "-c", "4", host).describe() : invalidHost(host);
	}

	/** Traces the path to a host: one probe per hop, 3 seconds each, 18 hops at most. */
	public static String traceroute(String host) throws IOException {
		return isValidHost(host)
				? Command.run("traceroute", "-n", "-m", "18", "-q", "1", "-w", "3", host).describe()
				: invalidHost(host);
	}

	/** Resolves a name with the worker's own resolver, or with dnsServer when there is one. */
	public static String resolve(String host, String dnsServer) throws IOException {
		if (!isValidHost(host)) {
			return invalidHost(host);
		}
		if (dnsServer == null || dnsServer.isEmpty() || dnsServer.equals("default")) {
			try {
				return Arrays.stream(InetAddress.getAllByName(host))
						.map(InetAddress::getHostAddress)
						.collect(Collectors.joining("\n"));
			} catch (UnknownHostException e) {
				return unresolvedHost(host);
			}
		}
		if (!isValidHost(dnsServer)) {
			return "Invalid DNS server: " + dnsServer + ". Use a host name or an IP address.";
		}
		// -q marks the value as the query name. Without it dig reads a host such as
		// AXFR or ANY as a query type rather than a name.
		return Command.run("dig", "@" + dnsServer, "+short", "-q", host).describe();
	}

	/** Opens several TCP connections one after another and reports how long each one took. */
	public static String connect(String host, String port) {
		if (!isValidHost(host)) {
			return invalidHost(host);
		}
		InetSocketAddress target;
		try {
			target = new InetSocketAddress(host, Integer.parseInt(port));
		} catch (IllegalArgumentException e) {
			return "Invalid port: " + port + ". Use a number from 1 to 65535.";
		}
		if (target.isUnresolved()) {
			return unresolvedHost(host);
		}

		StringBuilder report = new StringBuilder();
		for (int attempt = 1; attempt <= CONNECT_ATTEMPTS; attempt++) {
			long start = System.nanoTime();
			try (Socket socket = new Socket()) {
				socket.connect(target, CONNECT_TIMEOUT_MILLIS);
				long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
				report.append("Attempt ").append(attempt).append(" of ").append(CONNECT_ATTEMPTS)
						.append(": connected in ").append(millis).append(" ms\n");
			} catch (SocketTimeoutException e) {
				return report + "Timeout while trying to connect to " + host + ":" + port;
			} catch (IOException e) {
				// The message is enough to diagnose a refused or unreachable port. A stack
				// trace would only expose the application's internals to the caller.
				return report + "Could not connect to " + host + ":" + port + ": " + e.getMessage();
			}
		}
		return report.toString();
	}

	/** Shows the TLS handshake with an endpoint and the certificate chain it presents. */
	public static String certificates(String host, String port) throws IOException {
		return isValidHost(host)
				? Command.run("openssl", "s_client", "-connect", hostPort(host, port), "-servername", host, "-showcerts")
						.describe()
				: invalidHost(host);
	}

	/** Tries a handshake with every cipher the local openssl knows, one at a time. */
	public static String ciphers(String host, String port) throws IOException {
		if (!isValidHost(host)) {
			return invalidHost(host);
		}
		// -v prints one cipher per line: its name, then the protocol version it belongs to.
		Command.Result list = Command.run("openssl", "ciphers", "-v", "ALL:!eNULL");
		if (list.timedOut()) {
			return "Could not list the available ciphers: openssl did not answer within "
					+ Command.TIMEOUT_SECONDS + " seconds.";
		}

		StringBuilder report = new StringBuilder("Ciphers accepted by " + hostPort(host, port) + ":\n\n");
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(CIPHER_TEST_BUDGET_SECONDS);
		for (String line : list.output().split("\n")) {
			String[] columns = line.trim().split("\\s+");
			if (columns.length < 2) {
				continue;
			}
			if (System.nanoTime() > deadline) {
				return report + "\nStopped: the test exceeded its " + CIPHER_TEST_BUDGET_SECONDS
						+ " second budget, so the remaining ciphers were not tested.\n";
			}
			String cipher = columns[0];
			Command.Result probe = probeCipher(host, port, cipher, columns[1].equals("TLSv1.3"));
			if (probe.timedOut()) {
				// The timeout bounds each probe, not the call. A host that drops packets would
				// otherwise cost a full timeout for every one of several hundred ciphers.
				return report + "\nStopped: the connection to " + host + ":" + port
						+ " timed out, so the remaining ciphers were not tested.\n";
			}
			// openssl reports the cipher it agreed on, or "(NONE)" after a failed handshake.
			boolean accepted = probe.output().lines().anyMatch(l -> l.endsWith("Cipher is " + cipher));
			report.append(cipher).append(accepted ? ": YES\n" : ": NO\n");
		}
		return report.toString();
	}

	// TLS 1.3 ciphers have their own option, and -cipher does not limit them. Without
	// -no_tls1_3 a TLS 1.3 server would accept every probe with one of those instead.
	private static Command.Result probeCipher(String host, String port, String cipher, boolean tls13)
			throws IOException {
		return tls13
				? Command.run("openssl", "s_client", "-connect", hostPort(host, port), "-servername", host,
						"-tls1_3", "-ciphersuites", cipher)
				: Command.run("openssl", "s_client", "-connect", hostPort(host, port), "-servername", host,
						"-no_tls1_3", "-cipher", cipher);
	}

	// openssl reads an IPv6 address as host and port only when it is in brackets:
	// "::1:443" is ambiguous, "[::1]:443" is not.
	static String hostPort(String host, String port) {
		return host.indexOf(':') >= 0 ? "[" + host + "]:" + port : host + ":" + port;
	}

	static boolean isValidHost(String host) {
		return host != null && HOST_PATTERN.matcher(host).matches();
	}

	private static String invalidHost(String host) {
		return "Invalid host: " + host + ". Use a host name or an IP address.";
	}

	private static String unresolvedHost(String host) {
		return "Unknown host: " + host + ". The name did not resolve to an address.";
	}
}
