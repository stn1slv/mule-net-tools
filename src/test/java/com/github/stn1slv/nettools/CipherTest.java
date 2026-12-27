package com.github.stn1slv.nettools;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;

/** Runs the real openssl against a local TLS server that accepts exactly one cipher. */
class CipherTest {

	private static final char[] PASSWORD = "net-tools".toCharArray();

	@Test
	void reportsOnlyTheTls12CipherThatTheServerAccepts() throws Exception {
		assertAccepted("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
	}

	@Test
	void reportsOnlyTheTls13CipherThatTheServerAccepts() throws Exception {
		// openssl offers its TLS 1.3 ciphers next to the one under test unless told not to. The
		// handshake then succeeds with another cipher, which must not count as a YES.
		assertAccepted("TLS_AES_128_GCM_SHA256", "TLSv1.3", "TLS_AES_128_GCM_SHA256");
	}

	private static void assertAccepted(String expected, String protocol, String suite) throws Exception {
		try (SSLServerSocket server = listen(protocol, suite)) {
			String report = NetworkTools.ciphers("127.0.0.1", Integer.toString(server.getLocalPort()));
			assertEquals(List.of(expected + ": YES"), report.lines().filter(line -> line.endsWith(": YES")).toList());
			assertTrue(report.lines().filter(line -> line.endsWith(": NO")).count() > 1, report);
		}
	}

	private static SSLServerSocket listen(String protocol, String suite) throws Exception {
		KeyStore store = KeyStore.getInstance("PKCS12");
		try (InputStream file = CipherTest.class.getResourceAsStream("/server.p12")) {
			store.load(file, PASSWORD);
		}
		KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
		keys.init(store, PASSWORD);
		SSLContext context = SSLContext.getInstance("TLS");
		context.init(keys.getKeyManagers(), null, null);

		SSLServerSocket server = (SSLServerSocket) context.getServerSocketFactory()
				.createServerSocket(0, 50, InetAddress.getLoopbackAddress());
		server.setEnabledProtocols(new String[] {protocol});
		server.setEnabledCipherSuites(new String[] {suite});
		Thread thread = new Thread(() -> serve(server));
		thread.setDaemon(true);
		thread.start();
		return server;
	}

	private static void serve(SSLServerSocket server) {
		while (!server.isClosed()) {
			try (SSLSocket client = (SSLSocket) server.accept()) {
				client.setSoTimeout(5_000);
				client.startHandshake();
				client.getInputStream().read();
			} catch (IOException e) {
				// A refused handshake, or the test has closed the server.
			}
		}
	}
}
