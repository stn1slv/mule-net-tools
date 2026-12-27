package com.github.stn1slv.nettools;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Runs the real curl against a local server and checks what the server received. */
class CurlRelayTest {

	private HttpServer server;
	private String url;
	private int requests;
	private String method;
	private Headers headers;
	private byte[] body;

	@BeforeEach
	void startServer() throws IOException {
		server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		server.createContext("/", exchange -> {
			requests++;
			method = exchange.getRequestMethod();
			headers = exchange.getRequestHeaders();
			body = exchange.getRequestBody().readAllBytes();
			byte[] reply = "hello".getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(200, reply.length);
			exchange.getResponseBody().write(reply);
			exchange.close();
		});
		server.createContext("/to-file", exchange -> {
			exchange.getResponseHeaders().add("Location", "file:///etc/passwd");
			exchange.sendResponseHeaders(302, -1);
			exchange.close();
		});
		server.start();
		url = "http://127.0.0.1:" + server.getAddress().getPort() + "/";
	}

	@AfterEach
	void stopServer() {
		server.stop(0);
	}

	private String send(String method, byte[] body, String contentType, String... headers) throws IOException {
		return CurlRelay.send(url, method, body, headers, false, "", "basic", contentType);
	}

	@ParameterizedTest
	@ValueSource(strings = {"GET", "POST", "PUT", "PATCH", "DELETE"})
	void sendsTheCallersMethodAndReturnsTheResponse(String verb) throws IOException {
		String response = send(verb, null, "");
		assertEquals(verb, method);
		assertTrue(response.startsWith("HTTP/1.1 200"), response);
		assertTrue(response.endsWith("hello"), response);
	}

	@Test
	void relaysTheBodyByteForByte() throws IOException {
		byte[] sent = new byte[200_000];
		for (int i = 0; i < sent.length; i++) {
			sent[i] = (byte) i;
		}
		send("POST", sent, "application/octet-stream");
		assertArrayEquals(sent, body);
		assertEquals("application/octet-stream", headers.getFirst("Content-Type"));
	}

	@Test
	void doesNotReadAFileNamedInTheBody() throws IOException {
		send("POST", "@/etc/passwd".getBytes(StandardCharsets.UTF_8), "text/plain");
		assertEquals("@/etc/passwd", new String(body, StandardCharsets.UTF_8));
	}

	@Test
	void anExplicitContentTypeWins() throws IOException {
		send("POST", new byte[] {1}, "application/json", "content-type: text/xml");
		assertEquals(List.of("text/xml"), headers.get("Content-Type"));
	}

	@Test
	void recognisesAnOverrideWithASpaceBeforeTheColon() throws Exception {
		List<String> command = CurlRelay.buildCommand(url, "POST", true, new String[] {"Content-Type : text/xml"},
				false, "", "", "application/json");
		assertFalse(command.contains("Content-Type: application/json"), command.toString());
	}

	@Test
	void sendsNoContentTypeWithoutABody() throws IOException {
		send("GET", null, "application/json");
		assertNull(headers.getFirst("Content-Type"));
	}

	@Test
	void sendsHeadersAndRestoresUtf8() throws IOException {
		String asReceived = new String("caf\u00e9".getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
		assertEquals("caf\u00e9", CurlRelay.reinterpretAsUtf8(asReceived));
		assertEquals("caf\u00e9", CurlRelay.reinterpretAsUtf8("caf\u00e9"));
		assertEquals("\u0416", CurlRelay.reinterpretAsUtf8("\u0416"));
		send("GET", null, "", "client-id: abc", "client-secret: xyz");
		assertEquals("abc", headers.getFirst("client-id"));
		assertEquals("xyz", headers.getFirst("client-secret"));
	}

	@Test
	void sendsCredentials() throws IOException {
		CurlRelay.send(url, "GET", null, null, null, "alice", "", "");
		assertEquals("Basic " + Base64.getEncoder().encodeToString("alice:".getBytes(StandardCharsets.UTF_8)),
				headers.getFirst("Authorization"));
		CurlRelay.send(url, "GET", null, null, null, "token", "Bearer", "");
		assertEquals("Bearer token", headers.getFirst("Authorization"));
	}

	@Test
	void refusesUnsafeInputWithoutCallingTheTarget() throws IOException {
		assertTrue(send("TRACE", null, "").startsWith("Unsupported HTTP method"));
		assertTrue(send("GET", null, "", "@/etc/passwd").startsWith("Header values starting with '@'"));
		assertTrue(send("GET", null, "", "a: b\r\nc: d").startsWith("Header values may not contain"));
		assertTrue(send("POST", new byte[] {1}, "a\nb").startsWith("Content type may not contain"));
		assertTrue(CurlRelay.send(url + "\n", "GET", null, null, null, "", "", "").startsWith("The target URL"));
		assertTrue(CurlRelay.send(url, "GET", null, null, null, "a\nb", "", "").startsWith("Credentials may not"));
		assertTrue(CurlRelay.send(url, "GET", null, null, null, "a:b", "ntlm", "").startsWith("Unsupported auth"));
		assertEquals(0, requests);
	}

	@Test
	void neverReadsWorkerFiles() throws IOException {
		String direct = CurlRelay.send("file:///etc/passwd", "GET", null, null, null, "", "", "");
		String redirected = CurlRelay.send(url + "to-file", "GET", null, null, null, "", "", "");
		assertFalse(direct.contains("root:"), direct);
		assertFalse(redirected.contains("root:"), redirected);
	}

	@Test
	void doesNotExpandUrlRanges() throws IOException {
		String response = CurlRelay.send(url + "[1-3]", "GET", null, null, null, "", "", "");
		// The server refuses the literal path, so count the responses in curl's output.
		assertEquals(1, response.lines().filter(line -> line.startsWith("HTTP/")).count(), response);
	}

	@Test
	void doesNotReadTheUrlAsAnOption() throws IOException {
		assertTrue(CurlRelay.send("--version", "GET", null, null, null, "", "", "").startsWith("curl: ("));
	}
}
