package com.github.stn1slv.nettools;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Relays an HTTP request to a target with the worker's curl. The caller chooses most of the
 * command line, so read "Security invariants" in AGENTS.md before you change an option here.
 */
public final class CurlRelay {

	private static final List<String> ALLOWED_METHODS = List.of("GET", "POST", "PUT", "PATCH", "DELETE");

	// Options that every request gets.
	private static final List<String> BASE_COMMAND = List.of("curl",
			// Show the response headers and follow redirects.
			"--include", "--location",
			// Silence the progress meter, which curl writes to stderr whenever stdout is
			// not a terminal, but keep the error messages.
			"-sS",
			// Disable URL globbing. Without it a url such as http://10.0.0.[1-254]/
			// expands into one request per address, and --max-time bounds each transfer rather
			// than the whole invocation, so a single call could pin this thread for hours.
			"-g",
			// 10 MiB. The whole body is buffered into a String and copied again on the way
			// out, so a large or hostile target could otherwise exhaust worker memory.
			"--max-filesize", "10485760",
			"--connect-timeout", "10",
			"--max-time", "30",
			// Restrict curl to http and https, so 'file://' cannot read worker files.
			"--proto", "=http,https",
			"--proto-redir", "=http,https");

	private CurlRelay() {
	}

	/** Reports the worker's curl build: version, TLS backend and supported protocols. */
	public static String version() throws IOException {
		return Command.run("curl", "--version").describe();
	}

	/**
	 * Sends one request and returns the response headers and body, or a message that says why
	 * the request was refused.
	 *
	 * The body is byte[] rather than String on purpose. A String forces a decode and a
	 * re-encode, so a payload that is not valid UTF-8, or is not text at all, would not reach
	 * the target as it arrived.
	 */
	public static String send(String url, String method, byte[] body, String[] headers, Boolean insecure,
			String credentials, String authType, String contentType) throws IOException {
		try {
			boolean hasBody = body != null && body.length > 0;
			List<String> command = buildCommand(url, method, hasBody, headers, insecure, credentials, authType,
					contentType);
			return Command.run(command, hasBody ? body : null).describe();
		} catch (RefusedException e) {
			return e.getMessage();
		}
	}

	static List<String> buildCommand(String url, String method, boolean hasBody, String[] headers, Boolean insecure,
			String credentials, String authType, String contentType) throws RefusedException {
		// Everything here arrives from an HTTP header, which is decoded as ISO-8859-1 by
		// convention. Reinterpret as UTF-8 before anything else, so the validation and the
		// override matching below all see the value the caller actually meant.
		String target = reinterpretAsUtf8(url);
		// A newline in a URL has historically been a request-splitting vector. The HTTP
		// connector should already make this unreachable, since a header value cannot carry a
		// line break; this is defence in depth on a public static method.
		rejectLineBreaks(target, "The target URL");

		List<String> command = new ArrayList<>(BASE_COMMAND);
		if (Boolean.TRUE.equals(insecure)) {
			command.add("--insecure");
		}
		command.addAll(List.of("-X", verb(method)));
		command.addAll(authentication(reinterpretAsUtf8(credentials), authType));

		boolean typeOverridden = false;
		for (String raw : headers == null ? new String[0] : headers) {
			String header = reinterpretAsUtf8(raw);
			if (isBlank(header)) {
				continue;
			}
			// curl writes -H values into the request verbatim, so a line break lets the caller
			// add headers of its own, or write a whole second request line, which would
			// sidestep the method allowlist entirely.
			rejectLineBreaks(header, "Header values");
			if (header.trim().startsWith("@")) {
				// curl reads a local file when a header starts with '@' and sends every
				// line of it as a header to the target, which would leak worker files.
				throw new RefusedException("Header values starting with '@' are not allowed: " + header);
			}
			command.addAll(List.of("-H", header));
			typeOverridden |= isContentType(header);
		}

		if (hasBody) {
			// curl labels a --data-binary body 'application/x-www-form-urlencoded' unless told
			// otherwise, which is wrong for nearly everything this tool relays, so reuse the
			// type the caller declared. An explicit Content-Type among the target headers
			// always wins, which is why this runs after the loop above.
			String type = reinterpretAsUtf8(contentType);
			if (!typeOverridden && !isBlank(type)) {
				rejectLineBreaks(type, "Content type");
				command.addAll(List.of("-H", "Content-Type: " + type.trim()));
			}
			// '@-' reads the body from stdin. That keeps it clear of the operating system
			// argument limit, which on Linux caps a single argument at 128KB, and keeps the
			// payload out of the process list where any local process could read it.
			command.addAll(List.of("--data-binary", "@-"));
		}

		// '--' ends the options, so a url starting with '-' is never read as a curl flag.
		command.addAll(List.of("--", target == null ? "" : target));
		return command;
	}

	private static String verb(String method) throws RefusedException {
		String verb = isBlank(method) ? "GET" : method.trim().toUpperCase(Locale.ROOT);
		if (!ALLOWED_METHODS.contains(verb)) {
			throw new RefusedException("Unsupported HTTP method: " + method + ". Allowed methods: "
					+ String.join(", ", ALLOWED_METHODS));
		}
		return verb;
	}

	// Deliberately limited to what modern APIs use. Both are also expressible as a plain
	// Authorization header; this parameter exists so credentials have one obvious home and
	// so basic does not require hand-rolling base64. The challenge-response schemes curl also
	// supports (digest, ntlm, negotiate) were considered and dropped: they target legacy
	// on-prem stacks rather than APIs.
	private static List<String> authentication(String credentials, String authType) throws RefusedException {
		if (isBlank(credentials)) {
			return List.of();
		}
		rejectLineBreaks(credentials, "Credentials");
		return switch (isBlank(authType) ? "basic" : authType.trim().toLowerCase(Locale.ROOT)) {
			// curl prompts for a password when the value carries no colon, and stdin here
			// is a pipe rather than a terminal, so an omitted password would hang or eat
			// the request body. A trailing colon means "empty password" and keeps it going.
			case "basic" -> List.of("--basic", "-u", credentials.indexOf(':') >= 0 ? credentials : credentials + ":");
			// For bearer the credential is the token itself, not user:password.
			case "bearer" -> List.of("--oauth2-bearer", credentials.trim());
			default -> throw new RefusedException(
					"Unsupported authentication type: " + authType + ". Allowed types: basic, bearer");
		};
	}

	// Compares the name before the first colon rather than matching a "content-type:"
	// prefix, so that "Content-Type : application/xml", with a space before the colon, is
	// still recognised as an override. Otherwise the target would see two types.
	private static boolean isContentType(String header) {
		int colon = header.indexOf(':');
		return colon >= 0 && header.substring(0, colon).trim().equalsIgnoreCase("content-type");
	}

	// The value is deliberately not echoed back.
	private static void rejectLineBreaks(String value, String what) throws RefusedException {
		if (value != null && (value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0)) {
			throw new RefusedException(what + " may not contain carriage returns or line feeds.");
		}
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	/**
	 * Reinterprets a header value that arrived decoded as ISO-8859-1 but was actually
	 * sent as UTF-8.
	 *
	 * HTTP header values carry no charset, and the convention inherited from RFC 2616
	 * is to decode them as ISO-8859-1, which maps every byte to the character of the
	 * same value. That round trip is lossless, so the original bytes can be recovered
	 * with getBytes(ISO_8859_1) and decoded again as UTF-8. Callers overwhelmingly send
	 * UTF-8, so that is the assumption here.
	 *
	 * Applied conservatively, because guessing wrong would corrupt a value rather than
	 * merely fail to improve it:
	 *   - a pure ASCII value is returned untouched, which is the overwhelming majority;
	 *   - a value already containing characters above U+00FF cannot have come from a
	 *     byte-per-character decode, so it is left alone;
	 *   - decoding is strict, and a byte sequence that is not valid UTF-8 is left as it
	 *     arrived rather than being replaced with U+FFFD. A genuinely ISO-8859-1 value
	 *     therefore survives unchanged.
	 */
	static String reinterpretAsUtf8(String value) {
		if (value == null || value.chars().allMatch(c -> c <= 0x7F) || value.chars().anyMatch(c -> c > 0xFF)) {
			return value;
		}
		try {
			return StandardCharsets.UTF_8.newDecoder()
					.onMalformedInput(CodingErrorAction.REPORT)
					.onUnmappableCharacter(CodingErrorAction.REPORT)
					.decode(ByteBuffer.wrap(value.getBytes(StandardCharsets.ISO_8859_1)))
					.toString();
		} catch (CharacterCodingException e) {
			return value;
		}
	}

	/** The request was refused before curl started. The message is returned to the caller. */
	static final class RefusedException extends Exception {
		private static final long serialVersionUID = 1L;

		RefusedException(String message) {
			super(message);
		}
	}
}
