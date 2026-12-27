package com.github.stn1slv.nettools;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Runs a command-line tool on the worker and collects what it prints. */
final class Command {

	// Upper bound for any single command. openssl s_client against a host that drops
	// packets otherwise waits for the operating system TCP timeout, holding a worker thread.
	static final long TIMEOUT_SECONDS = 60;

	// The openssl client waits for input after the handshake. A line break followed by the
	// end of the input makes it finish.
	private static final byte[] LINE_BREAK = {'\n'};

	/** What a command printed, and whether it was stopped before it finished. */
	record Result(String output, boolean timedOut) {

		// Partial or empty output must not be mistaken for a complete result.
		String describe() {
			return timedOut
					? output + "\n[Command stopped after " + TIMEOUT_SECONDS
							+ " seconds; the output above may be incomplete.]\n"
					: output;
		}
	}

	private Command() {
	}

	static Result run(String... command) throws IOException {
		return run(List.of(command), LINE_BREAK, TIMEOUT_SECONDS);
	}

	static Result run(List<String> command, byte[] input) throws IOException {
		return run(command, input == null ? LINE_BREAK : input, TIMEOUT_SECONDS);
	}

	static Result run(List<String> command, byte[] input, long timeoutSeconds) throws IOException {
		// One stream for both kinds of output. Reading them separately deadlocks whenever a
		// command fills the error pipe while we are still draining the other one.
		Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
		AtomicBoolean timedOut = new AtomicBoolean();
		// Killing the process closes its output pipe, which ends the blocking read below.
		// On a normal exit the timeout is cancelled and nothing happens.
		process.onExit().orTimeout(timeoutSeconds, TimeUnit.SECONDS).exceptionally(t -> {
			// A process that exited right at the limit completed normally.
			if (process.isAlive()) {
				timedOut.set(true);
				// Children first: once the parent is gone they can no longer be found,
				// and one that inherited the output pipe would keep the read blocked.
				process.descendants().forEach(ProcessHandle::destroyForcibly);
				process.destroyForcibly();
			}
			return process;
		});
		try {
			feed(process, input);
			// Explicit UTF-8: the platform default on a worker with no LANG set can be
			// US-ASCII, which would mangle non-ASCII responses.
			String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
			return new Result(output, timedOut.get());
		} finally {
			reap(process);
		}
	}

	// Raw bytes, not a Writer: a payload in another charset, or one that is not text at all,
	// must reach the command unchanged.
	private static void feed(Process process, byte[] input) {
		try (OutputStream stdin = process.getOutputStream()) {
			stdin.write(input);
		} catch (IOException e) {
			// A short-lived command can exit before it reads its input, which closes the
			// pipe. Its output is what we are after, so this is not an error.
		}
	}

	// Without this the worker accumulates defunct processes and file descriptors, which
	// matters most for the cipher test: it starts one openssl per cipher.
	private static void reap(Process process) {
		try {
			process.waitFor();
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		} finally {
			process.destroy();
		}
	}
}
