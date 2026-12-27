package com.github.stn1slv.nettools;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class CommandTest {

	@Test
	void returnsBothOutputStreams() throws Exception {
		Command.Result result = Command.run("sh", "-c", "echo out; echo err >&2");
		assertEquals("out\nerr\n", result.output());
		assertFalse(result.timedOut());
	}

	@Test
	void stopsACommandAndItsChildrenAfterTheTimeout() throws Exception {
		long start = System.nanoTime();
		Command.Result result = Command.run(List.of("sh", "-c", "echo started; sleep 30; echo done"), new byte[0], 1);
		assertTrue(System.nanoTime() - start < 10_000_000_000L);
		assertTrue(result.timedOut());
		assertEquals("started\n", result.output());
		assertTrue(result.describe().contains("[Command stopped after"));
	}
}
