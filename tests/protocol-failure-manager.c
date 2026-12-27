/*
 * Process Spawn Manager
 *
 * Copyright (C) 2026 secunet Security Networks AG
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version.
 */

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void fail(const char *operation)
{
	perror(operation);
	exit(1);
}

static void read_exact(int fd, unsigned char *data, size_t length)
{
	while (length > 0) {
		ssize_t count = read(fd, data, length);

		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0)
			fail("read request");
		data += count;
		length -= (size_t)count;
	}
}

static void write_exact(int fd, const unsigned char *data, size_t length)
{
	while (length > 0) {
		ssize_t count = write(fd, data, length);

		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0)
			fail("write result");
		data += count;
		length -= (size_t)count;
	}
}

static uint32_t decode_u32(const unsigned char *data)
{
	return (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16
		| (uint32_t)data[2] << 8 | data[3];
}

/* Require live logging, then delay the finite reply beyond the old budget. */
static void report_slow_reap(void)
{
	const char *ack = getenv("SPAWN_TEST_LOG_ACK");
	const struct timespec pause = { 0, 50 * 1000 * 1000 };
	struct timespec reply_delay = { 6, 0 };

	if (ack == NULL)
		exit(5);
	fputs("Spawn Manager reap_group waiting elapsed_ms=1000\n", stderr);
	for (int line = 1; line <= 24; ++line)
		fprintf(stderr,
			"reap detail %d more diagnostic output\n", line);
	fputs("reap fixture ready\n", stderr);
	for (int attempt = 0; access(ack, F_OK) < 0; ++attempt) {
		if (attempt == 100)
			exit(6);
		(void)nanosleep(&pause, NULL);
	}
	fputs("Spawn Manager reap_group complete elapsed_ms=6000\n", stderr);
	if (close(STDOUT_FILENO) < 0 || close(STDERR_FILENO) < 0)
		exit(7);
	/* The request timeout plus the former five-second allowance expires. */
	while (nanosleep(&reply_delay, &reply_delay) < 0)
		if (errno != EINTR)
			fail("delay finite reply");
}

/* Serve one synthetic result or a controlled transport failure. */
int main(int argc, char *argv[])
{
	/*
	 * Independent complete V2 result frames: 12-byte big-endian header,
	 * followed by the result kind and its payload. The environment selects
	 * the supervision stage, a successful slow reap, or a manager exit
	 * without a complete reply.
	 */
	static const unsigned char protocol_failure_result[] = {
		'S', 'P', 'W', 'N', 0, 2, 0, 3, 0, 0, 0, 9,
		5, 0, 0, 0, 4, 's', 't', 'o', 'p'
	};
	static const unsigned char exited_result[] = {
		'S', 'P', 'W', 'N', 0, 2, 0, 3, 0, 0, 0, 5,
		0, 0, 0, 0, 0
	};
	unsigned char supervision_failure_result[] = {
		'S', 'P', 'W', 'N', 0, 2, 0, 3, 0, 0, 0, 22,
		3, 0, 17, 0, 0, 0, 5, 0, 0, 0, 11,
		'c', 'o', 'n', 't', 'a', 'i', 'n', 'm', 'e', 'n', 't'
	};
	unsigned char header[12];
	unsigned char *payload;
	const unsigned char *result = protocol_failure_result;
	const char *stage_text = getenv("SPAWN_TEST_SUPERVISION_STAGE");
	const int slow_reap = stage_text != NULL
		&& strcmp(stage_text, "slow-reap") == 0;
	size_t result_length = sizeof(protocol_failure_result);
	struct sockaddr_un address = { .sun_family = AF_UNIX };
	uint32_t payload_length;
	int listener;
	int connection;

	if (argc != 3)
		return 2;
	if (stage_text != NULL && strcmp(stage_text, "fail-stop") == 0) {
		result_length = 0;
	} else if (slow_reap) {
		result = exited_result;
		result_length = sizeof(exited_result);
	} else if (stage_text != NULL) {
		char *end;
		long stage;

		errno = 0;
		stage = strtol(stage_text, &end, 10);
		if (errno != 0 || end == stage_text || *end != '\0'
		    || stage < 0 || stage > 17)
			return 4;
		supervision_failure_result[13] = (unsigned char)(stage >> 8);
		supervision_failure_result[14] = (unsigned char)stage;
		result = supervision_failure_result;
		result_length = sizeof(supervision_failure_result);
	}
	if (strlen(argv[2]) >= sizeof(address.sun_path))
		return 3;
	strcpy(address.sun_path, argv[2]);

	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0)
		fail("socket");
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0)
		fail("bind");
	if (listen(listener, 1) < 0)
		fail("listen");
	connection = accept(listener, NULL, NULL);
	if (connection < 0)
		fail("accept");

	read_exact(connection, header, sizeof(header));
	payload_length = decode_u32(header + 8);
	payload = malloc(payload_length == 0 ? 1 : payload_length);
	if (payload == NULL)
		fail("malloc");
	read_exact(connection, payload, payload_length);
	free(payload);

	if (result_length == 0) {
		/* Stop live diagnostic reads by starting a frame before logging. */
		write_exact(connection, exited_result, 1);
		fprintf(stderr,
			"Spawn Manager fail-stop point=reap_group errno=%d exit_status=125\n",
			ETIMEDOUT);
		return 125;
	}
	if (slow_reap)
		report_slow_reap();

	write_exact(connection, result, result_length);
	if (close(connection) < 0 || close(listener) < 0)
		fail("close");
	return 0;
}
