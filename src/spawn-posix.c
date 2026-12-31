/*
 * Process Spawn Manager
 *
 * Copyright (C) 2026 secunet Security Networks AG
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 *
 * As a special exception, if other files instantiate generics from this unit,
 * or you link this unit with other files to produce an executable, this unit
 * does not by itself cause the resulting executable to be covered by the GNU
 * General Public License. This exception does not invalidate any other reason
 * why the executable might be covered by the GNU Public License.
 */

#define _GNU_SOURCE

#include "spawn-posix.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ERROR_FD 3
/* Exit the manager rather than resume after losing containment ownership. */
#define CONTAINMENT_FAILURE_EXIT 125
#define DESCRIPTOR_CEILING_UNINITIALIZED -2
#define POLL_SLICE_MS 10
#define ADOPTED_REAP_INTERVAL_MS 100
#define TERMINATION_GRACE_MS 100
#define REAP_WARNING_MS 1000
#define REAP_LIMIT_MS 600000
#define REAP_LOG_PROCESSES 8
#define SHUTDOWN_REAP_WAIT_MS 1000
/* Linux pidfd_send_signal group selector, available since Linux 6.9. */
#define PIDFD_PROCESS_GROUP_FLAG (1U << 2)

/*
 * ERROR_FD is the sole descriptor intentionally kept across child setup. The
 * close sweep starts at four, then FD_CLOEXEC closes this error channel only
 * after execve has successfully replaced the child image.
 */

extern char **environ;

/*
 * The manager executes one request at a time, but GNAT dispatches attached
 * signals from separate interrupt-server tasks. This lock serializes those
 * tasks with fork publication and the exact leader-reap transition. The child
 * inherits a locked mutex across fork but never touches it before exec or exit.
 * A server task has maximum interrupt priority, so it must sleep on a mutex
 * instead of spinning while the request executor completes a transition.
 */
static pthread_mutex_t group_state_lock = PTHREAD_MUTEX_INITIALIZER;
/* Serialize temporary stderr flag changes between manager threads. */
static pthread_mutex_t diagnostic_lock = PTHREAD_MUTEX_INITIALIZER;
static pid_t active_group;
static int shutdown_requested;
/*
 * Protected by group_state_lock. Zero means no SIGTERM was sent, a positive
 * value is the shared monotonic deadline, and -1 means no escalation remains.
 * On kernels with group pidfd signaling, cancellation can safely reap the
 * leader during grace. The executor keeps the descriptor until group cleanup.
 */
static int64_t group_kill_deadline;
static int group_pidfd = -1;
/* Protected by group_state_lock. The shutdown hook started termination. */
static int request_cancelled;
/*
 * Protected by group_state_lock. Unlike the process-group identity this stays
 * set after leader retirement until descendant reaping has also completed.
 * The interrupt task waits on this acknowledgement, never on a reusable PGID.
 */
static int request_in_progress;

/*
 * The manager opens every persistent descriptor before its request loop.
 * Cache one descriptor ceiling for the close_range fallback, using procfs when
 * available and the process limit otherwise. The first snapshot includes the
 * private error pipe. The single-request manager opens no new persistent
 * descriptors later, and subsequent pipes reuse the released descriptor slots.
 */
static int descriptor_ceiling = DESCRIPTOR_CEILING_UNINITIALIZED;

/*
 * Subreaper mode makes orphaned in-group descendants waitable by this manager,
 * so termination can reap the complete request group instead of only its
 * leader. It is process-wide and therefore enabled once in this single-
 * request executor.
 */
static int subreaper_enabled;

/* The manager owns child waits and therefore normalizes SIGCHLD once. */
static int sigchld_normalized;

struct child_error {
	int stage;
	int error_number;
};

/* Use the manager thread's signal mask and report failures through errno. */
static int set_manager_signal_mask(
	int how,
	const sigset_t *mask,
	sigset_t *old_mask);

/* Write one bounded diagnostic without blocking on the manager stderr pipe. */
static void write_diagnostic(const char *message, size_t length)
{
	sigset_t blocked;
	sigset_t original;
	sigset_t pending;
	int saved_errno = errno;
	int flags;

	if (pthread_mutex_trylock(&diagnostic_lock) != 0)
		return;

	/* A closed pipe must not terminate a manager that can still recover. */
	if (sigemptyset(&blocked) == 0 && sigaddset(&blocked, SIGPIPE) == 0
	    && set_manager_signal_mask(SIG_BLOCK, &blocked, &original) == 0) {
		flags = fcntl(STDERR_FILENO, F_GETFL);
		if (flags >= 0 && sigpending(&pending) == 0
		    && ((flags & O_NONBLOCK) || fcntl(STDERR_FILENO, F_SETFL,
			flags | O_NONBLOCK) == 0)) {
			if (write(STDERR_FILENO, message, length) < 0
			    && errno == EPIPE
			    && sigismember(&pending, SIGPIPE) == 0) {
				struct timespec immediate = { 0, 0 };

				(void)sigtimedwait(&blocked, NULL, &immediate);
			}
			if (!(flags & O_NONBLOCK))
				(void)fcntl(STDERR_FILENO, F_SETFL, flags);
		}
		(void)set_manager_signal_mask(SIG_SETMASK, &original, NULL);
	}
	(void)pthread_mutex_unlock(&diagnostic_lock);
	errno = saved_errno;
}

/* Preserve the failing operation and errno before terminating the manager. */
static void log_fail_stop(const char *point, int error_number)
{
	char message[192];
	int length = snprintf(message, sizeof(message),
		"Spawn Manager fail-stop point=%s errno=%d exit_status=%d\n",
		point, error_number, CONTAINMENT_FAILURE_EXIT);

	if (length > 0 && (size_t)length < sizeof(message))
		write_diagnostic(message, (size_t)length);
}

/* Report the original error without making cleanup depend on log delivery. */
static _Noreturn void fail_stop(const char *point, int error_number)
{
	log_fail_stop(point, error_number);
	_exit(CONTAINMENT_FAILURE_EXIT);
}

/* Acquire the small cross-task process-group ownership lock. */
static void lock_group_state(void)
{
	int error = pthread_mutex_lock(&group_state_lock);

	if (error != 0)
		fail_stop("lock_group_state", error);
}

/* Release the process-group ownership lock after publishing a full state. */
static void unlock_group_state(void)
{
	int error = pthread_mutex_unlock(&group_state_lock);

	if (error != 0)
		fail_stop("unlock_group_state", error);
}

/* Initialize the complete result record for one terminal outcome. */
static void set_result(
	struct spawn_posix_result *result,
	int kind,
	int exit_status,
	int signal_number,
	int failure_stage,
	int error_number)
{
	result->kind = kind;
	result->exit_status = exit_status;
	result->signal_number = signal_number;
	result->failure_stage = failure_stage;
	result->error_number = error_number;
}

/* Return CLOCK_MONOTONIC in milliseconds, or -1 when it cannot be read. */
static int64_t monotonic_milliseconds(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
		return -1;
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Return the highest descriptor permitted by the process soft limit. */
static int limit_descriptor_ceiling(void)
{
	struct rlimit limit;
	rlim_t count;

	if (getrlimit(RLIMIT_NOFILE, &limit) < 0)
		return -1;
	count = limit.rlim_cur;
	if (count == RLIM_INFINITY || count > (rlim_t)INT_MAX) {
		long open_max = sysconf(_SC_OPEN_MAX);

		if (open_max < 0 || open_max > INT_MAX)
			return -1;
		count = (rlim_t)open_max;
	}
	return count > 0 ? (int)(count - 1) : ERROR_FD;
}

/*
 * Convert an absolute monotonic deadline to a poll timeout. A negative
 * deadline remains unlimited, zero means expired, and large values are capped
 * at the interface maximum accepted by poll(2).
 */
static int remaining_milliseconds(int64_t deadline)
{
	int64_t now;
	int64_t remaining;

	if (deadline < 0)
		return -1;
	now = monotonic_milliseconds();
	if (now < 0 || now >= deadline)
		return 0;
	remaining = deadline - now;
	return remaining > INT_MAX ? INT_MAX : (int)remaining;
}

/*
 * Snapshot the finite descriptor range in the parent. This keeps the
 * post-fork fallback used when close_range(2) is unavailable free of directory
 * access and allocation. Use the process descriptor limit when procfs is not
 * mounted.
 */
static int highest_open_descriptor(void)
{
	DIR *directory = opendir("/proc/self/fd");
	struct dirent *item;
	int highest = ERROR_FD;
	int scan_fd;
	int scan_error;

	if (directory == NULL)
		return limit_descriptor_ceiling();
	scan_fd = dirfd(directory);
	for (;;) {
		char *end;
		long value;

		/* readdir leaves errno unchanged at EOF, so clear it per read. */
		errno = 0;
		item = readdir(directory);
		if (item == NULL) {
			scan_error = errno;
			break;
		}
		errno = 0;
		value = strtol(item->d_name, &end, 10);
		if (errno == 0 && *end == '\0' && value >= 0 && value <= INT_MAX
		    && value != scan_fd && value > highest)
			highest = (int)value;
	}
	if (closedir(directory) < 0 || scan_error != 0)
		return limit_descriptor_ceiling();
	return highest;
}

/*
 * Report one pre-exec failure without allocation or stdio. fd is a
 * nonblocking error-pipe endpoint and the fixed record is below PIPE_BUF, so
 * the write is atomic whenever it succeeds.
 */
static void report_child_error_to(int fd, int stage, int error_number)
{
	struct child_error error = { stage, error_number };
	ssize_t written;

	do {
		written = write(fd, &error, sizeof(error));
	} while (written < 0 && errno == EINTR);
	_exit(127);
}

/* Report the current errno after the error pipe has been installed at fd 3. */
static void report_child_error(int stage)
{
	report_child_error_to(ERROR_FD, stage, errno);
}

/*
 * Install source as target. When both names already identify the same
 * descriptor, clear FD_CLOEXEC instead of calling dup2(2).
 */
static int duplicate_to(int source, int target)
{
	if (source != target)
		return dup2(source, target);
	return fcntl(source, F_SETFD, 0);
}

/* Open one supported output mode without following the final path symlink. */
static int open_output_file(int mode, const char *path)
{
	if (mode == SPAWN_POSIX_TRUNCATE_FILE)
		return open(path,
			O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
			0666);
	errno = EINVAL;
	return -1;
}

/* Install an empty-mask default disposition for one process-wide signal. */
static int set_default_signal_disposition(int signal_number)
{
	struct sigaction action = { 0 };

	action.sa_handler = SIG_DFL;
	if (sigemptyset(&action.sa_mask) < 0)
		return -1;
	return sigaction(signal_number, &action, NULL);
}

/* Change the executing manager thread's mask and preserve errno semantics. */
static int set_manager_signal_mask(
	int how,
	const sigset_t *mask,
	sigset_t *old_mask)
{
	int error = pthread_sigmask(how, mask, old_mask);

	if (error == 0)
		return 0;
	errno = error;
	return -1;
}

/* Give the forked child a blocked mask until it installs safe dispositions. */
static int block_child_signals(sigset_t *original_mask)
{
	sigset_t mask;

	if (sigemptyset(&mask) < 0
	    || sigaddset(&mask, SIGINT) < 0
	    || sigaddset(&mask, SIGTERM) < 0)
		return -1;
	return set_manager_signal_mask(SIG_BLOCK, &mask, original_mask);
}

/*
 * Replace the manager's caught dispositions before the child joins its group.
 */
static void reset_signal_handlers(void)
{
	if (set_default_signal_disposition(SIGINT) < 0
	    || set_default_signal_disposition(SIGTERM) < 0)
		report_child_error(SPAWN_POSIX_RESET_SIGNALS);
}

/* Clear the inherited signal mask after default dispositions are installed. */
static void reset_signal_mask(void)
{
	sigset_t mask;

	if (sigemptyset(&mask) < 0
	    || sigprocmask(SIG_SETMASK, &mask, NULL) < 0)
		report_child_error(SPAWN_POSIX_RESET_SIGNALS);
}

/*
 * Close every descriptor above the dedicated error channel. Prefer the kernel
 * range operation and fall back to a parent-prepared finite descriptor bound;
 * without either mechanism, report a precise pre-exec failure.
 */
static void close_child_descriptors(int highest_descriptor)
{
#ifdef SYS_close_range
	if (syscall(SYS_close_range, 4U, ~0U, 0U) == 0)
		return;
	if (errno != ENOSYS && errno != EINVAL && errno != EPERM)
		report_child_error(SPAWN_POSIX_CLOSE_DESCRIPTORS);
#endif
	if (highest_descriptor < ERROR_FD) {
		errno = ENOSYS;
		report_child_error(SPAWN_POSIX_CLOSE_DESCRIPTORS);
	}
	if (highest_descriptor == ERROR_FD)
		return;
	for (int fd = ERROR_FD + 1; fd <= highest_descriptor; ++fd)
		(void)close(fd);
}

/*
 * Release the terminal of the manager. The request runs in a background
 * process group, where the kernel stops a program that reads a password from
 * /dev/tty or changes the terminal, and nothing would ever continue it.
 * If /dev/tty cannot be opened, the request cannot open it either and gets an
 * error at once. TIOCNOTTY fails only after the terminal has gone. Neither
 * case may fail the request. The child is not a session leader, so TIOCNOTTY
 * affects only the child and the descendants it subsequently creates.
 */
static void release_terminal(void)
{
	int terminal;

	do {
		terminal = open("/dev/tty",
			O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	} while (terminal < 0 && errno == EINTR);
	if (terminal < 0)
		return;
	(void)ioctl(terminal, TIOCNOTTY);
	(void)close(terminal);
}

/*
 * This is the complete post-fork child path. argv, envp, paths and the
 * descriptor bound were prepared by the parent. The child performs only
 * bounded memory operations and direct OS setup; it neither allocates nor
 * enters the Ada runtime.
 */
static void child_exec(
	pid_t expected_parent,
	int error_read_fd,
	int error_write_fd,
	const char *executable,
	char *const argv[],
	int inherit_environment,
	char *const envp[],
	const char *directory,
	int stdout_mode,
	const char *stdout_path,
	int stderr_mode,
	const char *stderr_path,
	int highest_descriptor)
{
	int null_fd;
	int output_fd;

	/* Normalize the private pre-exec error channel to the fixed descriptor. */
	(void)close(error_read_fd);
	if (error_write_fd != ERROR_FD) {
		if (dup2(error_write_fd, ERROR_FD) < 0) {
			int saved_errno = errno;

			/*
			 * ERROR_FD still belongs to the inherited manager state. Report
			 * through the known pipe endpoint instead of writing to fd 3.
			 */
			report_child_error_to(error_write_fd,
				SPAWN_POSIX_CREATE_ERROR_PIPE, saved_errno);
		}
		(void)close(error_write_fd);
	}

	/*
	 * Establish safe signal state and couple the direct leader to this manager.
	 * Forked target descendants need external cgroup containment if the manager
	 * dies through an uncatchable event and cannot clean the process group.
	 */
	reset_signal_handlers();
	if (setpgid(0, 0) < 0)
		report_child_error(SPAWN_POSIX_PROCESS_GROUP);
	release_terminal();
	if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0)
		report_child_error(SPAWN_POSIX_PARENT_DEATH);
	if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0)
		report_child_error(SPAWN_POSIX_PARENT_DEATH);
	if (getppid() != expected_parent) {
		errno = ESRCH;
		report_child_error(SPAWN_POSIX_PARENT_DEATH);
	}
	reset_signal_mask();

	/* Install stdin and stdout before resolving stderr's optional alias. */
	null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (null_fd < 0)
		report_child_error(SPAWN_POSIX_OPEN_STDIN);
	if (duplicate_to(null_fd, STDIN_FILENO) < 0)
		report_child_error(SPAWN_POSIX_DUP_STDIN);

	output_fd = stdout_mode == SPAWN_POSIX_NULL_STREAM
		? null_fd : open_output_file(stdout_mode, stdout_path);
	if (output_fd < 0)
		report_child_error(SPAWN_POSIX_OPEN_STDOUT);
	if (duplicate_to(output_fd, STDOUT_FILENO) < 0)
		report_child_error(SPAWN_POSIX_DUP_STDOUT);
	if (output_fd != null_fd && output_fd != STDOUT_FILENO)
		(void)close(output_fd);

	/* Duplicating fd 1 shares its open file description and write position.
	 * Reopening stdout_path would truncate twice and lose ordered log bytes.
	 */
	if (stderr_mode == SPAWN_POSIX_MERGE_STDOUT)
		output_fd = STDOUT_FILENO;
	else if (stderr_mode == SPAWN_POSIX_NULL_STREAM)
		output_fd = null_fd;
	else
		output_fd = open_output_file(stderr_mode, stderr_path);
	if (output_fd < 0)
		report_child_error(SPAWN_POSIX_OPEN_STDERR);
	if (duplicate_to(output_fd, STDERR_FILENO) < 0)
		report_child_error(SPAWN_POSIX_DUP_STDERR);
	if (output_fd != null_fd && output_fd != STDERR_FILENO
	    && output_fd != STDOUT_FILENO)
		(void)close(output_fd);
	if (null_fd > STDERR_FILENO)
		(void)close(null_fd);

	/* Apply remaining process-local state, close private fds and exec once. */
	if (directory[0] != '\0' && chdir(directory) < 0)
		report_child_error(SPAWN_POSIX_CHANGE_DIRECTORY);
	close_child_descriptors(highest_descriptor);
	if (fcntl(ERROR_FD, F_SETFD, FD_CLOEXEC) < 0)
		report_child_error(SPAWN_POSIX_CLOSE_DESCRIPTORS);

	execve(executable, argv, inherit_environment ? environ : envp);
	report_child_error(SPAWN_POSIX_EXEC);
}

/*
 * Read one fixed child-error record. Return 1 for a complete record, 0 for
 * pipe EOF, 2 when a nonblocking retry is needed and -1 for any invalid read.
 */
static int read_child_error(int fd, struct child_error *error)
{
	ssize_t count;

	do {
		count = read(fd, error, sizeof(*error));
	} while (count < 0 && errno == EINTR);
	if (count == (ssize_t)sizeof(*error))
		return 1;
	if (count == 0)
		return 0;
	if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
		return 2;
	errno = EPROTO;
	return -1;
}

/* Open a Linux pidfd for deadline waits, or return -1 with syscall errno. */
static int open_pidfd(pid_t pid)
{
#ifdef SYS_pidfd_open
	return (int)syscall(SYS_pidfd_open, pid, 0U);
#else
	(void)pid;
	errno = ENOSYS;
	return -1;
#endif
}

/* Address the kernel group identity pinned by the leader's pidfd. */
static int signal_pidfd_group(int fd, int signal_number)
{
#ifdef SYS_pidfd_send_signal
	return (int)syscall(SYS_pidfd_send_signal, fd, signal_number,
		(siginfo_t *)NULL, PIDFD_PROCESS_GROUP_FLAG);
#else
	(void)fd;
	(void)signal_number;
	errno = ENOSYS;
	return -1;
#endif
}

/*
 * Wait for either successful exec (pipe EOF), a pre-exec error record or the
 * request deadline. The pipe closes on both exec and child exit, so this phase
 * does not need to reap or otherwise race the later waitpid owner.
 */
static int wait_for_exec(
	int error_fd,
	int64_t deadline,
	struct child_error *child_error)
{
	for (;;) {
		struct pollfd item = { error_fd, POLLIN | POLLHUP, 0 };
		int rc;

		rc = poll(&item, 1, remaining_milliseconds(deadline));
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (rc == 0)
			return 0;
		if ((item.revents & (POLLIN | POLLHUP)) != 0) {
			int state = read_child_error(error_fd, child_error);
			if (state != 2)
				return state < 0 ? -1 : state + 1;
		}
	}
}

/*
 * Collect one exited child other than the request leader. A process whose
 * parent has exited becomes a child of this subreaper, even in another group
 * or session. Until it is collected it still exists for kill(pid, 0), so a
 * request that waits for its daemon to disappear would never finish.
 * Return 1 after collecting one, 0 if there is none and -1 on a wait error.
 */
static int reap_adopted_child(pid_t leader)
{
	siginfo_t observed = { 0 };
	int status;
	int waited;

	do {
		waited = waitid(P_ALL, 0, &observed, WEXITED | WNOWAIT | WNOHANG);
	} while (waited < 0 && errno == EINTR);
	if (waited < 0)
		return -1;
	if (observed.si_pid == 0 || observed.si_pid == leader)
		return 0;
	do {
		waited = waitpid(observed.si_pid, &status, WNOHANG);
	} while (waited < 0 && errno == EINTR);
	return waited < 0 ? -1 : 1;
}

/*
 * Observe request-leader exit without reaping it. Retaining the zombie pins
 * the process group for signals that still use its numeric identity. Collect
 * adopted children meanwhile.
 * Return 1 after observation, 0 at the deadline and -1 on a wait error.
 */
static int observe_leader(
	pid_t pid,
	int pidfd,
	int64_t deadline,
	siginfo_t *information)
{
	for (;;) {
		siginfo_t observed = { 0 };
		int reaped;
		int waited;

		do {
			waited = waitid(P_PID, (id_t)pid, &observed,
				WEXITED | WNOWAIT | WNOHANG);
		} while (waited < 0 && errno == EINTR);
		if (waited < 0)
			return -1;
		if (observed.si_pid == pid) {
			*information = observed;
			return 1;
		}
		if (deadline >= 0 && remaining_milliseconds(deadline) == 0)
			return 0;
		reaped = reap_adopted_child(pid);
		if (reaped < 0)
			return -1;
		if (reaped > 0)
			continue;
		if (deadline < 0) {
			/* Any exit wakes this wait, the next pass sorts it out. */
			if (waitid(P_ALL, 0, &observed, WEXITED | WNOWAIT) < 0
			    && errno != EINTR)
				return -1;
		} else if (pidfd >= 0) {
			/* The pidfd reports only the leader, so look for others. */
			struct pollfd item = { pidfd, POLLIN, 0 };
			int pause = remaining_milliseconds(deadline);

			if (pause > ADOPTED_REAP_INTERVAL_MS)
				pause = ADOPTED_REAP_INTERVAL_MS;
			if (poll(&item, 1, pause) < 0 && errno != EINTR)
				return -1;
		} else {
			struct timespec pause = {
				0, POLL_SLICE_MS * 1000 * 1000
			};
			(void)nanosleep(&pause, NULL);
		}
	}
}

/*
 * Reap an already observed leader and retire its published group identity
 * while excluding the GNAT interrupt-server task. Failure leaves the identity
 * published unless waitpid proved that the exact leader was collected or that
 * no waitable leader remains.
 */
static int reap_observed_leader(pid_t pid)
{
	int ignored_status;
	pid_t waited;
	int wait_error;

	lock_group_state();
	do {
		waited = waitpid(pid, &ignored_status, 0);
	} while (waited < 0 && errno == EINTR);
	wait_error = waited < 0 ? errno : ECHILD;
	if ((waited == pid || (waited < 0 && wait_error == ECHILD))
	    && active_group == pid)
		active_group = 0;
	unlock_group_state();
	if (waited != pid) {
		errno = wait_error;
		return -1;
	}
	return 0;
}

/* Reap adopted group members until none remain or the deadline fails. */
static int reap_group(pid_t group, int64_t deadline)
{
	struct timespec pause = { 0, POLL_SLICE_MS * 1000 * 1000 };

	for (;;) {
		int status;
		pid_t waited = waitpid(-group, &status, WNOHANG);
		if (waited > 0)
			continue;
		if (waited < 0 && errno == ECHILD)
			return 0;
		if (waited < 0 && errno != EINTR)
			return -1;
		if (remaining_milliseconds(deadline) == 0) {
			errno = ETIMEDOUT;
			return -1;
		}
		(void)nanosleep(&pause, NULL);
	}
}

/* Return elapsed monotonic time, or -1 with errno from the failed clock. */
static int64_t reap_elapsed_ms(int64_t started)
{
	int64_t now = monotonic_milliseconds();

	return now < 0 ? -1 : now - started;
}

/* Report time spent in a slow reap without changing the request result. */
static void log_reap_duration(const char *outcome, int64_t elapsed)
{
	char message[192];
	int length = snprintf(message, sizeof(message),
		"Spawn Manager reap_group %s elapsed_ms=%" PRId64 "\n",
		outcome, elapsed);

	if (length > 0 && (size_t)length < sizeof(message))
		write_diagnostic(message, (size_t)length);
}

/* Name the processes that still hold up the reap, one record each. */
static void log_unreaped(pid_t group)
{
	DIR *proc = opendir("/proc");
	struct dirent *item;
	int count = 0;

	if (proc == NULL)
		return;
	while (count < REAP_LOG_PROCESSES && (item = readdir(proc)) != NULL) {
		char path[64], text[512], message[256];
		char *name, *end;
		char state;
		int fd, parent, member, length;
		ssize_t size;

		if (item->d_name[0] < '0' || item->d_name[0] > '9')
			continue;
		(void)snprintf(path, sizeof(path), "/proc/%.16s/stat",
			item->d_name);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		size = read(fd, text, sizeof(text) - 1);
		(void)close(fd);
		if (size <= 0)
			continue;
		text[size] = '\0';
		name = strchr(text, '(');
		end = strrchr(text, ')');
		if (name == NULL || end == NULL
		    || sscanf(end + 1, " %c %d %d",
			&state, &parent, &member) != 3
		    || (member != group
			&& strtol(item->d_name, NULL, 10) != group))
			continue;
		*end = '\0';
		/* Process names must fit on a single diagnostic line. */
		for (char *next = name + 1; next < end; ++next)
			if ((unsigned char)*next < ' ' || *next == 0x7f)
				*next = '?';
		length = snprintf(message, sizeof(message),
			"Spawn Manager reap_group pid=%.16s ppid=%d"
			" name=%.32s state=%c\n",
			item->d_name, parent, name + 1, state);
		if (length > 0 && (size_t)length < sizeof(message))
			write_diagnostic(message, (size_t)length);
		++count;
	}
	(void)closedir(proc);
}

/*
 * Collect what has exited: first the leader by PID, which can have left its
 * group, then the group. Return 1 once nothing is left, or 0 to try again.
 * Return -1 on a wait error, retaining errno and the failed wait point.
 */
static int reap_exited(
	pid_t pid,
	int *leader_reaped,
	const char **failure_point)
{
	int status;
	int wait_error;
	pid_t waited;

	if (!*leader_reaped) {
		*failure_point = "reap_terminated_leader";
		/*
		 * Retire the numeric identity atomically with waitpid so the shutdown
		 * task can never signal a recycled number.
		 */
		lock_group_state();
		waited = waitpid(pid, &status, WNOHANG);
		wait_error = errno;
		if (waited == pid || (waited < 0 && wait_error == ECHILD)) {
			active_group = 0;
			*leader_reaped = 1;
		}
		unlock_group_state();
		if (!*leader_reaped) {
			errno = wait_error;
			return waited < 0 && wait_error != EINTR ? -1 : 0;
		}
	}
	*failure_point = "reap_group";
	do {
		waited = waitpid(-pid, &status, WNOHANG);
	} while (waited > 0);
	if (waited < 0 && errno == ECHILD)
		return 1;
	return waited < 0 && errno != EINTR ? -1 : 0;
}

/*
 * Wait until the killed leader and its group have exited. The limit is far
 * above any observed exit and only keeps a request from waiting forever.
 * Cancellation has its own bound in wait_for_request_reaping.
 */
static int reap_request(
	pid_t pid,
	int *leader_reaped,
	const char **failure_point)
{
	struct timespec pause = { 0, POLL_SLICE_MS * 1000 * 1000 };
	int64_t started = monotonic_milliseconds();
	int expired = 0;
	int warned = 0;

	if (started < 0) {
		*failure_point = "reap_clock";
		return -1;
	}
	for (;;) {
		int finished = reap_exited(pid, leader_reaped, failure_point);
		int64_t elapsed;

		if (finished < 0)
			return -1;
		elapsed = reap_elapsed_ms(started);
		if (finished) {
			if (warned || elapsed >= REAP_WARNING_MS)
				log_reap_duration("complete", elapsed);
			return 0;
		}
		/* A failed clock is not an expired limit; keep its errno. */
		if (elapsed < 0) {
			*failure_point = "reap_clock";
			return -1;
		}
		if (expired) {
			log_reap_duration("timeout", elapsed);
			log_unreaped(pid);
			errno = ETIMEDOUT;
			return -1;
		}
		if (!warned && elapsed >= REAP_WARNING_MS) {
			log_reap_duration("waiting", elapsed);
			log_unreaped(pid);
			warned = 1;
		}
		/*
		 * The last wait result may be stale when the limit is checked.
		 * Drain again without a pause before giving up.
		 */
		expired = elapsed >= REAP_LIMIT_MS;
		if (!expired)
			(void)nanosleep(&pause, NULL);
	}
}

/* Try to retain a signalable group identity even after the leader is reaped. */
static int open_group_pidfd(pid_t pid)
{
	int fd = open_pidfd(pid);

	if (fd >= 0 && signal_pidfd_group(fd, 0) < 0) {
		(void)close(fd);
		return -1;
	}
	return fd;
}

/* All group signals share the lock with numeric identity retirement. */
static int signal_active_group(int signal_number)
{
	if (group_pidfd >= 0)
		return signal_pidfd_group(group_pidfd, signal_number);
	if (active_group == 0) {
		errno = ESRCH;
		return -1;
	}
	return kill(-active_group, signal_number);
}

/* Escalate once while holding the group lock, even after early leader reap. */
static int kill_active_group(void)
{
	if (group_kill_deadline < 0)
		return 0;
	if (signal_active_group(SIGKILL) < 0 && errno != ESRCH)
		return -1;
	group_kill_deadline = -1;
	return 0;
}

/*
 * Start termination under the lock without shortening an existing grace.
 * Without a grace this sends both signals; name the one that failed.
 */
static int start_group_termination(int allow_grace, const char **failure_point)
{
	int64_t started;

	if (group_kill_deadline != 0)
		return 0;
	started = allow_grace ? monotonic_milliseconds() : -1;
	*failure_point = "signal_group_sigterm";
	if (signal_active_group(SIGTERM) < 0) {
		if (errno != ESRCH)
			return -1;
		group_kill_deadline = -1;
		return 0;
	}
	if (started < 0) {
		*failure_point = "signal_group_sigkill";
		return kill_active_group();
	}
	group_kill_deadline = started + TERMINATION_GRACE_MS;
	return 0;
}

/*
 * Finish group cleanup as the sole reaper. The cancellation pidfd allows the
 * whole group to be collected early even if its shell leader exits first.
 * With numeric signaling, keep the leader pinned until the final signal.
 * On failure, identify the operation that produced errno for the executor.
 */
static int terminate_group(
	pid_t pid,
	int allow_grace,
	int *leader_reaped,
	const char **failure_point)
{
	int fd;
	int killed;
	int remaining;
	int64_t deadline;

	lock_group_state();
	if (active_group != pid) {
		unlock_group_state();
		*failure_point = "check_group_identity";
		errno = ECHILD;
		return -1;
	}
	if (start_group_termination(allow_grace, failure_point) < 0) {
		unlock_group_state();
		return -1;
	}
	deadline = group_kill_deadline;
	fd = group_pidfd;
	unlock_group_state();

	if (deadline > 0 && fd >= 0) {
		siginfo_t ignored;
		int observed = observe_leader(pid, fd, deadline, &ignored);

		if (observed < 0) {
			*failure_point = "observe_leader";
			return -1;
		}
		if (observed > 0) {
			if (reap_observed_leader(pid) < 0) {
				*failure_point = "reap_observed_leader";
				return -1;
			}
			*leader_reaped = 1;
			if (reap_group(pid, deadline) == 0) {
				/* A member's parent may have left the group. */
				if (signal_pidfd_group(fd, 0) < 0 && errno == ESRCH)
					return 0;
			} else if (errno != ETIMEDOUT) {
				*failure_point = "reap_group";
				return -1;
			}
		}
	}
	while (deadline > 0 && (remaining = remaining_milliseconds(deadline)) > 0)
		(void)poll(NULL, 0, remaining);

	lock_group_state();
	killed = kill_active_group();
	unlock_group_state();
	if (killed < 0) {
		*failure_point = "signal_group_sigkill";
		return -1;
	}
	/* The unreaped leader pins its PID, even if it has left the group. */
	if (!*leader_reaped && kill(pid, SIGKILL) < 0 && errno != ESRCH) {
		*failure_point = "signal_leader_sigkill";
		return -1;
	}
	return reap_request(pid, leader_reaped, failure_point);
}

/* Fail closed immediately when containment or the reap bound is lost. */
static _Noreturn void fail_stop_request(const char *point, int error_number)
{
	lock_group_state();
	shutdown_requested = 1;
	if (active_group > 0 || group_pidfd >= 0)
		(void)signal_active_group(SIGKILL);
	unlock_group_state();
	fail_stop(point, error_number);
}

/*
 * Let the sole executor finish reaping without holding its ownership mutex.
 * A fixed one-second deadline stays below the pool's three-second wait; a
 * stalled executor fail-stops rather than deadlocking an interrupt-server task.
 */
static void wait_for_request_reaping(int64_t started)
{
	int64_t deadline = started > INT64_MAX - SHUTDOWN_REAP_WAIT_MS
		? INT64_MAX : started + SHUTDOWN_REAP_WAIT_MS;

	for (;;) {
		int64_t now;
		int pending;
		int pause = POLL_SLICE_MS;
		int escalated = 0;

		lock_group_state();
		pending = request_in_progress;
		if ((active_group > 0 || group_pidfd >= 0)
		    && group_kill_deadline > 0) {
			int remaining = remaining_milliseconds(group_kill_deadline);

			/* Unblock an executor whose leader did not honor SIGTERM. */
			if (remaining == 0)
				escalated = kill_active_group();
			else if (remaining < pause)
				pause = remaining;
		}
		unlock_group_state();
		if (escalated < 0)
			fail_stop_request("signal_group_sigkill", errno);
		if (!pending)
			return;
		now = monotonic_milliseconds();
		if (now < 0)
			fail_stop_request("shutdown_reap_clock", errno);
		if (now >= deadline)
			fail_stop_request("wait_for_request_reaping", ETIMEDOUT);
		(void)poll(NULL, 0, pause);
	}
}

/*
 * GNAT interrupt-task hook: close the fork gate, start group termination and
 * await the executor's final reap before the Ada handler exits the manager.
 * Waiting uses no Ada runtime or competing waitpid owner and preserves errno.
 */
void spawn_posix_terminate_current(void)
{
	int saved_errno = errno;
	int64_t started = monotonic_milliseconds();
	int signaled = 0;
	const char *failure_point = "signal_group_sigterm";

	/* Report a failed clock before a cleanup call can replace errno. */
	if (started < 0)
		fail_stop_request("shutdown_reap_clock", errno);
	lock_group_state();
	shutdown_requested = 1;
	if (active_group > 0 && group_kill_deadline >= 0) {
		if (group_kill_deadline == 0)
			request_cancelled = 1;
		if (group_pidfd < 0)
			group_pidfd = open_group_pidfd(active_group);
		signaled = start_group_termination(1, &failure_point);
	}
	unlock_group_state();
	if (signaled < 0)
		fail_stop_request(failure_point, errno);
	wait_for_request_reaping(started);
	errno = saved_errno;
}

/*
 * The parent side owns one linear lifecycle:
 *
 *   prepare error channel -> fork -> confirm exec -> wait for leader
 *       -> terminate remaining group members -> close all local descriptors
 *
 * Every exit after a successful fork reaches cleanup. A normal result returns
 * zero; -1 means the result record describes an internal supervision failure.
 * Expected exec failures and child termination results still return zero.
 */
int spawn_posix_execute(
	const char *executable,
	char *const argv[],
	int inherit_environment,
	char *const envp[],
	const char *directory,
	int stdout_mode,
	const char *stdout_path,
	int stderr_mode,
	const char *stderr_path,
	int64_t timeout_ms,
	struct spawn_posix_result *result)
{
	int error_pipe[2];
	int highest_descriptor;
	int pidfd = -1;
	int leader_reaped = 0;
	int containment_failed = 0;
	const char *failure_point = "reap_observed_leader";
	int manager_signals_blocked = 0;
	int group_setup_error = 0;
	int64_t started;
	int64_t deadline;
	pid_t pid;
	pid_t parent_pid = getpid();
	struct child_error child_error = { 0, 0 };
	siginfo_t leader_information = { 0 };
	sigset_t original_signal_mask;

	/*
	 * Phase 1: prepare manager-side supervision before a child exists. The
	 * subreaper, error channel and fallback descriptor ceiling are shared by
	 * every later phase but never become request policy.
	 */
	set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
		SPAWN_POSIX_NO_FAILURE, 0);
	if (!sigchld_normalized) {
		/* Exact wait ownership requires children to remain waitable. */
		if (set_default_signal_disposition(SIGCHLD) < 0) {
			set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
				SPAWN_POSIX_RESET_SIGNALS, errno);
			return -1;
		}
		sigchld_normalized = 1;
	}
	if (!subreaper_enabled) {
		if (prctl(PR_SET_CHILD_SUBREAPER, 1) < 0) {
			set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
				SPAWN_POSIX_ENABLE_SUBREAPER, errno);
			return -1;
		}
		subreaper_enabled = 1;
	}
	if (pipe2(error_pipe, O_CLOEXEC | O_NONBLOCK) < 0) {
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_CREATE_ERROR_PIPE, errno);
		return -1;
	}
	if (descriptor_ceiling == DESCRIPTOR_CEILING_UNINITIALIZED) {
		descriptor_ceiling = highest_open_descriptor();
	}
	highest_descriptor = descriptor_ceiling;
	lock_group_state();
	if (shutdown_requested) {
		unlock_group_state();
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_TERMINATE_GROUP, ECANCELED);
		(void)close(error_pipe[0]);
		(void)close(error_pipe[1]);
		return -1;
	}
	if (block_child_signals(&original_signal_mask) < 0) {
		unlock_group_state();
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_RESET_SIGNALS, errno);
		(void)close(error_pipe[0]);
		(void)close(error_pipe[1]);
		return -1;
	}
	manager_signals_blocked = 1;

	/*
	 * Phase 2: fork exactly once, then establish the request process group in
	 * both participants so scheduling cannot leave the child uncontained.
	 */
	pid = fork();
	if (pid == 0)
		child_exec(parent_pid, error_pipe[0], error_pipe[1], executable,
			argv, inherit_environment, envp, directory, stdout_mode,
			stdout_path, stderr_mode, stderr_path, highest_descriptor);
	if (pid < 0) {
		int fork_errno = errno;

		if (set_manager_signal_mask(
			SIG_SETMASK, &original_signal_mask, NULL) < 0) {
			unlock_group_state();
			set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
				SPAWN_POSIX_RESET_SIGNALS, errno);
			(void)close(error_pipe[0]);
			(void)close(error_pipe[1]);
			return -1;
		}
		unlock_group_state();
		set_result(result, SPAWN_POSIX_SPAWN_FAILED, -1, 0,
			SPAWN_POSIX_FORK, fork_errno);
		(void)close(error_pipe[0]);
		(void)close(error_pipe[1]);
		return 0;
	}
	(void)close(error_pipe[1]);
	if (setpgid(pid, pid) < 0 && errno != EACCES && errno != ESRCH)
		group_setup_error = errno;
	active_group = pid;
	request_in_progress = 1;
	unlock_group_state();
	if (set_manager_signal_mask(
		SIG_SETMASK, &original_signal_mask, NULL) < 0) {
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_RESET_SIGNALS, errno);
		goto cleanup;
	}
	manager_signals_blocked = 0;
	if (group_setup_error != 0) {
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_PROCESS_GROUP, group_setup_error);
		goto cleanup;
	}

	/*
	 * Phase 3: prepare efficient leader waiting and one overflow-safe monotonic
	 * deadline. Unlimited requests deliberately skip pidfd deadline handling.
	 */
	if (timeout_ms >= 0) {
		pidfd = open_pidfd(pid);
	}
	started = monotonic_milliseconds();
	if (started < 0) {
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_WAIT, errno);
		goto cleanup;
	}
	deadline = timeout_ms < 0 ? -1
		: timeout_ms > INT64_MAX - started ? INT64_MAX
		: started + timeout_ms;

	/*
	 * Phase 4: cross the exec barrier. EOF means FD_CLOEXEC observed a successful
	 * exec, a record is a precise pre-exec failure, and zero is the child timeout.
	 */
	switch (wait_for_exec(error_pipe[0], deadline, &child_error)) {
	case 2:
		{
			siginfo_t ignored = { 0 };

			if (observe_leader(pid, pidfd, -1, &ignored) < 0) {
				set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
					SPAWN_POSIX_WAIT, errno);
				goto cleanup;
			}
			if (reap_observed_leader(pid) < 0) {
				set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
					SPAWN_POSIX_WAIT, errno);
				containment_failed = 1;
				goto cleanup;
			}
		}
		leader_reaped = 1;
		set_result(result, SPAWN_POSIX_SPAWN_FAILED, -1, 0,
			child_error.stage, child_error.error_number);
		goto cleanup;
	case 1:
		break;
	case 0:
		if (terminate_group(pid, 1, &leader_reaped, &failure_point) < 0) {
			set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
				SPAWN_POSIX_TERMINATE_GROUP, errno);
			/* The termination path already owns this failure. */
			containment_failed = 1;
			goto cleanup;
		}
		set_result(result, SPAWN_POSIX_TIMED_OUT, -1, 0,
			SPAWN_POSIX_NO_FAILURE, 0);
		goto cleanup;
	default:
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_WAIT, errno);
		goto cleanup;
	}

	/* Phase 5: wait for the executed leader or turn its deadline into timeout. */
	if (!leader_reaped) {
		int waited = observe_leader(
			pid, pidfd, deadline, &leader_information);
		if (waited == 0) {
			if (terminate_group(
					pid, 1, &leader_reaped, &failure_point) < 0) {
				set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
					SPAWN_POSIX_TERMINATE_GROUP, errno);
				containment_failed = 1;
				goto cleanup;
			}
			set_result(result, SPAWN_POSIX_TIMED_OUT, -1, 0,
				SPAWN_POSIX_NO_FAILURE, 0);
			goto cleanup;
		}
		if (waited < 0) {
			set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
				SPAWN_POSIX_WAIT, errno);
			goto cleanup;
		}
	}

	/*
	 * A fast child may exit before the exec barrier was drained completely.
	 * Consume a late fixed error record before trusting its wait status.
	 */
	{
		int exec_state = read_child_error(error_pipe[0], &child_error);
		if (exec_state == 1) {
			if (reap_observed_leader(pid) < 0) {
				set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
					SPAWN_POSIX_WAIT, errno);
				containment_failed = 1;
				goto cleanup;
			}
			leader_reaped = 1;
			set_result(result, SPAWN_POSIX_SPAWN_FAILED, -1, 0,
				child_error.stage, child_error.error_number);
			goto cleanup;
		}
		if (exec_state < 0 || exec_state == 2) {
			set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
				SPAWN_POSIX_WAIT, EPROTO);
			goto cleanup;
		}
	}

	/* Translate observed status only while the leader still pins its group id. */
	if (leader_information.si_code == CLD_EXITED)
		set_result(result, SPAWN_POSIX_EXITED,
			leader_information.si_status, 0,
			SPAWN_POSIX_NO_FAILURE, 0);
	else if (leader_information.si_code == CLD_KILLED
	    || leader_information.si_code == CLD_DUMPED)
		set_result(result, SPAWN_POSIX_SIGNALED, -1,
			leader_information.si_status,
			SPAWN_POSIX_NO_FAILURE, 0);
	else
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_WAIT, EPROTO);

	/*
	 * Phase 6: a terminal leader may leave descendants in its group. Terminate
	 * and reap them before allowing that leader result to cross the boundary.
	 */
	if (terminate_group(pid, 0, &leader_reaped, &failure_point) < 0) {
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_TERMINATE_GROUP, errno);
		containment_failed = 1;
	}

cleanup:
	/* Close parent descriptors and contain failures through one ownership exit. */
	if (result->kind == SPAWN_POSIX_INTERNAL_ERROR && !containment_failed
	    && !leader_reaped
	    && terminate_group(pid, 1, &leader_reaped, &failure_point) < 0) {
		set_result(result, SPAWN_POSIX_INTERNAL_ERROR, -1, 0,
			SPAWN_POSIX_TERMINATE_GROUP, errno);
		containment_failed = 1;
	}
	if (containment_failed) {
		/* Never resume the manager after losing request-group ownership. */
		fail_stop_request(failure_point, result->error_number);
	}
	if (manager_signals_blocked
	    && set_manager_signal_mask(
		SIG_SETMASK, &original_signal_mask, NULL) < 0)
		fail_stop("restore_signal_mask", errno);
	lock_group_state();
	if (active_group != 0) {
		unlock_group_state();
		fail_stop("retire_group_identity", 0);
	}
	/* Report cancellation when a TERM handler exits with its own status. */
	if (request_cancelled && result->kind == SPAWN_POSIX_EXITED)
		set_result(result, SPAWN_POSIX_SIGNALED, -1, SIGTERM,
			SPAWN_POSIX_NO_FAILURE, 0);
	/* All leader and descendant waits precede this shutdown acknowledgement. */
	if (group_pidfd >= 0) {
		(void)close(group_pidfd);
		group_pidfd = -1;
	}
	group_kill_deadline = 0;
	request_cancelled = 0;
	request_in_progress = 0;
	unlock_group_state();
	if (pidfd >= 0)
		(void)close(pidfd);
	(void)close(error_pipe[0]);
	return result->kind == SPAWN_POSIX_INTERNAL_ERROR ? -1 : 0;
}
