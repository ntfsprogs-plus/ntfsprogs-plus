// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A device read or write that fails, or that moves fewer bytes than asked,
 * must stop the check with status 8 and name the offset and the size. A read
 * that stops at the end of the image is ordinary and must not stop it.
 *
 * The same file builds a preload library (with IO_FAULT_SHIM defined) that
 * puts one such fault into the first matching pread or pwrite on the image.
 */
#define _GNU_SOURCE

#ifdef IO_FAULT_SHIM

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* A short transfer moves this many bytes less than asked. */
#define SHORT_BY 16

static int fired;

/*
 * IO_FAULT_DEV and IO_FAULT_INO name the image. IO_FAULT_OP is pread or
 * pwrite. IO_FAULT_KIND is eio (fail with EIO), zero (move no bytes) or short
 * (move SHORT_BY bytes less). The fault hits the first matching call at or
 * past IO_FAULT_MIN_OFFSET, once.
 */
static const char *fault_due(int fd, const char *op, size_t count,
			     off_t offset)
{
	const char *want_op = getenv("IO_FAULT_OP");
	const char *kind = getenv("IO_FAULT_KIND");
	const char *dev_s = getenv("IO_FAULT_DEV");
	const char *ino_s = getenv("IO_FAULT_INO");
	const char *min_s = getenv("IO_FAULT_MIN_OFFSET");
	struct stat st;
	char line[128];
	int n;

	if (fired || !want_op || !kind || !dev_s || !ino_s ||
	    strcmp(want_op, op) || count == 0)
		return NULL;
	if (!strcmp(kind, "short") && count <= SHORT_BY)
		return NULL;
	if (offset < (off_t)(min_s ? strtoull(min_s, NULL, 10) : 0))
		return NULL;
	if (fstat(fd, &st) < 0 ||
	    (unsigned long long)st.st_dev != strtoull(dev_s, NULL, 10) ||
	    (unsigned long long)st.st_ino != strtoull(ino_s, NULL, 10))
		return NULL;

	fired = 1;
	n = snprintf(line, sizeof(line), "IO_FAULT %s %s offset=%lld size=%zu\n",
		     kind, op, (long long)offset, count);
	(void)!write(2, line, n);
	return kind;
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset)
{
	static ssize_t (*real)(int, void *, size_t, off_t);
	const char *kind;

	if (!real)
		real = (ssize_t (*)(int, void *, size_t, off_t))
			dlsym(RTLD_NEXT, "pread");
	kind = fault_due(fd, "pread", count, offset);
	if (!kind)
		return real(fd, buf, count, offset);
	if (!strcmp(kind, "eio")) {
		errno = EIO;
		return -1;
	}
	if (!strcmp(kind, "zero"))
		return 0;
	return real(fd, buf, count - SHORT_BY, offset);
}

ssize_t pread64(int fd, void *buf, size_t count, off_t offset)
{
	return pread(fd, buf, count, offset);
}

ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset)
{
	static ssize_t (*real)(int, const void *, size_t, off_t);
	const char *kind;

	if (!real)
		real = (ssize_t (*)(int, const void *, size_t, off_t))
			dlsym(RTLD_NEXT, "pwrite");
	kind = fault_due(fd, "pwrite", count, offset);
	if (!kind)
		return real(fd, buf, count, offset);
	if (!strcmp(kind, "eio")) {
		errno = EIO;
		return -1;
	}
	if (!strcmp(kind, "zero"))
		return 0;
	return real(fd, buf, count - SHORT_BY, offset);
}

ssize_t pwrite64(int fd, const void *buf, size_t count, off_t offset)
{
	return pwrite(fd, buf, count, offset);
}

#else

#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define IMAGE_SIZE	(64LL * 1024 * 1024)
#define SHORT_BY	16

static char build_dir[PATH_MAX], temp_dir[PATH_MAX], shim_path[PATH_MAX];
static int failures;

static void fail(const char *name, const char *msg)
{
	failures++;
	fprintf(stderr, "FAIL: %s: %s\n", name, msg);
}

static int run_cmd(char *const argv[], char *const envp[], const char *out_path,
		   int timeout_sec)
{
	pid_t pid = fork();
	int status;
	time_t start;

	if (pid < 0)
		return -1;
	if (pid == 0) {
		int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd < 0)
			_exit(127);
		dup2(fd, STDOUT_FILENO);
		dup2(fd, STDERR_FILENO);
		if (fd > 2)
			close(fd);
		execve(argv[0], argv, envp);
		_exit(127);
	}
	start = time(NULL);
	for (;;) {
		pid_t w = waitpid(pid, &status, WNOHANG);
		if (w == pid)
			break;
		if (w < 0)
			return -1;
		if (time(NULL) - start > timeout_sec) {
			kill(pid, SIGKILL);
			waitpid(pid, &status, 0);
			return -2;
		}
		usleep(50000);
	}
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	return -1;
}

static int slurp(const char *path, char *buf, size_t size)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;
	size_t used = 0;

	if (fd < 0)
		return -1;
	while ((n = read(fd, buf + used, size - 1 - used)) > 0) {
		used += (size_t)n;
		if (used >= size - 1)
			break;
	}
	close(fd);
	buf[used] = '\0';
	return 0;
}

struct io_case {
	const char *name;
	const char *option;	/* -n checks, -a repairs */
	const char *kind;	/* eio, zero, short, or NULL for no fault */
	const char *op;		/* pread or pwrite */
	long long min_offset;	/* first offset the fault may hit */
	long long cut_tail;	/* bytes cut from the end of the image */
};

static const struct io_case cases[] = {
	{ "short-pread-stops-the-check",	"-n", "short", "pread",  0,    0 },
	{ "zero-byte-pread-stops-the-check",	"-n", "zero",  "pread",  4096, 0 },
	{ "failed-pread-names-offset-and-size",	"-n", "eio",   "pread",  4096, 0 },
	{ "short-pwrite-stops-the-check",	"-a", "short", "pwrite", 4096, 0 },
	{ "zero-byte-pwrite-stops-the-check",	"-a", "zero",  "pwrite", 4096, 0 },
	{ "failed-pwrite-names-offset-and-size","-a", "eio",   "pwrite", 4096, 0 },
	/* The last sector is 212 bytes long: reads stop at the end of the image. */
	{ "read-at-end-of-image-continues",	"-n", NULL,    NULL,     0,    300 },
};

/* Formats a new image of IMAGE_SIZE bytes, less @cut_tail bytes at the end. */
static int make_image(const struct io_case *c, const char *image,
		      const char *out)
{
	char mkntfs[PATH_MAX];
	char *argv[] = { mkntfs, "-F", "-q", (char *)image, NULL };
	extern char **environ;
	int fd;

	snprintf(mkntfs, sizeof(mkntfs), "%.4000s/src/mkntfs", build_dir);
	fd = open(image, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || ftruncate(fd, IMAGE_SIZE) < 0) {
		if (fd >= 0)
			close(fd);
		fail(c->name, "create image");
		return -1;
	}
	close(fd);
	if (run_cmd(argv, environ, out, 120) != 0) {
		fail(c->name, "mkntfs failed");
		return -1;
	}
	if (c->cut_tail && truncate(image, IMAGE_SIZE - c->cut_tail) < 0) {
		fail(c->name, "cut image");
		return -1;
	}
	return 0;
}

/* The environment for ntfsck: the caller's, plus the fault for @c if any. */
static int make_env(const struct io_case *c, const char *image,
		    char **envp, int max)
{
	static char vars[7][PATH_MAX + 64];
	extern char **environ;
	struct stat st;
	int n = 0, v = 0;

	for (char **e = environ; *e && n < max - 8; e++)
		if (strncmp(*e, "LD_PRELOAD=", 11) && strncmp(*e, "IO_FAULT_", 9))
			envp[n++] = *e;
	if (c->kind) {
		if (stat(image, &st) < 0)
			return -1;
		snprintf(vars[v++], sizeof(vars[0]), "LD_PRELOAD=%s", shim_path);
		snprintf(vars[v++], sizeof(vars[0]), "IO_FAULT_DEV=%llu",
			 (unsigned long long)st.st_dev);
		snprintf(vars[v++], sizeof(vars[0]), "IO_FAULT_INO=%llu",
			 (unsigned long long)st.st_ino);
		snprintf(vars[v++], sizeof(vars[0]), "IO_FAULT_OP=%s", c->op);
		snprintf(vars[v++], sizeof(vars[0]), "IO_FAULT_KIND=%s", c->kind);
		snprintf(vars[v++], sizeof(vars[0]), "IO_FAULT_MIN_OFFSET=%lld",
			 c->min_offset);
		for (int i = 0; i < v; i++)
			envp[n++] = vars[i];
	}
	envp[n] = NULL;
	return 0;
}

/* The message ntfsck must print for the fault it met, and its detail. */
static void expected_message(const struct io_case *c, char *want, size_t len)
{
	if (!strcmp(c->kind, "eio"))
		snprintf(want, len, "Failed to %s device", c->op);
	else
		snprintf(want, len, "Short %s on device", c->op);
}

static void expected_detail(const struct io_case *c, long long offset,
			    unsigned long size, char *want, size_t len)
{
	if (!strcmp(c->kind, "eio"))
		snprintf(want, len, "at offset %lld for %lu bytes", offset, size);
	else
		snprintf(want, len, "got %lu of %lu bytes at offset %lld",
			 !strcmp(c->kind, "zero") ? 0UL : size - SHORT_BY,
			 size, offset);
}

static void run_case(const struct io_case *c)
{
	char ntfsck[PATH_MAX], image[PATH_MAX], out[PATH_MAX];
	char output[1 << 16], want[160], msg[160];
	char *argv[] = { ntfsck, (char *)c->option, image, NULL };
	char *envp[256];
	long long offset;
	unsigned long size;
	const char *hit;
	int rc;

	snprintf(ntfsck, sizeof(ntfsck), "%.4000s/src/ntfsck", build_dir);
	snprintf(image, sizeof(image), "%.4000s/%s.img", temp_dir, c->name);
	snprintf(out, sizeof(out), "%.4000s/%s.out", temp_dir, c->name);

	if (make_image(c, image, out) < 0)
		return;
	if (make_env(c, image, envp, 256) < 0) {
		fail(c->name, "stat image");
		return;
	}
	rc = run_cmd(argv, envp, out, 60);
	if (rc == -2) {
		fail(c->name, "ntfsck hung");
		return;
	}
	if (slurp(out, output, sizeof(output)) < 0) {
		fail(c->name, "read output");
		return;
	}

	if (!c->kind) {
		if (strstr(output, "Short "))
			fail(c->name, "a read at the end of the image stopped the check");
		else if (rc == 8)
			fail(c->name, "exit 8 on an image whose last sector is incomplete");
		else
			printf("PASS: %s\n", c->name);
		return;
	}

	snprintf(want, sizeof(want), "IO_FAULT %s %s offset=", c->kind, c->op);
	hit = strstr(output, want);
	if (!hit ||
	    sscanf(hit + strlen(want), "%lld size=%lu", &offset, &size) != 2) {
		fail(c->name, "the fault was not reached");
		return;
	}
	if (rc != 8) {
		snprintf(msg, sizeof(msg), "expected exit 8, got %d", rc);
		fail(c->name, msg);
		return;
	}
	expected_message(c, want, sizeof(want));
	if (!strstr(output, want)) {
		snprintf(msg, sizeof(msg), "missing \"%s\"", want);
		fail(c->name, msg);
		return;
	}
	expected_detail(c, offset, size, want, sizeof(want));
	if (!strstr(output, want)) {
		snprintf(msg, sizeof(msg), "missing \"%s\"", want);
		fail(c->name, msg);
		return;
	}
	printf("PASS: %s\n", c->name);
}

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--build-dir") && i + 1 < argc)
			strncpy(build_dir, argv[++i], sizeof(build_dir) - 1);
		else if (!strcmp(argv[i], "--temp-dir") && i + 1 < argc)
			strncpy(temp_dir, argv[++i], sizeof(temp_dir) - 1);
		else if (!strcmp(argv[i], "--shim") && i + 1 < argc)
			strncpy(shim_path, argv[++i], sizeof(shim_path) - 1);
	}
	if (!build_dir[0] || !temp_dir[0] || !shim_path[0]) {
		fprintf(stderr, "usage: %s --build-dir DIR --temp-dir DIR --shim SO\n", argv[0]);
		return 2;
	}
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		run_case(&cases[i]);
	return failures ? 1 : 0;
}

#endif
