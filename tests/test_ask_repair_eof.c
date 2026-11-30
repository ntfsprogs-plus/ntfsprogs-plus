// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Check that ntfsck -r stops when stdin reaches end-of-file at a repair
 * prompt instead of asking the same question forever.
 */
#define _GNU_SOURCE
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
#define RUN_TIMEOUT	30

static char build_dir[PATH_MAX], temp_dir[PATH_MAX];
static int failures;

static void fail(const char *name, const char *msg)
{
	failures++;
	fprintf(stderr, "FAIL: %s: %s\n", name, msg);
}

static int run_to_file(char *const argv[], int stdin_fd, const char *out_path,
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
		dup2(stdin_fd, STDIN_FILENO);
		dup2(fd, STDOUT_FILENO);
		dup2(fd, STDERR_FILENO);
		if (fd > 2)
			close(fd);
		execv(argv[0], argv);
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

static int corrupt_root_flag(const char *image)
{
	unsigned char boot[512], rec[1024];
	unsigned int bps, spc, recsz;
	unsigned long long mft, off;
	int fd = open(image, O_RDWR);

	if (fd < 0)
		return -1;
	if (pread(fd, boot, sizeof(boot), 0) != (ssize_t)sizeof(boot))
		goto err;
	bps = (unsigned int)boot[11] | ((unsigned int)boot[12] << 8);
	spc = boot[13];
	recsz = (boot[0x40] & 0x80) ?
		(1u << (unsigned int)(-(signed char)boot[0x40])) :
		(unsigned int)boot[0x40] * spc * bps;
	mft = 0;
	for (int i = 7; i >= 0; i--)
		mft = (mft << 8) | boot[0x30 + i];
	off = mft * bps * spc + 5ULL * recsz;
	if (pread(fd, rec, sizeof(rec), (off_t)off) != (ssize_t)sizeof(rec))
		goto err;
	rec[22] ^= 1; /* directory/index flag bit */
	if (pwrite(fd, rec, sizeof(rec), (off_t)off) != (ssize_t)sizeof(rec))
		goto err;
	close(fd);
	return 0;
err:
	close(fd);
	return -1;
}

static void test_eof_prompt(void)
{
	const char *name = "ask-repair-eof";
	char mkntfs[PATH_MAX], ntfsck[PATH_MAX], image[PATH_MAX], out[PATH_MAX];
	char output[1 << 16];
	char *mkargv[6], *ckargv[4];
	int devnull, rc;

	snprintf(mkntfs, sizeof(mkntfs), "%.4000s/src/mkntfs", build_dir);
	snprintf(ntfsck, sizeof(ntfsck), "%.4000s/src/ntfsck", build_dir);
	snprintf(image, sizeof(image), "%.4000s/ask-eof.img", temp_dir);
	snprintf(out, sizeof(out), "%.4000s/ask-eof.out", temp_dir);

	int imgfd = open(image, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (imgfd < 0) { fail(name, "create image"); return; }
	if (ftruncate(imgfd, IMAGE_SIZE) < 0) { close(imgfd); fail(name, "truncate image"); return; }
	close(imgfd);

	mkargv[0] = mkntfs; mkargv[1] = "-F"; mkargv[2] = "-f";
	mkargv[3] = "-q"; mkargv[4] = image; mkargv[5] = NULL;
	devnull = open("/dev/null", O_RDONLY);
	if (devnull < 0) { fail(name, "open /dev/null"); return; }
	rc = run_to_file(mkargv, devnull, out, 120);
	close(devnull);
	if (rc != 0) { fail(name, "mkntfs failed"); return; }
	if (corrupt_root_flag(image) < 0) { fail(name, "corrupt image"); return; }

	ckargv[0] = ntfsck; ckargv[1] = "-r"; ckargv[2] = image; ckargv[3] = NULL;
	devnull = open("/dev/null", O_RDONLY);
	if (devnull < 0) { fail(name, "open /dev/null"); return; }
	rc = run_to_file(ckargv, devnull, out, RUN_TIMEOUT);
	close(devnull);
	if (rc == -2) { fail(name, "ntfsck -r hung on EOF stdin"); return; }
	if (rc < 0) { fail(name, "run failed"); return; }
	if (slurp(out, output, sizeof(output)) < 0) { fail(name, "read output"); return; }
	if (!strstr(output, "Fix it")) { fail(name, "no repair prompt seen"); return; }
	if (rc != 1 && rc != 4 && rc != 8) {
		char msg[64];

		snprintf(msg, sizeof(msg), "unexpected exit %d", rc);
		fail(name, msg);
		return;
	}
	printf("PASS: %s\n", name);
}

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--build-dir") && i + 1 < argc)
			strncpy(build_dir, argv[++i], sizeof(build_dir) - 1);
		else if (!strcmp(argv[i], "--temp-dir") && i + 1 < argc)
			strncpy(temp_dir, argv[++i], sizeof(temp_dir) - 1);
	}
	if (!build_dir[0] || !temp_dir[0]) {
		fprintf(stderr, "usage: %s --build-dir DIR --temp-dir DIR\n", argv[0]);
		return 2;
	}
	test_eof_prompt();
	return failures ? 1 : 0;
}
