// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

static int bad_range(unsigned long long offset, size_t count)
{
	const char *list = getenv("NTFSCK_TEST_BAD_AT");
	char *end;

	while (list && *list) {
		unsigned long long point = strtoull(list, &end, 10);

		if (end == list)
			break;
		if (offset <= point && point - offset < count)
			return 1;
		list = *end ? end + 1 : end;
	}
	return 0;
}

ssize_t pread(int fd, void *buf, size_t count, off_t offset)
{
	static ssize_t (*real)(int, void *, size_t, off_t);

	if (bad_range(offset, count)) {
		errno = EIO;
		return -1;
	}
	if (!real)
		real = (ssize_t (*)(int, void *, size_t, off_t))dlsym(RTLD_NEXT, "pread");
	return real(fd, buf, count, offset);
}

ssize_t pread64(int fd, void *buf, size_t count, off64_t offset)
{
	static ssize_t (*real)(int, void *, size_t, off64_t);

	if (bad_range(offset, count)) {
		errno = EIO;
		return -1;
	}
	if (!real)
		real = (ssize_t (*)(int, void *, size_t, off64_t))dlsym(RTLD_NEXT, "pread64");
	return real(fd, buf, count, offset);
}
