#include "fio.h"

static int initialized = 0;

const char *const fakeargv[] = {(char *) "fuzz",
	(char *) "--output", (char *) "/dev/null",
	(char *) "--parse-only",
	0};

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	char *fuzzedini;
	static char *fuzz_env[] = { NULL };

	if (size < 2)
		return 0;

	if (initialized == 0) {
		/*
		 * Mirror the normal fio startup order (see main() and
		 * parse_options()): initialize_fio() sets up the smalloc
		 * pool, the file hash and its bloom filter (without which
		 * any job file with a filename= option crashes in
		 * __bloom_check()), the filelock subsystem, page_size and
		 * the $keyword replacement values (without which
		 * fio_keyword_replace() passes NULL to sprintf()). The
		 * old setup here (fio_init_options() + sinit() only) left
		 * several of these uninitialised.
		 */
		if (initialize_fio(fuzz_env)) {
			printf("Failed initialize_fio\n");
			return 1;
		}

		if (fio_init_options()) {
			printf("Failed fio_init_options\n");
			return 1;
		}

		parse_cmd_line(4, (char **) fakeargv, 0);

		initialized = 1;
	}

	fuzzedini = malloc(size);
	if (!fuzzedini) {
		printf("Failed malloc\n");
		return 1;
	}
	/* final character is type for parse_jobs_ini */
	memcpy(fuzzedini, data, size - 1);
	/* ensures final 0 */
	fuzzedini[size - 1] = 0;

	parse_jobs_ini(fuzzedini, 1, 0, data[size - 1]);
	free(fuzzedini);
	return 0;
}
